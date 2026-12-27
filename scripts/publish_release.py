"""Publish only the independently reviewed, exact-main acceptance assets."""
import json
import os
from pathlib import Path
import re
import subprocess

from scan_skill_package import read_json, sha256_file

TAG = 'v1.0.0'
PROFILES = {'source', 'runtime', 'showcase'}
REQUIRED = {'deterministic (3.12)', 'deterministic (3.14)', 'gate'}
ENVIRONMENT = 'production-release'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def api(path, *args, token=None):
    env = dict(os.environ, GH_TOKEN=token or os.environ['GH_TOKEN'])
    env.pop('PROTECTION_READ_TOKEN', None)
    return json.loads(subprocess.check_output(['gh', 'api', path, *args], env=env))


def pages(path):
    env = dict(os.environ)
    env.pop('PROTECTION_READ_TOKEN', None)
    data = subprocess.check_output(['gh', 'api', path, '--paginate', '--jq', '.[]'], env=env)
    return [json.loads(line) for line in data.splitlines()]


def check_protection(protection):
    checks = protection['required_status_checks']
    reviews = protection['required_pull_request_reviews']
    required = {c['context'] for c in checks['checks'] if c['app_id'] == 15368}
    require(checks['strict'] and REQUIRED <= required, 'missing required Actions checks')
    require(reviews['required_approving_review_count'] >= 1
            and reviews['dismiss_stale_reviews'] and reviews['require_last_push_approval'],
            'insufficient pull request protection')
    require(protection['enforce_admins']['enabled']
            and not protection['allow_force_pushes']['enabled']
            and not protection['allow_deletions']['enabled']
            and not any(reviews.get('bypass_pull_request_allowances', {}).values()),
            'main protection allows bypass')


def check_main(repo, sha):
    branch = api(repo + '/branches/main')
    require(branch['protected'] and branch['commit']['sha'] == sha, 'main changed')
    token = os.environ['PROTECTION_READ_TOKEN']
    require(token, 'missing read-only protection credential')
    check_protection(api(repo + '/branches/main/protection', token=token))
    runs = api(repo + '/commits/' + sha + '/check-runs?filter=latest&per_page=100')
    successful = {r['name'] for r in runs['check_runs'] if r['head_sha'] == sha
                  and r['app']['id'] == 15368 and r['conclusion'] == 'success'}
    require(REQUIRED <= successful, 'missing exact-main checks')
    prs = pages(repo + '/commits/' + sha + '/pulls')
    merged = [p for p in prs if p['merged_at'] and p['merge_commit_sha'] == sha
              and p['base']['ref'] == 'main']
    require(len(merged) == 1, 'expected one merged PR')
    pr = merged[0]
    reviews = pages(repo + '/pulls/' + str(pr['number']) + '/reviews')
    decisions = {r['user']['login']: r for r in reviews if r['state'] != 'COMMENTED'}
    require(any(login != pr['user']['login'] and r['state'] == 'APPROVED'
                and r['commit_id'] == pr['head']['sha']
                and r['author_association'] in ('MEMBER', 'COLLABORATOR', 'OWNER')
                for login, r in decisions.items()), 'missing independent head review')
    return pr['user']['login']


def check_acceptance(run, sha, workflow):
    require(run['workflow_id'] == workflow and run['path'] == '.github/workflows/release.yml'
            and run['head_branch'] == 'main' and run['head_sha'] == sha
            and run['event'] == 'workflow_dispatch' and run['conclusion'] == 'success',
            'invalid acceptance run')


def verify_assets(root, sha):
    dist = root / 'dist'
    manifest = read_json(dist / 'release-manifest.json')
    evidence = read_json(dist / 'security-evidence.json')
    for item in (manifest, evidence):
        require(item['status'] == 'PASS' and item['commit'] == sha
                and item['version'] == '1.0.0', 'wrong release identity')
    assets = manifest['assets']
    require(set(assets) == {p + '.zip' for p in PROFILES} | {'security-evidence.json'}
            and set(evidence['profiles']) == PROFILES, 'wrong release inventory')
    for name, item in assets.items():
        file = dist / name
        require(file.is_file() and not file.is_symlink()
                and file.stat().st_size == item['bytes']
                and sha256_file(file) == item['sha256'], 'asset mismatch: ' + name)
    for name, item in evidence['profiles'].items():
        receipt = root / 'out' / 'security' / name / 'receipt.json'
        require(item['status'] == 'PASS' and sha256_file(receipt) == item['receipt_sha256']
                and item['archive_sha256'] == assets[name + '.zip']['sha256'],
                'receipt mismatch: ' + name)
    for kind in ('advisory', 'negative_controls'):
        require(evidence[kind]['status'] == 'PASS', 'failed ' + kind)
    return {name: item['sha256'] for name, item in assets.items()}


def check_approval(approvals, excluded, statement):
    require(any(a['state'] == 'approved' and a['comment'] == statement
                and a['user']['type'] == 'User' and a['user']['login'] not in excluded
                and any(e['name'] == ENVIRONMENT for e in a['environments'])
                for a in approvals), 'missing independent release approval')


def check_environment(repo, approvals, excluded, statement):
    env = api(repo + '/environments/' + ENVIRONMENT)
    rule, = [r for r in env['protection_rules'] if r['type'] == 'required_reviewers']
    # GitHub may omit the bypass setting. The independent record must confirm it in the UI.
    require(rule['prevent_self_review'] and not env.get('can_admins_bypass', False)
            and env['deployment_branch_policy']['protected_branches'],
            'unsafe release environment')
    reviewers = {r['reviewer']['login'] for r in rule['reviewers'] if r['type'] == 'User'}
    check_approval([a for a in approvals if a['user']['login'] in reviewers], excluded, statement)


def check_draft(repo, release_id, sha, hashes, statement):
    path = repo + '/releases/' + str(release_id)
    draft = api(path)
    require(draft['draft'] and draft['tag_name'] == TAG
            and draft['target_commitish'] == sha and draft['body'] == statement
            and not draft['prerelease'], 'wrong draft identity or approval')
    assets = pages(path + '/assets')
    require({a['name'] for a in assets} == hashes.keys()
            and len(assets) == len(hashes) and all(a['state'] == 'uploaded'
            and a['digest'] == 'sha256:' + hashes[a['name']] for a in assets),
            'wrong uploaded assets')
    require(not any(t['name'] == TAG for t in pages(repo + '/tags')), 'tag already exists')


def main():
    repo = 'repos/' + os.environ['GITHUB_REPOSITORY']
    sha = os.environ['EXPECTED_SHA']
    run_id = os.environ['ACCEPTANCE_RUN']
    review = os.environ['REVIEW_SHA256']
    require(os.environ['GITHUB_EVENT_NAME'] == 'workflow_dispatch'
            and os.environ['GITHUB_REF'] == 'refs/heads/main'
            and sha == os.environ['GITHUB_SHA'] and re.fullmatch('[0-9a-f]{40}', sha)
            and re.fullmatch('[1-9][0-9]*', run_id) and re.fullmatch('[0-9a-f]{64}', review),
            'wrong dispatch')
    event = read_json(Path(os.environ['GITHUB_EVENT_PATH']))
    require(event['inputs']['publish'] == 'true' and event['inputs']['version'] == '1.0.0'
            and event['inputs']['acceptance_run'] == run_id
            and event['inputs']['expected_sha'] == sha and event['inputs']['review_sha256'] == review,
            'publication not requested')
    author = check_main(repo, sha)
    workflow = api(repo + '/actions/workflows/release.yml')['id']
    run = api(repo + '/actions/runs/' + run_id)
    check_acceptance(run, sha, workflow)
    name = 'non-publishing-acceptance-' + run_id + '-' + str(run['run_attempt'])
    download_env = dict(os.environ)
    download_env.pop('PROTECTION_READ_TOKEN')
    subprocess.run(['gh', 'run', 'download', run_id, '--name', name, '--dir', 'accepted'],
                   env=download_env, check=True)
    root = Path('accepted')
    hashes = verify_assets(root, sha)
    fresh = verify_assets(Path('fresh'), sha)
    require(all(hashes[p + '.zip'] == fresh[p + '.zip'] for p in PROFILES),
            'fresh scan archive drift')
    manifest = sha256_file(root / 'dist/release-manifest.json')
    acceptance = read_json(root / 'acceptance.json')
    require(acceptance == {'status': 'PASS', 'publish': False, 'commit': sha,
                            'version': '1.0.0', 'manifest_sha256': manifest,
                            'independent_review': 'NOT_RUN'}, 'invalid acceptance record')
    statement = f'APPROVED {TAG} {sha} {run_id} {manifest} {review}'
    approvals = api(repo + '/actions/runs/' + os.environ['GITHUB_RUN_ID'] + '/approvals')
    check_environment(repo, approvals, {author, os.environ['GITHUB_ACTOR'],
                                       os.environ['GITHUB_TRIGGERING_ACTOR']}, statement)
    require(not any(t['name'] == TAG for t in pages(repo + '/tags'))
            and not any(r['tag_name'] == TAG for r in pages(repo + '/releases')),
            'version already exists')
    hashes['release-manifest.json'] = manifest
    draft = api(repo + '/releases', '-f', 'tag_name=' + TAG, '-f', 'target_commitish=' + sha,
                '-f', 'name=' + TAG, '-f', 'body=' + statement, '-F', 'draft=true')
    release_id = str(draft['id'])
    require(draft['draft'] and draft['target_commitish'] == sha
            and draft['tag_name'] == TAG and draft['body'] == statement, 'draft creation mismatch')
    for asset in hashes:
        url = 'https://uploads.github.com/' + repo + '/releases/' + release_id + '/assets?name=' + asset
        api(url, '-X', 'POST', '-H', 'Content-Type: application/octet-stream',
            '--input', str(root / 'dist' / asset))
    check_main(repo, sha)
    check_draft(repo, release_id, sha, hashes, statement)
    published = api(repo + '/releases/' + release_id, '-X', 'PATCH', '-F', 'draft=false',
                    '-f', 'target_commitish=' + sha, '-f', 'tag_name=' + TAG, '-f', 'body=' + statement)
    require(not published['draft'] and not published['prerelease']
            and published['tag_name'] == TAG and published['body'] == statement
            and api(repo + '/git/ref/tags/' + TAG)['object']['sha'] == sha,
            'published target mismatch')
    print(published['html_url'])


if __name__ == '__main__':
    main()
