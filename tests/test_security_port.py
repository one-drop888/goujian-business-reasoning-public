"""Independent package identity negative controls (not real scanner)."""
import json,sys,tempfile,unittest,zipfile,stat
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import scan_skill_package as gate
import security_preflight as preflight
import verify_auxiliary_evidence as aux
import advisory_check as advisory
import publish_release as release
from unittest.mock import patch
class Port(unittest.TestCase):
    def make_zip(self,folder,extra=None,replace=None,mode=0o644,stamp=(2026,1,1,0,0,0)):
        path=Path(folder)/'x.zip'
        manifest=json.loads((ROOT/'distribution/runtime-manifest.json').read_text())
        files={p:(ROOT/p).read_bytes() for p in manifest['runtime_files']}
        files.update(extra or {});files.update(replace or {})
        with zipfile.ZipFile(path,'w') as z:
            for name,data in files.items():
                info=zipfile.ZipInfo(gate.PREFIX+name,stamp);info.create_system=3;info.external_attr=(stat.S_IFREG|mode)<<16
                z.writestr(info,data)
        return path
    def assert_blocked(self,**kw):
        with tempfile.TemporaryDirectory() as t:self.assertEqual(preflight.inspect(self.make_zip(t,**kw),'runtime')['status'],'FAIL')
    def test_valid(self):
        with tempfile.TemporaryDirectory() as t:self.assertEqual(preflight.inspect(self.make_zip(t),'runtime')['status'],'PASS')
    def test_mode(self):self.assert_blocked(mode=0o755)
    def test_time(self):self.assert_blocked(stamp=(2025,1,1,0,0,0))
    def test_extra(self):self.assert_blocked(extra={'untracked.md':b'hello'})
    def test_disguised_pdf(self):self.assert_blocked(replace={'references/model-guide.md':b'%PDF-1.4\nmock'})
    def test_duplicate_frontmatter(self):self.assert_blocked(replace={'SKILL.md':b'---\nname: goujian-business-reasoning\nname: other\ndescription: x\n---\n'})
    def test_eval_alias(self):self.assert_blocked(replace={'scripts/calculate.py':b'f=eval\n'})
    def test_sys_module(self):self.assert_blocked(replace={'scripts/calculate.py':b'import sys\nf=sys.modules\n'})
    def test_imported_open(self):self.assert_blocked(replace={'scripts/calculate.py':b'from io import open as f\n'})
    def test_builtins(self):self.assert_blocked(replace={'scripts/calculate.py':b'x=__builtins__\n'})
    def test_module_alias(self):self.assert_blocked(replace={'scripts/calculate.py':b'import sys\nf=sys\n'})
    def test_secret(self):self.assert_blocked(replace={'references/model-guide.md':b'-----BEGIN '+b'PRIVATE KEY-----'})
    def test_naked_auxiliary_status(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'receipt.json';p.write_text('{"status":"PASS"}')
            for verify in (aux.verify_advisory,aux.verify_negative):
                with self.assertRaises(Exception):verify(p,'0'*40)
    def test_error_shaped_advisory(self):
        for response in (b'{"results":[{"error":"bad"}]}',
                         b'{"results":[{"vulns":[{"id":"bad"}],"vulns":[]}]}'):
            with self.assertRaises(advisory.AdvisoryFailure):
                advisory.query_osv([{'ecosystem':'PyPI','name':'fixture','version':'1'}],
                                   'https://api.osv.dev/v1/querybatch',1,transport=lambda *x:(200,response))
class Publication(unittest.TestCase):
    def test_protection(self):
        checks = [{'context': name, 'app_id': 15368} for name in release.REQUIRED]
        protection = dict(required_status_checks=dict(strict=True, checks=checks),
                          required_pull_request_reviews=dict(required_approving_review_count=0,
                              dismiss_stale_reviews=True),
                          enforce_admins=dict(enabled=True), allow_force_pushes=dict(enabled=False),
                          allow_deletions=dict(enabled=False))
        release.check_protection(protection)
        for name in ('allow_deletions', 'allow_force_pushes', 'enforce_admins'):
            with self.assertRaises(ValueError):
                release.check_protection(protection | {name:dict(enabled=name != 'enforce_admins')})
        checks[0]['app_id'] = 1
        with self.assertRaises(ValueError):
            release.check_protection(protection)

    def test_acceptance_identity(self):
        run = dict(workflow_id=1, path='.github/workflows/release.yml', head_branch='main',
                   head_sha='a'*40, event='workflow_dispatch', conclusion='success')
        release.check_acceptance(run, 'a'*40, 1)
        for key in run:
            with self.assertRaises(ValueError):
                release.check_acceptance(run | {key:'other'}, 'a'*40, 1)

    def test_owner_review(self):
        head = 'a'*40
        comment = dict(body=f'CODEX-REVIEW {head} ' + 'b'*64,
                       author_association='OWNER', user=dict(type='User', login='owner'))
        with patch.object(release, 'api', return_value=dict(owner=dict(login='owner'))), \
                patch.object(release, 'pages', return_value=[comment]) as pages:
            self.assertEqual(release.check_review('repo', 1, head), 'owner')
            for changed in [dict(body='CODEX-REVIEW revoked'), dict(user=dict(type='User', login='other'))]:
                pages.return_value = [comment | changed]
                with self.assertRaises(ValueError):
                    release.check_review('repo', 1, head)
            pages.return_value = [comment]
            with self.assertRaises(ValueError):
                release.check_review('repo', 1, 'c'*40)

    def test_owner_approval(self):
        approval = dict(state='approved', comment='exact', user=dict(type='User', login='reviewer'),
                        environments=[dict(name=release.ENVIRONMENT)])
        release.check_approval([approval], 'reviewer', 'exact')
        for owner, statement in [('owner', 'exact'), ('reviewer', 'drift')]:
            with self.assertRaises(ValueError):
                release.check_approval([approval], owner, statement)

    def test_existing_tag_and_digest_drift(self):
        draft = dict(draft=True, tag_name=release.TAG, target_commitish='a'*40,
                     body='approved', prerelease=False)
        asset = dict(name='source.zip', state='uploaded', digest='sha256:abc')
        with patch.object(release, 'api', return_value=draft), patch.object(release, 'pages') as pages:
            pages.side_effect = [[asset], [], [asset], [dict(name=release.TAG)], [asset]]
            release.check_draft('repo', 1, 'a'*40, {'source.zip':'abc'}, 'approved')
            with self.assertRaises(ValueError):
                release.check_draft('repo', 1, 'a'*40, {'source.zip':'abc'}, 'changed')
            with self.assertRaises(ValueError):
                release.check_draft('repo', 1, 'a'*40, {'source.zip':'abc'}, 'approved')
            with self.assertRaises(ValueError):
                release.check_draft('repo', 1, 'a'*40, {'source.zip':'wrong'}, 'approved')

if __name__=='__main__':unittest.main()
