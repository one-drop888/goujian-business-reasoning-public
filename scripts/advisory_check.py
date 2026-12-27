#!/usr/bin/env python3
"""Live public advisory checks for the release dependency graph.

Queries the public OSV batch API for the hash-locked scanner graph, the
isolated PDF parser. Business Reasoning has no external runtime dependencies. Only public
package coordinates and public advisory metadata are recorded; no private
content, credentials or model calls are involved.

Any service error, malformed response or known advisory fails the check. The
helper never upgrades, edits or installs a dependency.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
import scan_skill_package as gate
from calculate import unique_object

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / 'security/security-gate.json'
DEFAULT_SCANNER_LOCK = ROOT / 'security/requirements-lock.txt'
DEFAULT_PACKAGE_LOCK = ROOT / 'package-lock.json'
DEFAULT_REQUIREMENTS = ROOT / 'requirements-render.txt'
CHECK_NAME = 'GOUJIAN_PUBLIC_ADVISORY_CHECK'
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class AdvisoryFailure(Exception):
    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def fail(code, detail):
    raise AdvisoryFailure(code, detail)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def read_json(path, code='MALFORMED_JSON'):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        fail(code, '{}: {}'.format(path, error))


def load_config(path):
    config = read_json(path, 'INVALID_CONFIG')
    advisory = config.get('advisory')
    if not isinstance(advisory, dict):
        fail('INVALID_CONFIG', 'advisory section is missing')
    endpoint = advisory.get('osv_endpoint')
    if not isinstance(endpoint, str) or not endpoint.startswith('https://'):
        fail('INVALID_CONFIG', 'advisory osv_endpoint must be an HTTPS URL')
    timeout = advisory.get('timeout_seconds')
    if not isinstance(timeout, int) or timeout <= 0:
        fail('INVALID_CONFIG', 'advisory timeout_seconds must be a positive integer')
    return config, endpoint, timeout


def parse_scanner_lock(path, config):
    sys.path.insert(0, str(ROOT / 'scripts'))
    import scan_skill_package as gate  # shared strict lock parser

    try:
        lock = gate.load_lock(Path(path), config)
    except gate.GateFailure as error:
        fail('INVALID_SCANNER_LOCK', error.detail)
    text = Path(path).read_text(encoding='utf-8')
    coordinates = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.match(r'^([A-Za-z0-9_.-]+)==([^\s;]+)', line)
        if match:
            name, version = match.groups()
            coordinates.append({
                'ecosystem': 'PyPI', 'name': name, 'version': version,
                'source': 'scanner-lock',
            })
    if len(coordinates) != lock['packages']:
        fail('INVALID_SCANNER_LOCK', 'scanner lock coordinate count changed')
    return coordinates


def parse_pdf_parser_lock(path, config):
    sys.path.insert(0, str(ROOT / 'scripts'))
    import scan_skill_package as gate  # shared strict lock/policy parsers

    expected = ROOT / config['pdf_review']['parser_requirements']
    if Path(path).resolve() != expected.resolve():
        fail('INVALID_PDF_PARSER_LOCK',
             'PDF parser lock is not the single file referenced by the gate config')
    policy_path = ROOT / config['pdf_review']['policy']
    try:
        policy = gate.load_pdf_policy(policy_path, config)
        lock = gate.load_pdf_parser_lock(Path(path), policy)
    except gate.GateFailure as error:
        fail('INVALID_PDF_PARSER_LOCK', error.detail)
    return [{
        'ecosystem': 'PyPI', 'name': lock['package'], 'version': lock['version'],
        'source': 'pdf-parser-lock',
    }]


def deduplicate(coordinates):
    seen = {}
    for item in coordinates:
        key = (item['ecosystem'], item['name'], item['version'])
        seen.setdefault(key, item)
    return [seen[key] for key in sorted(seen)]


def query_osv(coordinates, endpoint, timeout, transport=None, evidence=None):
    queries = [
        {'commit': item['commit']} if item['ecosystem'] == 'Git' else {
            'package': {'ecosystem': item['ecosystem'], 'name': item['name']},
            'version': item['version'],
        } for item in coordinates
    ]
    body = json.dumps({'queries': queries}, sort_keys=True).encode('utf-8')
    request = urllib.request.Request(
        endpoint, data=body, method='POST',
        headers={'Content-Type': 'application/json', 'Accept': 'application/json'})
    started = utc_now()
    begin = time.monotonic()
    try:
        if transport is not None:
            status, raw = transport(request, timeout)
        else:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        fail('ADVISORY_SERVICE_ERROR',
             'OSV returned HTTP {}: {}'.format(error.code, error.reason))
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        fail('ADVISORY_SERVICE_ERROR', 'OSV request failed: {}'.format(error))
    elapsed_ms = int((time.monotonic() - begin) * 1000)
    finished = utc_now()
    if not isinstance(status, int) or status != 200:
        fail('ADVISORY_SERVICE_ERROR', 'OSV returned HTTP {}'.format(status))
    try:
        payload = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except (UnicodeDecodeError, ValueError):
        fail('ADVISORY_MALFORMED_RESPONSE', 'OSV response is not valid JSON')
    if evidence is not None:
        evidence.mkdir(parents=True,exist_ok=True)
        (evidence/'osv-request.json').write_bytes(body)
        (evidence/'osv-response.json').write_bytes(raw)
    if not isinstance(payload, dict) or set(payload) != {'results'}:
        fail('ADVISORY_MALFORMED_RESPONSE', 'OSV response must contain only results')
    results = payload['results']
    if not isinstance(results, list) or len(results) != len(queries):
        fail('ADVISORY_MALFORMED_RESPONSE',
             'OSV response does not match the submitted query count')
    findings = []
    for coordinate, result in zip(coordinates, results):
        if not isinstance(result, dict) or set(result)-{'vulns'}:
            fail('ADVISORY_MALFORMED_RESPONSE', 'OSV result entry is not an object')
        vulns = result.get('vulns', [])
        if not isinstance(vulns, list):
            fail('ADVISORY_MALFORMED_RESPONSE', 'OSV vulns entry is not a list')
        for vuln in vulns:
            if not isinstance(vuln, dict) or not vuln.get('id'):
                fail('ADVISORY_MALFORMED_RESPONSE', 'OSV advisory has no id')
            findings.append({
                'ecosystem': coordinate['ecosystem'],
                'name': coordinate['name'],
                'version': coordinate['version'],
                'advisory_id': vuln.get('id'),
                'aliases': vuln.get('aliases') or [],
                'summary': vuln.get('summary'),
            })
    return {
        'endpoint': endpoint,
        'started_at': started,
        'finished_at': finished,
        'elapsed_ms': elapsed_ms,
        'http_status': status,
        'query_count': len(queries),
        'request_sha256': sha256_bytes(body),
        'response_sha256': sha256_bytes(raw),
        'findings': findings,
    }


def main(argv=None):
    parser=argparse.ArgumentParser(description="Live OSV audit of isolated scanner and PDF parser; no runtime packages")
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args(argv)
    report={'status':'FAIL','check':CHECK_NAME,'created_at':utc_now()}
    try:
        config,endpoint,timeout=load_config(DEFAULT_CONFIG)
        if endpoint!='https://api.osv.dev/v1/querybatch':fail('INVALID_CONFIG','unexpected OSV endpoint')
        pdf=ROOT/config['pdf_review']['parser_requirements']
        coordinates=deduplicate(parse_scanner_lock(DEFAULT_SCANNER_LOCK,config)+parse_pdf_parser_lock(pdf,config))
        osv=query_osv(coordinates,endpoint,timeout,evidence=args.out.parent)
        report.update({'commit':gate.run_git(ROOT,'rev-parse','HEAD').decode().strip(),'status':'FAIL' if osv['findings'] else 'PASS','coordinates':coordinates,'osv':osv,'sources':{'scanner_lock':sha256_file(DEFAULT_SCANNER_LOCK),'pdf_parser_lock':sha256_file(pdf)},'runtime_external_dependencies':[]})
    except Exception as e:
        report['failure']=str(e)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status']}))
    return 0 if report['status']=='PASS' else 1
if __name__=='__main__':
    raise SystemExit(main())
