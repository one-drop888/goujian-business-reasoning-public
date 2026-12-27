"""Recompute advisory and negative-control results from retained raw reports."""
import datetime,json,tempfile,re
from pathlib import Path
import scan_skill_package as gate
import advisory_check as advisory
import negative_skill_fixture as code_fixture
import pdf_negative_fixture as pdf_fixture

def verify_advisory(path,commit):
    path=Path(path);r=gate.read_json(path)
    config,endpoint,timeout=advisory.load_config(advisory.DEFAULT_CONFIG)
    pdf=gate.ROOT/config['pdf_review']['parser_requirements']
    expected=advisory.deduplicate(advisory.parse_scanner_lock(advisory.DEFAULT_SCANNER_LOCK,config)+advisory.parse_pdf_parser_lock(pdf,config))
    req=path.parent/'osv-request.json';res=path.parent/'osv-response.json'
    q=json.loads(req.read_bytes(),object_pairs_hook=advisory.unique_object)
    raw=json.loads(res.read_bytes(),object_pairs_hook=advisory.unique_object)
    if not isinstance(raw,dict) or set(raw)!={'results'}:raise ValueError('unexpected OSV response fields')
    queries=[{'package':{'ecosystem':v['ecosystem'],'name':v['name']},'version':v['version']} for v in expected]
    osv=r['osv'];results=raw['results']
    age=(datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(osv['finished_at'])).total_seconds()
    if not (-60<=age<=86400 and r['status']=='PASS' and r['commit']==commit and r['coordinates']==expected and r['runtime_external_dependencies']==[] and r['sources']=={'scanner_lock':gate.sha256_file(advisory.DEFAULT_SCANNER_LOCK),'pdf_parser_lock':gate.sha256_file(pdf)} and osv['endpoint']==endpoint and osv['http_status']==200 and osv['query_count']==len(expected) and q=={'queries':queries} and osv['request_sha256']==gate.sha256_file(req) and osv['response_sha256']==gate.sha256_file(res) and osv['findings']==[] and isinstance(results,list) and len(results)==len(expected) and all(isinstance(x,dict) and not set(x)-{'vulns'} and x.get('vulns',[])==[] for x in results)):
        raise ValueError('advisory evidence invalid, stale, or nonzero')
    return {'status':'PASS','sha256':gate.sha256_file(path),'raw_request_sha256':gate.sha256_file(req),'raw_response_sha256':gate.sha256_file(res),'coordinates':len(expected)}

def verify_negative(path,commit,scanner_sha=None):
    path=Path(path);r=gate.read_json(path);config=gate.load_config(gate.DEFAULT_CONFIG)
    if r['status']!='PASS' or r['commit']!=commit or r['config_sha256']!=gate.sha256_file(gate.DEFAULT_CONFIG) or set(r['checks'])!={'dynamic','pdf'}:raise ValueError('invalid negative summary')
    for label,check in r['checks'].items():
        raw=path.parent/label;report=raw/'scanner.json';sarif=raw/'scanner.sarif'
        with tempfile.TemporaryDirectory() as t:
            fixture=Path(t)/label
            (code_fixture if label=='dynamic' else pdf_fixture).materialize(fixture)
            if gate.tree_digest(fixture)!=(check['fixture_sha256'],check['fixture_file_count']):raise ValueError('fixture identity mismatch')
            pdf_sha=gate.sha256_file(fixture/'pdf-negative-fixture.pdf') if label=='pdf' else None
        if not scanner_sha or check['scanner_binary_sha256']!=scanner_sha or not re.fullmatch('[0-9a-f]{64}',check['scanner_binary_sha256']) or check['stdout_sha256']!=gate.sha256_file(raw/'scanner.stdout.log') or check['stderr_sha256']!=gate.sha256_file(raw/'scanner.stderr.log'):raise ValueError('negative scanner evidence mismatch')
        parsed=gate.validate_scanner_report(gate.read_json(report),config);gate.validate_sarif(gate.read_json(sarif),len(parsed['findings']))
        findings=[f for f in parsed['findings'] if f['severity'].upper() in gate.BLOCKING_SEVERITIES]
        if check['status']!='PASS' or check['json_sha256']!=gate.sha256_file(report) or check['sarif_sha256']!=gate.sha256_file(sarif) or check['scanner_version']!=config['scanner']['version'] or check['scanner_exit_code']!=1 or not findings or check['blocking_findings']!=len(findings):raise ValueError('negative evidence mismatch')
        if label=='pdf':
            keywords={}
            for f in findings:
                if f['rule_id']=='PDF_STRUCTURAL_THREAT':keywords.update((f.get('metadata') or {}).get('detected_keywords') or {})
            facts=raw/'checker-facts.json';data=gate.read_json(facts)
            policy=gate.load_pdf_policy(gate.config_path(config['pdf_review']['policy']),config)
            if gate.validate_pdf_facts(data,policy,pdf_sha,config) is not False or check['checker_stdout_sha256']!=gate.sha256_file(raw/'checker.stdout.log') or check['checker_stderr_sha256']!=gate.sha256_file(raw/'checker.stderr.log'):raise ValueError('negative checker proof mismatch')
            if '/OpenAction' not in keywords or not {'/JS','/JavaScript'}&set(keywords) or check['checker_exit_code']!=1 or check['checker_facts_sha256']!=gate.sha256_file(facts) or data.get('status')!='FAIL' or check['pdf_sha256']!=pdf_sha or data.get('pdf',{}).get('sha256')!=pdf_sha or data.get('checker',{}).get('sha256')!=gate.sha256_file(gate.ROOT/'scripts/pdf_structural_check.py') or not data.get('process_limits',{}).get('bounded') or not {'ACTION_DICTIONARY','OPENACTION_SHAPE'}<={v['code'] for v in data.get('failures',[])}:raise ValueError('PDF negative evidence mismatch')
    return {'status':'PASS','sha256':gate.sha256_file(path)}
