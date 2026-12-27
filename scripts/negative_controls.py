#!/usr/bin/env python3
"""Execute the pinned scanner against inert, generated negative fixtures only."""
import argparse,json,tempfile,subprocess,sys
from pathlib import Path
import scan_skill_package as gate
import negative_skill_fixture as code_fixture
import pdf_negative_fixture as pdf_fixture

def run(out,scanner):
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    config=gate.load_config(gate.DEFAULT_CONFIG)
    result={'status':'FAIL','commit':gate.run_git(gate.ROOT,'rev-parse','HEAD').decode().strip(),'config_sha256':gate.sha256_file(gate.DEFAULT_CONFIG),'checks':{}}
    try:
        with tempfile.TemporaryDirectory() as t:
            for label,module in [('dynamic',code_fixture),('pdf',pdf_fixture)]:
                target=Path(t)/label
                module.materialize(target)
                fixture_hash,fixture_count=gate.tree_digest(target)
                dest=out/label;dest.mkdir()
                scan=gate.run_scanner(scanner,target,dest,config,config['limits']['scan_timeout_seconds'])
                parsed=gate.validate_scanner_report(gate.read_json(scan['json_path']),config)
                gate.validate_sarif(gate.read_json(scan['sarif_path']),len(parsed['findings']))
                findings=[f for f in parsed['findings'] if f['severity'].upper() in gate.BLOCKING_SEVERITIES]
                if scan['status']!='completed' or scan['exit_code']!=1 or not findings:
                    raise ValueError('real negative control not blocked: '+label)
                if gate.tree_digest(target)!=(fixture_hash,fixture_count):raise ValueError('negative fixture changed during scan')
                check={'fixture_sha256':fixture_hash,'fixture_file_count':fixture_count,'scanner_binary_sha256':scan['binary_sha256'],'stdout_sha256':gate.sha256_bytes(scan['stdout']),'stderr_sha256':gate.sha256_bytes(scan['stderr']),'status':'PASS','blocking_findings':len(findings),'json_sha256':gate.sha256_file(scan['json_path']),'sarif_sha256':gate.sha256_file(scan['sarif_path']),'scanner_exit_code':scan['exit_code'],'scanner_version':scan['version']}
                if label=='pdf':
                    pdf=target/'pdf-negative-fixture.pdf'
                    keywords={}
                    for f in findings:
                        if f['rule_id']=='PDF_STRUCTURAL_THREAT': keywords.update((f.get('metadata') or {}).get('detected_keywords') or {})
                    if '/OpenAction' not in keywords or not ({'/JS','/JavaScript'} & set(keywords)):raise ValueError('PDF negative control missing exact structural keywords')
                    facts=dest/'checker-facts.json'
                    command=[sys.executable,str(gate.ROOT/'scripts/pdf_structural_check.py'),'--pdf',str(pdf),'--expected-sha256',gate.sha256_file(pdf),'--policy',str(gate.ROOT/'security/pdf-structural-policy.json'),'--out',str(facts)]
                    status,stdout,stderr,outcome=gate.run_bounded(command,dest,gate.scanner_environment(config,dest/'checker-env'),config['pdf_review']['timeout_seconds'],limits={'memory_bytes':config['pdf_review']['memory_bytes'],'cpu_seconds':config['pdf_review']['cpu_seconds']})
                    gate.write_bytes(dest/'checker.stdout.log',stdout);gate.write_bytes(dest/'checker.stderr.log',stderr)
                    raw=gate.read_json(facts);codes={r['code'] for r in raw.get('failures',[])}
                    if outcome!='completed' or status!=1 or raw.get('status')!='FAIL' or not {'ACTION_DICTIONARY','OPENACTION_SHAPE'}<=codes:raise ValueError('PDF structural checker failed negative-control contract')
                    policy=gate.load_pdf_policy(gate.config_path(config['pdf_review']['policy']),config)
                    if gate.validate_pdf_facts(raw,policy,gate.sha256_file(pdf),config) is not False:raise ValueError('negative checker did not fail')
                    check.update({'checker_stdout_sha256':gate.sha256_bytes(stdout),'checker_stderr_sha256':gate.sha256_bytes(stderr),'checker_exit_code':status,'checker_facts_sha256':gate.sha256_file(facts),'pdf_sha256':gate.sha256_file(pdf)})
                result['checks'][label]=check
            result['status']='PASS'
    except Exception as e:result['failure']=str(e)
    (out/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    return result['status']=='PASS'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--scanner',required=True);p.add_argument('--out',required=True);a=p.parse_args();raise SystemExit(not run(a.out,a.scanner))
