#!/usr/bin/env python3
"""Assemble and reverify exact-commit candidate evidence; no release mutation."""
import argparse,json,re,subprocess,sys
from pathlib import Path
import scan_skill_package as gate
from verify_auxiliary_evidence import verify_advisory, verify_negative

ROOT=Path(__file__).resolve().parents[1]
def build(commit,dist,evidence,scanner):
    scanner_sha=gate.sha256_file(scanner)
    if not re.fullmatch('[0-9a-f]{40}',commit) or gate.run_git(ROOT,'rev-parse','HEAD').decode().strip()!=commit:
        raise ValueError('wrong exact commit')
    dist=Path(dist); evidence=Path(evidence)
    result={'status':'FAIL','commit':commit,'version':'1.0.0','profiles':{},'not_run':['semantic','JavaScript behavioral','native Windows/macOS','company platform','manual visual review','independent release approval']}
    try:
        for profile in gate.PROFILES:
            z=dist/f'{profile}.zip'; raw=evidence/profile; receipt=raw/'receipt.json'
            try:
                if json.loads(receipt.read_text())['archive']['profile']!=profile:raise ValueError('wrong receipt profile')
                failed=subprocess.run([sys.executable,str(ROOT/'scripts/scan_skill_package.py'),'verify',str(receipt),'--archive',str(z),'--commit',commit,'--version','1.0.0','--repo',str(ROOT),'--artifact-dir',str(raw),'--scanner-sha256',scanner_sha],check=False).returncode
                if failed:raise ValueError('receipt verification failed')
                result['profiles'][profile]={'status':'PASS','archive_sha256':gate.sha256_file(z),'receipt_sha256':gate.sha256_file(receipt),'bytes':z.stat().st_size}
            except Exception as e:
                result['profiles'][profile]={'status':'FAIL','detail':str(e)}
        for kind,file,verify in [('advisory',evidence/'advisory.json',verify_advisory),('negative_controls',evidence/'negative/summary.json',lambda path,sha:verify_negative(path,sha,scanner_sha))]:
            try:
                result[kind]=verify(file,commit)
            except Exception as e: result[kind]={'status':'FAIL','detail':str(e)}
        if all(v['status']=='PASS' for v in result['profiles'].values()) and all(result[k]['status']=='PASS' for k in ['advisory','negative_controls']):result['status']='PASS'
    finally:
        (dist/'security-evidence.json').write_text(json.dumps(result,indent=2)+'\n')
        manifest={'commit':commit,'version':'1.0.0','status':result['status'],'assets':{p.name:{'sha256':gate.sha256_file(p),'bytes':p.stat().st_size} for p in sorted(dist.iterdir()) if p.is_file() and p.name!='release-manifest.json'}}
        (dist/'release-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return result['status']=='PASS'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--commit',required=True);p.add_argument('--dist',required=True);p.add_argument('--evidence',required=True);p.add_argument('--scanner',required=True);a=p.parse_args();raise SystemExit(not build(a.commit,a.dist,a.evidence,a.scanner))
