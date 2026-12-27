#!/usr/bin/env python3
"""Build deterministic profile ZIPs from exact Git blobs; no checkout data."""
import argparse, json, re, stat, zipfile
from pathlib import Path
import scan_skill_package as gate

ROOT=Path(__file__).resolve().parents[1]
def build(out, repo=ROOT, commit=None, profile='runtime'):
    repo=Path(repo).resolve(); out=Path(out)
    commit=commit or gate.run_git(repo,'rev-parse','HEAD').decode().strip()
    if not re.fullmatch('[0-9a-f]{40}',commit) or gate.run_git(repo,'rev-parse','HEAD').decode().strip()!=commit:
        raise ValueError('expected exact checkout commit')
    if gate.run_git(repo,'status','--porcelain').strip(): raise ValueError('dirty checkout')
    tree=gate.git_tree(repo,commit)
    paths=gate.expected_profile_paths(tree,profile,repo)
    if any(tree[p]['mode'] not in ('100644','100755') for p in paths): raise ValueError('nonregular git entry')
    blobs=gate.git_blobs(repo,[tree[p]['object'] for p in paths])
    out.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in paths:
            entry=zipfile.ZipInfo(gate.PREFIX+p,(2026,1,1,0,0,0))
            entry.create_system=3;entry.external_attr=(stat.S_IFREG|0o644)<<16
            entry.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(entry,blobs[tree[p]['object']])
    gate.inspect_zip(out,gate.load_config(gate.DEFAULT_CONFIG)['limits'])
    return {'profile':profile,'commit':commit,'sha256':gate.sha256_file(out),'size':out.stat().st_size,'members':len(paths)}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out');p.add_argument('--profile',choices=gate.PROFILES,required=True);p.add_argument('--commit',required=True);a=p.parse_args()
    print(json.dumps(build(a.out,commit=a.commit,profile=a.profile)))
