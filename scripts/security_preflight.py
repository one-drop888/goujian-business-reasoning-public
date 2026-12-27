#!/usr/bin/env python3
"""Business Reasoning preflight: strict text-only archive, exact profile, offline runtime AST."""
import argparse, ast, json, re, tempfile
from pathlib import Path, PurePosixPath
import scan_skill_package as gate

TEXT_EXT={'.md','.json','.py','.yml','.yaml','.txt'}
TEXT_NAMES={'LICENSE','.gitignore'}
MODULES={'hashlib','json','sys','fractions','math','decimal','calculate','re','unicodedata','csv','io','collections','datetime','statistics'}
MODULE_ATTRS={'hashlib':{'sha256'},'json':{'dumps','loads'},'sys':{'stdin','exit'},'re':{'compile','fullmatch'},'unicodedata':{'category'},'csv':{'Error','reader'},'io':{'StringIO'}}
FROM_NAMES={'decimal':{'Decimal'},'fractions':{'Fraction'},'math':{'gcd'},'collections':{'Counter','defaultdict'},'datetime':{'date'},'statistics':{'median'},'calculate':{'Invalid','require','fields','number','row_id','label','unique_object','constant'}}
BLOCK={'eval','exec','compile','__import__','open','getattr','setattr','delattr','globals','locals','vars','breakpoint','input','memoryview'}
RUNTIME={'scripts/business_models.py','scripts/data_analysis.py','scripts/calculate.py'}
DEVELOPMENT={'scripts/scan_skill_package.py','scripts/pdf_structural_check.py','scripts/pdf_negative_fixture.py','scripts/negative_skill_fixture.py','scripts/advisory_check.py','scripts/package_runtime.py','scripts/security_preflight.py','scripts/negative_controls.py','scripts/release_evidence.py','scripts/verify_auxiliary_evidence.py','tests/test_business_models.py','tests/test_data_analysis.py','tests/test_calculate.py','tests/test_scan_skill_package.py','tests/test_security_port.py','docs/phase1/validate_fixtures.py'}

DEVELOPMENT.add('scripts/publish_release.py')

def inspect(archive,profile):
    result={'profile':profile,'sha256':gate.sha256_file(archive),'status':'FAIL','violations':[]}
    try:
        config=gate.load_config(gate.DEFAULT_CONFIG)
        if archive.stat().st_size>config['limits']['max_archive_bytes']:raise ValueError('archive too large')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'extracted'
            gate.extract_zip(archive,root,config['limits'])
            paths={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
            manifest=json.loads((root/'distribution/runtime-manifest.json').read_text())
            if profile!='source':
                expected=set(manifest['runtime_files'])
                if profile=='showcase':expected|=set(manifest['showcase_files'])
                if paths!=expected:raise ValueError('profile manifest mismatch')
            if not RUNTIME<=paths:raise ValueError('missing runtime tools')
            package=json.loads((root/'package.json').read_text())
            if package!={'name':'goujian-business-reasoning','version':'1.0.0','private':True,'description':'Commercial research, data analysis and decision engine','license':'Apache-2.0'}:raise ValueError('invalid package metadata')
            for name in sorted(paths):
                p=root/name
                if p.name not in TEXT_NAMES and p.suffix.lower() not in TEXT_EXT:raise ValueError('non-text file type: '+name)
                # No alternate skill entries, private path, opaque binary, or NUL.
                text=p.read_text(encoding='utf-8')
                if '\x00' in text or text.lstrip().startswith('%PDF-') or '%PDF-' in text[:1024] and p.suffix!='.py':raise ValueError('opaque or disguised PDF/binary content')
                if re.search(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16}',text):raise ValueError('credential-like material: '+name)
                if p.suffix=='.py':
                    syntax=ast.parse(text,filename=name)
                    if name not in RUNTIME|DEVELOPMENT:raise ValueError('unreviewed Python entry: '+name)
                    if any(isinstance(n,ast.Name) and n.id in {'eval','exec','__import__'} for n in ast.walk(syntax)):raise ValueError('active dynamic execution: '+name)
                if name in RUNTIME:
                    parents={child:parent for parent in ast.walk(syntax) for child in ast.iter_child_nodes(parent)}
                    for node in ast.walk(syntax):
                        if isinstance(node,ast.Import) and any(a.name not in MODULE_ATTRS or a.asname is not None for a in node.names):raise ValueError('runtime import outside allowlist: '+name)
                        if isinstance(node,ast.ImportFrom) and (node.level or node.module not in FROM_NAMES or any(a.name not in FROM_NAMES[node.module] or a.asname is not None for a in node.names)):raise ValueError('runtime import outside allowlist: '+name)
                        if isinstance(node,ast.Name) and (node.id in BLOCK or node.id.startswith('__') and node.id!='__name__'):raise ValueError('runtime dynamic or file execution: '+name)
                        if isinstance(node,ast.Name) and node.id in MODULE_ATTRS:
                            parent=parents.get(node)
                            if not isinstance(parent,ast.Attribute) or parent.value is not node or parent.attr not in MODULE_ATTRS[node.id] or not isinstance(node.ctx,ast.Load) or not isinstance(parent.ctx,ast.Load):raise ValueError('unsafe module reference: '+name)
                        if isinstance(node,ast.Attribute) and (node.attr.startswith('__') or node.attr in {'system','popen','spawn','fork','connect','urlopen','environ','write_text','write_bytes','unlink','remove','modules','meta_path','path_hooks','settrace','setprofile','load_module','exec_module'}):raise ValueError('unsafe runtime attribute: '+name)
            skill=(root/'SKILL.md').read_text()
            lines=skill.splitlines()
            if not lines or lines[0]!='---' or '---' not in lines[1:]:raise ValueError('invalid skill frontmatter')
            header=lines[1:lines[1:].index('---')+1]
            fields={}
            for line in header:
                key,sep,value=line.partition(':')
                if not sep or key in fields or key not in {'name','description'} or not value.strip():raise ValueError('invalid skill metadata')
                fields[key]=value.strip()
            if fields.get('name')!='goujian-business-reasoning' or set(fields)!={'name','description'}:raise ValueError('invalid skill entry')
            # Package version stays in exact package.json, not unsupported skill frontmatter keys.
        result['status']='PASS'
    except Exception as e:
        result['violations'].append({'code':'PREFLIGHT_REJECTED','detail':str(e)})
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive',type=Path);p.add_argument('--profile',required=True,choices=gate.PROFILES);p.add_argument('--json',required=True,type=Path);args=p.parse_args()
    result=inspect(args.archive,args.profile);args.json.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result));raise SystemExit(result['status']!='PASS')
