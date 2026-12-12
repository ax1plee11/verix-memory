"""Copy only required reference snapshots. Never reuse secrets, executables or live graph."""
import hashlib
import json
import re
import shutil
from pathlib import Path
from app.settings import ROOT,DATA
from validation.models import utc,official_url

def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def reuse(old):
    old=Path(old).resolve(); target=DATA/'raw'; target.mkdir(parents=True,exist_ok=True)
    selected={}; reports=[]
    for p in (old/'content/sources/manifests').glob('*.json'):
        m=json.loads(p.read_text(encoding='utf-8-sig'))
        s=m.get('source'); version=str(m.get('source_version',''))
        kind={'NVD_FEED':'nvd','FIRST_EPSS':'epss','CISA_KEV':'kev','MITRE_CWE':'cwe','OWASP_TOP10':'top10'}.get(s)
        if str(s).startswith('OWASP_ASVS') and 'flat' in str(m.get('snapshot','')): kind='asvs'
        if not kind or (kind=='nvd' and not re.fullmatch('[0-9]{4}',version)): continue
        key=(kind,version if kind in {'nvd','top10'} else '')
        if key not in selected or m.get('fetched_at','')>selected[key][0].get('fetched_at',''):
            selected[key]=(m,p)
    for (kind,_),(m,p) in sorted(selected.items()):
        source=(old/m['snapshot']).resolve()
        if not source.is_relative_to(old/'content/sources/snapshots'): raise ValueError('Unsafe legacy path')
        actual=sha(source)
        if actual!=m['sha256']: raise ValueError(f'Legacy checksum mismatch: {source.name}')
        official_url(m['url'])
        dest=target/source.name
        if not dest.exists(): shutil.copy2(source,dest)
        if sha(dest)!=actual: raise ValueError('Copy checksum mismatch')
        source_id=kind+('-'+str(m['source_version']) if kind in {'nvd','top10'} else '')
        normalized={'source_id':source_id,'source_url':m['url'],'source_version':str(m['source_version']),
          'retrieved_at':m['fetched_at'],'content_sha256':actual,'license_ref':m.get('license_id','REVIEW_REQUIRED'),
          'snapshot_id':source_id+'-'+actual,'kind':kind,'path':dest.relative_to(DATA).as_posix(),
          'legacy_path':str(source),'legacy_manifest':str(p),'copied_at':utc(),
          'legacy_claimed_count':m.get('records_count'),'derived':kind=='top10'}
        reports.append(normalized)
    (DATA/'source_manifest.json').write_text(json.dumps(reports,ensure_ascii=False,indent=2),encoding='utf-8')
    (ROOT/'reports').mkdir(exist_ok=True)
    shutil.copy2(DATA/'source_manifest.json',ROOT/'reports/REUSE_MANIFEST.json')
    print(json.dumps({'copied_snapshots':len(reports),'bytes':sum((DATA/m['path']).stat().st_size for m in reports)}),flush=True)

if __name__=='__main__':
    import sys
    reuse(sys.argv[1])
