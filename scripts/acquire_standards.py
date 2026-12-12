import json
import re
import shutil
from urllib.parse import quote
import httpx
from filelock import FileLock
from app.settings import ROOT,DATA
from scripts.reuse_sources import sha
from sources.acquire import download,add_snapshot
from validation.models import utc

def save(source_id,kind,version,url,license_ref,path,components=None):
    checksum=sha(path)
    immutable=DATA/'raw'/(source_id+'-'+checksum+path.suffix)
    if path.resolve()!=immutable.resolve():
        if not immutable.exists():shutil.copy2(path,immutable)
        if sha(immutable)!=checksum:raise ValueError('Saved immutable snapshot checksum mismatch')
        path=immutable
    m={'source_id':source_id,'source_url':url,'source_version':version,'retrieved_at':utc(),
      'content_sha256':checksum,'license_ref':license_ref,'snapshot_id':source_id+'-'+checksum,
      'kind':kind,'path':path.relative_to(DATA).as_posix(),'components':components or {}}
    p=DATA/'source_manifest.json'
    with FileLock(str(DATA/'manifest.lock'),timeout=30):
        rows=json.loads(p.read_text(encoding='utf-8'))
        rows=[r for r in rows if r['source_id']!=source_id]+[m]
        temp=p.with_suffix('.tmp');temp.write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
        temp.replace(p)
    return m

def top10(year):
    root=DATA/'raw'/f'owasp-{year}';root.mkdir(parents=True,exist_ok=True)
    with httpx.Client(timeout=60) as client:
        commit=client.get('https://api.github.com/repos/OWASP/Top10/commits/master');commit.raise_for_status()
        rev=commit.json()['sha']
        url=f'https://api.github.com/repos/OWASP/Top10/contents/{year}/docs/en?ref={rev}'
        response=client.get(url);response.raise_for_status()
        files=[f for f in response.json() if re.match(r'A(?:0[1-9]|10)[_:]'+year,f['name']) and f['name'].endswith('.md')]
        if len(files)!=10:raise ValueError(f'Expected ten official categories, found {len(files)}')
    categories=[];components={}
    for f in sorted(files,key=lambda x:x['name']):
        dest=root/f['name'];download(f['download_url'],dest,max_bytes=2_000_000)
        text=dest.read_text(encoding='utf-8-sig')
        # Official mapped-CWE section only; exclude incidental mentions elsewhere.
        heading=re.search(r'(?im)^##\s+.*(?:Mapped CWEs|List of Mapped CWEs).*$',text)
        section=text[heading.end():] if heading else ''
        section=re.split(r'(?m)^## ',section,maxsplit=1)[0]
        cwes=sorted(set(re.findall(r'CWE-[1-9][0-9]*',section)))
        title=next((x.lstrip('# ').strip() for x in text.splitlines() if x.startswith('# ')),f['name'][:-3])
        code=f['name'][:3]
        categories.append({'id':f'OWASP-{year}-{code}','title':title,'description':prevention(text),'cwe_mapping':cwes})
        components[f['name']]={'url':f['download_url'],'sha256':sha(dest),'local_path':dest.relative_to(DATA).as_posix()}
    target=root/'categories.json';target.write_text(json.dumps({'source_version':year,'categories':categories},ensure_ascii=False,indent=2),encoding='utf-8')
    return save('top10-'+year,'top10',year,f'https://github.com/OWASP/Top10/tree/{rev}/{year}/docs/en','CC-BY-SA-4.0',target,components)

def prevention(text):
    match=re.search(r'(?im)^##\s+How to Prevent[.:\s]*$',text)
    if not match:raise ValueError('Official prevention section not found')
    section=re.split(r'(?m)^## ',text[match.end():],maxsplit=1)[0]
    section=re.sub(r'```.*?```','',section,flags=re.S).strip()
    if not section:raise ValueError('Official prevention section is empty')
    return section[:6000]

def cvss():
    records=[];components={}
    for version in ('3.0','3.1','4.0'):
        url=f'https://www.first.org/cvss/v{version}/specification-document'
        p=DATA/'raw'/f'cvss-{version}.html';download(url,p,max_bytes=5_000_000)
        components[version]={'url':url,'sha256':sha(p)}
        records.append({'kind':'ReferenceDocument','key':'CVSS:'+version,'external_id':'CVSS:'+version,
          'title':'Common Vulnerability Scoring System '+version,'state':'PUBLISHED',
          'properties':{'version':version,'document_url':url,'document_sha256':sha(p),
            'interpretation':'Severity scoring specification; absence of a score is not zero'}})
    p=DATA/'raw/cvss-documents.json';p.write_text(json.dumps(records,indent=2),encoding='utf-8')
    return save('cvss','documents','3.0/3.1/4.0','https://www.first.org/cvss/','https://www.first.org/cvss/faq',p,components)

def asvs():
    return add_snapshot('asvs','asvs','5.0',
      'https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json',
      'CC-BY-SA-4.0','.json')

if __name__=='__main__':
    results=[]
    for name,fn in [('top10-2021',lambda:top10('2021')),('top10-2025',lambda:top10('2025')),('cvss',cvss),('asvs',asvs)]:
        try:
            m=fn();results.append({'source_id':name,'status':'DOWNLOADED','snapshot_id':m['snapshot_id']})
        except Exception as e:
            results.append({'source_id':name,'status':'FAILED','error_type':type(e).__name__,'error':str(e)[:300],'at':utc()})
        print(results[-1],flush=True)
    (ROOT/'reports/STANDARDS_ACQUISITION.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
