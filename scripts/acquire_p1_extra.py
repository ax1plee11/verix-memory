import json
import re
import zipfile
from datetime import datetime,timezone
import httpx
from app.settings import ROOT,DATA
from sources.acquire import download
from scripts.acquire_standards import save
from scripts.reuse_sources import sha
from validation.models import CVE,digest,utc

def derived(sid,records,url,version,license_ref,components):
    p=DATA/'raw'/(sid+'.building.json');p.write_text(json.dumps(records,ensure_ascii=False,indent=2),encoding='utf-8')
    immutable=p.parent/(sid+'-'+sha(p)+'.json');p.replace(immutable)
    return save(sid,'documents',version,url,license_ref,immutable,components)

def nist():
    url='https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json'
    p=DATA/'raw/nist-csf-original.json';download(url,p)
    d=json.loads(p.read_text(encoding='utf-8'))['catalog'];records=[]
    def walk(items,parent=None):
        for i in items:
            identifier=i['id'];key='NIST-CSF:2.0:'+identifier
            statements=[]
            def parts(xs):
                for x in xs:
                    if x.get('prose'):statements.append(x['prose'])
                    parts(x.get('parts',[]))
            parts(i.get('parts',[]))
            records.append({'kind':'Control','key':key,'external_id':identifier,'title':i.get('title',identifier),
              'description':' '.join(statements)[:30000],
              'state':'WITHDRAWN' if any(p.get('name')=='status' and p.get('value')=='withdrawn' for p in i.get('props',[])) else 'PUBLISHED',
              'properties':{'framework':'NIST-CSF','version':'2.0','oscal_version':d['metadata']['version'],
                'control_class':i.get('class')},
              'links':[{'type':'PART_OF','target_id':'NIST-CSF:2.0:'+parent}] if parent else []})
            walk(i.get('groups',[]),identifier);walk(i.get('controls',[]),identifier)
    walk(d.get('groups',[]));walk(d.get('controls',[]))
    return derived('nist-csf',records,url,'2.0','https://www.nist.gov/open/license',{'original':{'sha256':sha(p),'path':str(p.relative_to(DATA))}})

def debian():
    url='https://security-tracker.debian.org/tracker/data/json';p=DATA/'raw/debian-original.json';download(url,p)
    data=json.loads(p.read_text(encoding='utf-8'));records=[]
    branches={'bookworm','trixie'}
    for package,advisories in data.items():
        for identifier,a in advisories.items():
            if not CVE.fullmatch(identifier):continue
            releases={k:v for k,v in a.get('releases',{}).items() if k in branches}
            if not releases:continue
            key='DEBIAN:'+package+':'+identifier
            records.append({'kind':'Advisory','key':key,'external_id':key,'title':identifier,'state':'PUBLISHED',
              'properties':{'package':package,'releases':releases,'selected_branches':sorted(branches)},
              'links':[{'type':'REFERS_TO','target_id':identifier}]})
    return derived('debian',records,url,'branches-bookworm-trixie','https://www.debian.org/license',{'original_sha256':sha(p)})

def alpine():
    index=DATA/'raw/alpine-releases.json';download('https://alpinelinux.org/releases.json',index)
    data=json.loads(index.read_text(encoding='utf-8'));records=[];components={};today=datetime.now(timezone.utc).date().isoformat()
    for branch in data.get('release_branches',[]):
        name=branch.get('rel_branch','');eol=branch.get('eol_date','')
        if not re.fullmatch(r'v[0-9]+\.[0-9]+',name) or eol<today:continue
        for repo in ('main','community'):
            repo_info=next((x for x in branch.get('repos',[]) if x.get('name')==repo),None)
            if repo_info is None or repo_info.get('eol_date',eol)<today:continue
            url=f'https://secdb.alpinelinux.org/{name}/{repo}.json';p=DATA/'raw'/f'alpine-{name}-{repo}.json'
            try:download(url,p)
            except httpx.HTTPStatusError:continue
            d=json.loads(p.read_text(encoding='utf-8'));components[name+'-'+repo]={'url':url,'sha256':sha(p)}
            for package in d.get('packages',[]):
                pkg=package['pkg']
                for version,advisories in pkg.get('secfixes',{}).items():
                    for advisory in advisories:
                        for identifier in re.findall(r'CVE-[0-9]{4}-[0-9]{4,}',advisory):
                            key='ALPINE:'+name+':'+repo+':'+pkg['name']+':'+identifier+':'+version
                            records.append({'kind':'Advisory','key':key,'external_id':key,'title':identifier,'state':'PUBLISHED',
                              'properties':{'branch':name,'repository':repo,'package':pkg['name'],'fixed_version':version,'branch_eol':eol},
                              'links':[{'type':'REFERS_TO','target_id':identifier}]})
    if not records:raise ValueError('No supported branch records')
    return derived('alpine',records,'https://secdb.alpinelinux.org/','supported-branches-'+today,'https://alpinelinux.org/about.html',components)

def defense_cards(cached=False):
    p=DATA/'raw/owasp-cheatsheets.zip'
    if cached:
        with zipfile.ZipFile(p) as z:rev=z.namelist()[0].strip('/').split('-',1)[1]
    else:
        with httpx.Client(timeout=60) as client:
            r=client.get('https://api.github.com/repos/OWASP/CheatSheetSeries/commits/master');r.raise_for_status();rev=r.json()['sha']
        url=f'https://codeload.github.com/OWASP/CheatSheetSeries/zip/{rev}'
        download(url,p)
    records=[];components={};topics=set()
    with zipfile.ZipFile(p) as z:
        for info in sorted(z.infolist(),key=lambda i:i.filename):
            if '/cheatsheets/' not in info.filename or not info.filename.endswith('.md'):continue
            topic=info.filename.rsplit('/',1)[1][:-3]
            if re.search(r'(?i)(attack|abuse|threat_model|test)',topic):continue
            text=z.read(info).decode('utf-8-sig');text=re.sub(r'```.*?```','',text,flags=re.S)
            source=f'https://github.com/OWASP/CheatSheetSeries/blob/{rev}/cheatsheets/{topic}.md'
            added=0
            for section in re.split(r'(?m)^## ',text)[1:]:
                heading,_,prose=section.partition('\n')
                if not re.search(r'(?i)(prevent|defen|recommend|validat|configur|protect|secur|mitigat|control|implement|password|authenticat|authoriz|logging|encod|cryptograph|encrypt|best practice|storage|session|cookie|transport|TLS|certificate|key management|rate limit|header|CSP|injection|XSS)',heading):continue
                prose=re.split(r'(?m)^#{1,4} ',prose)[0]
                prose=re.sub(r'<[^>]+>','',prose).strip()
                if len(prose)<80:continue
                anchor=re.sub(r'[^a-z0-9 -]','',heading.lower()).replace(' ','-')
                key='OWASP-DEFENSE:'+topic+':'+digest(heading)[:16]
                records.append({'kind':'ReferenceDocument','key':key,'external_id':key,'title':heading[:2000],
                  'description':prose[:2000],'state':'PUBLISHED','properties':{'topic':topic,'version':rev,
                    'document_url':source+'#'+anchor,'license':'CC-BY-SA-4.0','attribution':'OWASP Cheat Sheet Series contributors'}})
                topics.add(topic);added+=1
                if added>=12:break
            components[topic]={'source_url':source,'sha256':__import__('hashlib').sha256(z.read(info)).hexdigest()}
    if len(records)<200 or len(topics)<20:raise ValueError(f'Insufficient cards/topics: {len(records)}/{len(topics)}')
    return derived('defense-cards',records,'https://github.com/OWASP/CheatSheetSeries',rev,'CC-BY-SA-4.0',
      {'archive_sha256':sha(p),'topics':len(topics),'documents':components})

def main():
    results=[]
    for sid,fn in [('nist-csf',nist),('debian',debian),('alpine',alpine),('defense-cards',defense_cards)]:
        try:
            m=fn();results.append({'source_id':sid,'status':'DOWNLOADED','snapshot_id':m['snapshot_id']})
        except Exception as e:
            results.append({'source_id':sid,'status':'FAILED','error_type':type(e).__name__,'error':str(e)[:300],'at':utc()})
        print(results[-1],flush=True)
        (ROOT/'reports/P1_EXTRA_ACQUISITION.json').write_text(json.dumps(results,indent=2),encoding='utf-8')

if __name__=='__main__':main()
