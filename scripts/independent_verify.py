"""Independent reservoir sampling from raw fields, without calling adapter code."""
import csv
import gzip
import json
import random
import zipfile
import re
from datetime import datetime,timezone
import ijson
from defusedxml import ElementTree as ET
from app.settings import ROOT,DATA
from graph.repository import Repository
from validation.models import utc

def originals(m):
    p=DATA/m['path'];kind=m['kind']
    if m['source_id']=='nist-csf':
        d=json.loads((DATA/'raw/nist-csf-original.json').read_text(encoding='utf-8'))['catalog']
        queue=list(d.get('groups',[]))+list(d.get('controls',[]))
        while queue:
            i=queue.pop(0);queue.extend(i.get('groups',[]));queue.extend(i.get('controls',[]))
            yield i['id'],{'title':i.get('title',i['id']),
              'state':'WITHDRAWN' if {'name':'status','value':'withdrawn'} in i.get('props',[]) else 'PUBLISHED'}
    elif m['source_id']=='debian':
        d=json.loads((DATA/'raw/debian-original.json').read_text(encoding='utf-8'))
        for package,advisories in d.items():
            for identifier,a in advisories.items():
                if not identifier.startswith('CVE-'):continue
                releases={k:v for k,v in a.get('releases',{}).items() if k in {'bookworm','trixie'}}
                if releases:yield 'DEBIAN:'+package+':'+identifier,{'package':package,'releases':releases}
    elif m['source_id']=='defense-cards':
        with zipfile.ZipFile(DATA/'raw/owasp-cheatsheets.zip') as archive:
            for card in json.loads(p.read_text(encoding='utf-8')):
                topic=card['properties']['topic']
                name=next(n for n in archive.namelist() if n.endswith('/cheatsheets/'+topic+'.md'))
                raw=archive.read(name).decode('utf-8-sig')
                if card['title'] not in raw:raise ValueError('Card heading not found in original document')
                yield card['external_id'],{'title':card['title'],'topic':topic}
    elif kind=='nvd':
        with zipfile.ZipFile(p) as z:
            name=next(n for n in z.namelist() if n.endswith('.json'))
            with z.open(name) as f:
                for r in ijson.items(f,'vulnerabilities.item',use_float=True):
                    c=r['cve'];yield c['id'],{'external_id':c['id'],'published_at':c.get('published'),'modified_at':c.get('lastModified'),
                      'description':next((x['value'] for x in c.get('descriptions',[]) if x.get('lang')=='en'),'')[:30000],
                      'source_state':c.get('vulnStatus'),'publisher':c.get('sourceIdentifier'),
                      'cvss':[{'version':d.get('version'),'score':d.get('baseScore'),'vector':d.get('vectorString'),
                        'source':entry.get('source')} for group in c.get('metrics',{}).values() for entry in group
                        if (d:=entry.get('cvssData',{}))],
                      'links':[{'type':'CLASSIFIED_AS','target_id':identifier} for identifier in sorted({
                        d['value'] for w in c.get('weaknesses',[]) for d in w.get('description',[])
                        if re.fullmatch(r'CWE-[0-9]+',d.get('value',''))})]}
    elif kind=='epss':
        with gzip.open(p,'rt') as f:
            f.readline()
            for r in csv.DictReader(f):yield 'EPSS:'+r['cve'],{'probability':float(r['epss']),'percentile':float(r['percentile'])}
    elif kind=='kev':
        data=json.loads(p.read_text(encoding='utf-8-sig'))
        for r in data['vulnerabilities']:
            yield 'KEV:'+r['cveID'],{'required_action':r.get('requiredAction'),'due_date':r.get('dueDate'),
              'title':r['vulnerabilityName'],'description':r.get('shortDescription','')[:30000],
              'published_at':r['dateAdded'],'date_added':r['dateAdded'],'catalog_version':data.get('catalogVersion'),
              'subject_id':r['cveID'],'links':[]}
    elif kind=='cwe':
        with zipfile.ZipFile(p) as z:
            with z.open(next(n for n in z.namelist() if n.endswith('.xml'))) as f:
                for _,e in ET.iterparse(f,events=('end',)):
                    if e.tag.rsplit('}',1)[-1] in {'Weakness','Category','View'}:
                        ns={'c':e.tag[1:].split('}',1)[0]}
                        text=lambda name:' '.join(' '.join(t.itertext()).strip() for t in e.findall(name,ns))
                        links=[{'type':r.attrib.get('Nature','RELATED_TO'),'target_id':'CWE-'+r.attrib['CWE_ID'],
                          'view_id':r.attrib.get('View_ID')} for r in e.findall('.//c:Related_Weakness',ns)]
                        links.extend({'type':'HasMember','target_id':'CWE-'+r.attrib['CWE_ID'],'view_id':r.attrib.get('View_ID')}
                          for r in e.findall('c:Members/c:Has_Member',ns))
                        yield 'CWE-'+e.attrib['ID'],{'title':e.attrib['Name'],'catalog_status':e.attrib.get('Status'),
                          'catalog_type':e.tag.rsplit('}',1)[-1],
                          'description':(text('c:Description') or text('c:Objective') or text('c:Summary'))[:30000],
                          'mitigations':text('c:Potential_Mitigations/c:Mitigation/c:Description')[:30000],'links':links};e.clear()
    elif kind=='asvs':
        for r in json.loads(p.read_text(encoding='utf-8-sig'))['requirements']:
            yield r['req_id'],{'description':r['req_description'],'level':int(r['L']),'title':r['section_name'],
              'framework':'ASVS','version':'5.0.0','state':'PUBLISHED','links':[]}
    elif kind=='top10':
        data=json.loads(p.read_text(encoding='utf-8-sig'))
        for r in data['categories']:
            yield r['id'],{'title':r.get('title',r.get('name','')),'description':r.get('description',''),
              'framework':'OWASP-TOP10','version':data['source_version'],
              'links':[{'type':'MAPS_TO','target_id':c} for c in r.get('cwe_mapping',[]) if re.fullmatch(r'CWE-[0-9]+',c)]}
    elif kind=='documents':
        for r in json.loads(p.read_text(encoding='utf-8')):
            yield r['external_id'],{**r.get('properties',{}),**{k:v for k,v in r.items() if k not in {'properties','key','kind'}}}
    elif kind=='cvelist':
        with zipfile.ZipFile(p) as z:
            for n in z.namelist():
                if re.search(r'/CVE-[0-9]{4}-[0-9]+\.json$',n):
                    c=json.loads(z.read(n));meta=c['cveMetadata'];a=c.get('containers',{}).get('cna',{})
                    yield meta['cveId'],{'state':meta['state'],'published_at':meta.get('datePublished'),
                      'modified_at':meta.get('dateUpdated'),'publisher':a.get('providerMetadata',{}).get('shortName'),
                      'description':next((d['value'] for d in a.get('descriptions',[]) if d.get('lang')=='en'),'')[:30000],
                      'links':[]}
    elif kind=='osv':
        with zipfile.ZipFile(p) as z:
            for name in z.namelist():
                if name.endswith('.json'):
                    c=json.loads(z.read(name));yield c['id'],{'modified_at':c.get('modified'),'published_at':c.get('published'),
                      'state':'WITHDRAWN' if c.get('withdrawn') else 'PUBLISHED','aliases':c.get('aliases',[]),
                      'upstream':c.get('upstream',[]),'withdrawn_at':c.get('withdrawn'),
                      'fixes':[{'ecosystem':a.get('package',{}).get('ecosystem'),'package':a.get('package',{}).get('name'),
                        'fixed_versions':[e['fixed'] for r in a.get('ranges',[]) for e in r.get('events',[]) if 'fixed' in e]}
                        for a in c.get('affected',[])],
                      'links':[{'type':'REFERS_TO','target_id':identifier}
                        for identifier in sorted(set(c.get('aliases',[])+c.get('upstream',[]))) if re.fullmatch(r'CVE-[0-9]{4}-[0-9]+',identifier)]}

def equivalent(key,expected,actual):
    if key in {'published_at','modified_at'} and expected and actual:
        def instant(value):
            d=datetime.fromisoformat(value.replace('Z','+00:00'))
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        return instant(expected)==instant(actual)
    return expected==actual

def main():
    seed=20261210;rng=random.Random(seed);repo=Repository();report=[];total=0
    for m in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8')):
        published=repo.query('MATCH (p:Snapshot {snapshot_id:$id,status:"PUBLISHED"}) RETURN p.snapshot_id AS id',id=m['snapshot_id'])
        if not published:
            report.append({'source_id':m['source_id'],'status':'NOT_PUBLISHED'});continue
        sample=[];count=0;fields=set();special={}
        for count,item in enumerate(originals(m),1):
            fields.update(item[1])
            for label,condition in [('changed_status',item[1].get('state') in {'REJECTED','WITHDRAWN','UNKNOWN'}),
              ('missing_cvss','cvss' in item[1] and not item[1]['cvss'])]:
                if condition and label not in special:special[label]=item
            if len(sample)<50:sample.append(item)
            else:
                j=rng.randrange(count)
                if j<50:sample[j]=item
        for item in special.values():
            if item[0] not in {x[0] for x in sample}:sample.append(item)
        mismatches=[]
        for identifier,expected in sample:
            rows=repo.query('MATCH (f:Fact {external_id:$id})-[:IN_SNAPSHOT]->(:Snapshot {snapshot_id:$sid}) RETURN properties(f) AS f',sid=m['snapshot_id'],id=identifier)
            if len(rows)!=1:mismatches.append({'id':identifier,'reason':'missing or duplicate fact'});continue
            f=rows[0]['f'];combined={**json.loads(f['payload']),**f}
            combined['links']=json.loads(f.get('links','[]'))
            differences={k:{'expected':v,'actual':combined.get(k)} for k,v in expected.items() if not equivalent(k,v,combined.get(k))}
            for key in ('source_id','source_url','license_ref'):
                if f.get(key)!=m[key]:differences[key]={'expected':m[key],'actual':f.get(key)}
            if f.get('validation_status')!='VERIFIED':differences['validation_status']={'actual':f.get('validation_status')}
            if differences:mismatches.append({'id':identifier,'differences':differences})
        total+=len(sample)
        report.append({'source_id':m['source_id'],'snapshot_id':m['snapshot_id'],'source_records':count,
          'sample_size':len(sample),'ids':[x[0] for x in sample],'verified_fields':sorted(fields),
          'special_cases':{k:v[0] for k,v in special.items()},'mismatches':mismatches,
          'status':'PASSED' if not mismatches else 'FAILED'})
        print(m['source_id'],len(sample),len(mismatches),flush=True)
    result={'seed':seed,'at':utc(),'sample_total':total,'sources':report,
      'status':'PASSED' if all(r['status']=='PASSED' for r in report) else 'FAILED'}
    (ROOT/'reports/INDEPENDENT_VERIFICATION.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    repo.close()
    if result['status']!='PASSED':raise RuntimeError('Independent source verification failed')

if __name__=='__main__':main()
