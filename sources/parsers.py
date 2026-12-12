"""Streaming defensive metadata adapters. References are never dereferenced."""
import csv
import gzip
import json
import re
import zipfile
import hashlib
from contextvars import ContextVar
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import PurePosixPath
from urllib.parse import urlparse,parse_qs
import ipaddress
import ijson
from defusedxml import ElementTree as ET
from validation.models import Record, CVE, CWE
from validation.models import canonical

_ERROR_SINK=ContextVar('source_record_error_sink',default=None)

@dataclass
class RejectedRecord:
    raw_sha256:str
    reason:dict

def emit(normalizer,*args):
    try:return normalizer(*args)
    except (ValueError,TypeError,KeyError,OverflowError) as error:
        sink=_ERROR_SINK.get()
        if sink is None:raise
        raw=args[0]
        if isinstance(raw,bytes):body=raw
        elif hasattr(raw,'tag'):body=ET.tostring(raw,encoding='utf-8')
        else:body=canonical(raw).encode()
        fields=[]
        if hasattr(error,'errors'):
            fields=sorted({str(e['loc'][0]) for e in error.errors() if e['loc'] and str(e['loc'][0]) in Record.model_fields})
        sink(RejectedRecord(hashlib.sha256(body).hexdigest(),{'code':type(error).__name__,
          'normalizer':normalizer.__name__,'fields':fields}))
        return None

def parse_events(kind,path):
    pending=[];token=_ERROR_SINK.set(pending.append)
    try:
        for record in PARSERS[kind](path):
            while pending:yield pending.pop(0)
            yield record
        while pending:yield pending.pop(0)
    finally:_ERROR_SINK.reset(token)

@contextmanager
def archive_member(path, suffix):
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if len(infos)>1000:
            raise ValueError('Too many archive members')
        for i in infos:
            p=PurePosixPath(i.filename.replace('\\','/'))
            if p.is_absolute() or '..' in p.parts or ':' in i.filename or (i.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('Unsafe archive member')
            if i.file_size > 4_000_000_000:
                raise ValueError('Archive member too large')
        matches=[i for i in infos if i.filename.endswith(suffix)]
        if len(matches)!=1:
            raise ValueError('Expected exactly one data member')
        with z.open(matches[0]) as stream:
            yield stream

def nvd_record(item):
    c=item['cve']; cid=c['id']
    if not CVE.fullmatch(cid):
        raise ValueError('Invalid CVE ID')
    state={'Rejected':'REJECTED','Withdrawn':'WITHDRAWN','Analyzed':'PUBLISHED',
      'Modified':'PUBLISHED','Received':'PUBLISHED','Awaiting Analysis':'PUBLISHED',
      'Undergoing Analysis':'PUBLISHED','Deferred':'PUBLISHED'}.get(c.get('vulnStatus'),'UNKNOWN')
    metrics=[]
    for group in c.get('metrics',{}).values():
        for entry in group:
            d=entry.get('cvssData',{})
            if d:
                metrics.append({'version':d.get('version'), 'score':d.get('baseScore'),
                  'vector':d.get('vectorString'), 'source':entry.get('source')})
    links=sorted({d['value'] for w in c.get('weaknesses',[]) for d in w.get('description',[]) if CWE.fullmatch(d.get('value',''))})
    return Record(kind='Vulnerability',key=cid,external_id=cid,state=state,title=cid,
      description=next((x['value'] for x in c.get('descriptions',[]) if x.get('lang')=='en'),'')[:30000],
      published_at=c.get('published'),modified_at=c.get('lastModified'),
      properties={'cvss':metrics,'source_state':c.get('vulnStatus'),'publisher':c.get('sourceIdentifier'),
        'references':defensive_references(c.get('references',[]))},
      links=[{'type':'CLASSIFIED_AS','target_id':x} for x in links])

def defensive_references(references):
    result=[]
    for r in references:
        tags=set(r.get('tags',[]));url=r.get('url','');parsed=urlparse(url)
        if not tags.intersection({'Vendor Advisory','Patch','Mitigation','Release Notes'}) or 'Exploit' in tags:continue
        if parsed.scheme not in {'http','https'} or not parsed.hostname or parsed.username or parsed.password:continue
        try:ipaddress.ip_address(parsed.hostname);continue
        except ValueError:pass
        if parsed.hostname.endswith(('.local','.localhost')) or parsed.hostname=='localhost':continue
        if re.search(r'(?i)(exploit|proof.of.concept|/poc(?:/|\.)|payload)',url):continue
        if any(re.search(r'(?i)(token|secret|signature|credential|api.?key)',key) for key in parse_qs(parsed.query)):continue
        result.append({'url':url,'tags':sorted(tags),'validation_status':'NVD_LINK_METADATA_ONLY'})
    return sorted(result,key=lambda r:r['url'])

def parse_nvd(path):
    with archive_member(path,'.json') as f:
        expected=None
        for prefix,event,value in ijson.parse(f):
            if prefix=='totalResults' and event=='number':expected=int(value)
            if prefix=='vulnerabilities' and event=='start_array':break
        f.seek(0);count=0
        for item in ijson.items(f,'vulnerabilities.item',use_float=True):
            count+=1
            if record:=emit(nvd_record,item):yield record
        if expected is not None and count!=expected:raise ValueError('NVD declared count differs from source records')

def checked_members(z):
    infos=z.infolist()
    if len(infos)>2_000_000 or sum(i.file_size for i in infos)>64*1024**3:raise ValueError('Archive expansion limit exceeded')
    for info in infos:
        p=PurePosixPath(info.filename.replace('\\','/'))
        if p.is_absolute() or '..' in p.parts or ':' in info.filename or (info.external_attr>>16)&0o170000==0o120000:
            raise ValueError('Unsafe archive member')
    return infos

def cve_record(c):
    m=c['cveMetadata']; cid=m['cveId']; state=m['state']
    if not CVE.fullmatch(cid) or state not in {'PUBLISHED','REJECTED','WITHDRAWN'}:
        raise ValueError('Invalid CVE List record')
    a=c.get('containers',{}).get('cna',{})
    return Record(kind='Vulnerability',key=cid,external_id=cid,state=state,title=cid,
      published_at=m.get('datePublished'),modified_at=m.get('dateUpdated'),
      description=next((d['value'] for d in a.get('descriptions',[]) if d.get('lang')=='en'),'')[:30000],
      properties={'publisher':a.get('providerMetadata',{}).get('shortName')})

def parse_cvelist(path):
    with zipfile.ZipFile(path) as z:
        for info in checked_members(z):
            if re.search(r'/CVE-[0-9]{4}-[0-9]+\.json$',info.filename):
                if info.file_size>10_000_000:
                    raise ValueError('Oversized CVE record')
                if record:=emit(cvelist_json,z.read(info),PurePosixPath(info.filename).stem):yield record

def cvelist_json(raw,expected_id=None):
    record=cve_record(json.loads(raw))
    if expected_id and record.external_id!=expected_id:raise ValueError('CVE ID differs from archive member identity')
    return record

def epss_record(r,date,version):
    cid=r['cve'];score=float(r['epss']);pct=float(r['percentile'])
    if not CVE.fullmatch(cid) or not 0<=score<=1 or not 0<=pct<=1:raise ValueError('Invalid EPSS record')
    return Record(kind='RiskAssessment',key=f'EPSS:{cid}:{date}:{version}',external_id=f'EPSS:{cid}',
      subject_id=cid,title='EPSS probability',state='PUBLISHED',
      properties={'probability':score,'percentile':pct,'as_of':date,'metric_version':version})

def parse_epss(path):
    with gzip.open(path,'rt',encoding='utf-8-sig',newline='') as f:
        header=f.readline().strip()
        if not header.startswith('#'):
            raise ValueError('Missing EPSS metadata')
        meta=dict(x.strip().split(':',1) for x in header.lstrip('#').split(',') if ':' in x)
        date=meta.get('score_date','unknown'); version=meta.get('model_version','unknown')
        for r in csv.DictReader(f):
            if record:=emit(epss_record,r,date,version):yield record

def kev_record(r,version):
    cid=r['cveID']
    if not CVE.fullmatch(cid):raise ValueError('Invalid KEV ID')
    return Record(kind='RiskAssessment',key=f'KEV:{cid}:{r["dateAdded"]}',external_id=f'KEV:{cid}',
      subject_id=cid,title=r['vulnerabilityName'],description=r.get('shortDescription','')[:30000],
      state='PUBLISHED',published_at=r['dateAdded'],properties={'date_added':r['dateAdded'],
        'required_action':r.get('requiredAction'),'due_date':r.get('dueDate'),'catalog_version':version})

def parse_kev(path):
    data=json.loads(path.read_text(encoding='utf-8-sig'))
    for r in data['vulnerabilities']:
        if record:=emit(kev_record,r,data.get('catalogVersion')):yield record

def cwe_record(e):
    tag=e.tag.rsplit('}',1)[-1];ns={'c':e.tag[1:].split('}',1)[0]}
    text=lambda name:' '.join(' '.join(t.itertext()).strip() for t in e.findall(name,ns))
    cid='CWE-'+e.attrib['ID']
    if not CWE.fullmatch(cid):raise ValueError('Invalid CWE ID')
    links=[{'type':r.attrib.get('Nature','RELATED_TO'),'target_id':'CWE-'+r.attrib['CWE_ID'],
      'view_id':r.attrib.get('View_ID')} for r in e.findall('.//c:Related_Weakness',ns)]
    links.extend({'type':'HasMember','target_id':'CWE-'+r.attrib['CWE_ID'],'view_id':r.attrib.get('View_ID')}
      for r in e.findall('c:Members/c:Has_Member',ns))
    submitted=[x.text for x in e.findall('c:Content_History/c:Submission/c:Submission_Date',ns) if x.text]
    modified=[x.text for x in e.findall('c:Content_History/c:Modification/c:Modification_Date',ns) if x.text]
    return Record(kind='Weakness',key=cid,external_id=cid,title=e.attrib['Name'],state='PUBLISHED',
      description=(text('c:Description') or text('c:Objective') or text('c:Summary'))[:30000],
      published_at=min(submitted) if submitted else None,modified_at=max(modified) if modified else None,
      properties={'catalog_type':tag,'catalog_status':e.attrib.get('Status'),
        'mitigations':text('c:Potential_Mitigations/c:Mitigation/c:Description')[:30000]},links=links)

def parse_cwe(path):
    with archive_member(path,'.xml') as stream:
        for event,e in ET.iterparse(stream,events=('end',)):
            tag=e.tag.rsplit('}',1)[-1]
            if tag not in {'Weakness','Category','View'}:
                continue
            if record:=emit(cwe_record,e):yield record
            e.clear()

def top10_record(r,version):
    return Record(kind='Control',key=f'OWASP-TOP10:{version}:{r["id"]}',external_id=r['id'],
      title=r.get('title',r.get('name','')),state='PUBLISHED',description=r.get('description',''),
      properties={'framework':'OWASP-TOP10','version':version},
      links=[{'type':'MAPS_TO','target_id':c} for c in r.get('cwe_mapping',[]) if CWE.fullmatch(c)])

def parse_top10(path):
    data=json.loads(path.read_text(encoding='utf-8-sig')); version=data['source_version']
    for r in data['categories']:
        if record:=emit(top10_record,r,version):yield record

def asvs_record(r):
    return Record(kind='Control',key=f'ASVS:5.0.0:{r["req_id"]}',external_id=r['req_id'],title=r['section_name'],
      description=r['req_description'],state='PUBLISHED',properties={'framework':'ASVS','version':'5.0.0','level':int(r['L'])})

def parse_asvs(path):
    data=json.loads(path.read_text(encoding='utf-8-sig'))
    for r in data['requirements']:
        if record:=emit(asvs_record,r):yield record

PARSERS={'nvd':parse_nvd,'cvelist':parse_cvelist,'epss':parse_epss,'kev':parse_kev,
 'cwe':parse_cwe,'top10':parse_top10,'asvs':parse_asvs}

def parse_documents(path):
    for r in json.loads(path.read_text(encoding='utf-8')):
        if record:=emit(Record.model_validate,r):yield record

PARSERS['documents']=parse_documents

def parse_osv(path):
    with zipfile.ZipFile(path) as z:
        for info in checked_members(z):
            if not info.filename.endswith('.json') or info.is_dir():continue
            if info.file_size>10_000_000:raise ValueError('Oversized advisory')
            if record:=emit(osv_json,z.read(info)):yield record

def osv_json(raw):
    d=json.loads(raw);identifier=d['id'];fixes=[]
    for a in d.get('affected',[]):
        package=a.get('package',{})
        fixed=[e['fixed'] for r in a.get('ranges',[]) for e in r.get('events',[]) if 'fixed' in e]
        fixes.append({'ecosystem':package.get('ecosystem'),'package':package.get('name'),'fixed_versions':fixed})
    return Record(kind='Advisory',key='OSV:'+identifier,external_id=identifier,title=identifier,
      state='WITHDRAWN' if d.get('withdrawn') else 'PUBLISHED',published_at=d.get('published'),modified_at=d.get('modified'),
      properties={'aliases':d.get('aliases',[]),'upstream':d.get('upstream',[]),'fixes':fixes,'withdrawn_at':d.get('withdrawn')},
      links=[{'type':'REFERS_TO','target_id':c} for c in sorted(set(d.get('aliases',[])+d.get('upstream',[]))) if CVE.fullmatch(c)])

PARSERS['osv']=parse_osv
