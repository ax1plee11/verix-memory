"""Allowlisted snapshot acquisition; do not fetch advisory reference URLs."""
import json
import os
import re
import time
import hashlib
import shutil
from email.utils import parsedate_to_datetime
from datetime import datetime,timezone
from urllib.parse import urljoin
import httpx
from filelock import FileLock
from app.settings import DATA,ROOT
from validation.models import official_url,utc
from scripts.reuse_sources import sha
from sources.versions import effective_manifest

class RetryDeferred(RuntimeError):pass

def cache_path(url,parent):
    return parent/'.http-cache'/(hashlib.sha256(url.encode()).hexdigest()+'.json')

def write_cache(path,value):
    path.parent.mkdir(parents=True,exist_ok=True);tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(value,indent=2),encoding='utf-8');os.replace(tmp,path)

def retry_seconds(value,now=None):
    now=time.time() if now is None else now
    try:return max(0,float(value))
    except (ValueError,TypeError):
        try:return max(0,parsedate_to_datetime(value).timestamp()-now)
        except (ValueError,TypeError,OverflowError):return None

def download(url,destination,max_bytes=2_000_000_000):
    official_url(url);origin=url;destination.parent.mkdir(parents=True,exist_ok=True)
    partial=destination.with_suffix(destination.suffix+'.partial');cache_file=cache_path(origin,destination.parent)
    try:cached=json.loads(cache_file.read_text(encoding='utf-8'))
    except (OSError,ValueError):cached={}
    if cached.get('retry_not_before',0)>time.time():raise RetryDeferred('Source requested a later retry')
    body=(destination.parent/cached.get('body_path','missing')).resolve()
    valid_cache=body.is_relative_to(destination.parent.resolve()) and body.is_file() and sha(body)==cached.get('sha256')
    headers={'User-Agent':'VERIX-MEMORY/1.1 (defensive reference sync)'}
    if valid_cache:
        if cached.get('etag'):headers['If-None-Match']=cached['etag']
        if cached.get('last_modified'):headers['If-Modified-Since']=cached['last_modified']
    attempts=int(os.environ.get('MEMORY_HTTP_RETRIES','3'))+1
    try:
        with httpx.Client(timeout=httpx.Timeout(120,connect=20),follow_redirects=False) as client:
            for attempt in range(attempts):
                try:
                    current=origin
                    for hop in range(6):
                        with client.stream('GET',current,headers=headers) as r:
                            if r.status_code==304:
                                if not valid_cache:raise ValueError('304 without a verified cached body')
                                if destination.resolve()!=body:shutil.copy2(body,destination)
                                cached.update({'checked_at':utc(),'last_status':304,'retry_not_before':0})
                                write_cache(cache_file,cached);return current
                            if r.is_redirect:
                                current=official_url(urljoin(current,r.headers['location']));continue
                            if r.status_code in {408,429,500,502,503,504}:
                                delay=retry_seconds(r.headers.get('Retry-After'))
                                if delay is not None:
                                    cached['retry_not_before']=time.time()+delay;write_cache(cache_file,cached)
                                    if delay>60:raise RetryDeferred('Retry-After exceeds one minute; job deferred')
                                r.raise_for_status()
                            r.raise_for_status();size=0;started=time.monotonic();hasher=hashlib.sha256()
                            with partial.open('wb') as f:
                                for chunk in r.iter_bytes(1024*1024):
                                    size+=len(chunk)
                                    if time.monotonic()-started>1200:raise TimeoutError('Download total deadline exceeded')
                                    if size>max_bytes:raise ValueError('Download size limit exceeded')
                                    f.write(chunk);hasher.update(chunk)
                            if not size:raise ValueError('Empty download')
                            os.replace(partial,destination)
                            write_cache(cache_file,{'source_url':origin,'resolved_url':current,'checked_at':utc(),
                              'etag':r.headers.get('ETag'),'last_modified':r.headers.get('Last-Modified'),
                              'body_path':destination.name,'sha256':hasher.hexdigest(),'bytes':size,'last_status':200})
                            return current
                    raise ValueError('Too many redirects')
                except (httpx.TransportError,httpx.HTTPStatusError) as error:
                    retryable=not isinstance(error,httpx.HTTPStatusError) or error.response.status_code in {408,429,500,502,503,504}
                    if not retryable or attempt+1==attempts:raise
                    delay=max(0,cached.get('retry_not_before',0)-time.time()) or min(8,0.5*2**attempt)
                    time.sleep(delay)
    finally:partial.unlink(missing_ok=True)

def add_snapshot(source_id,kind,version,url,license_ref,suffix):
    tmp=DATA/'raw'/(source_id+'.download'+suffix)
    final_url=download(url,tmp)
    checksum=sha(tmp); dest=tmp.parent/(source_id+'-'+checksum+suffix)
    os.replace(tmp,dest)
    cp=cache_path(url,dest.parent)
    if cp.exists():
        cached=json.loads(cp.read_text(encoding='utf-8'));cached['body_path']=dest.name;write_cache(cp,cached)
    m={'source_id':source_id,'source_url':url,'resolved_url':final_url,'source_version':version,
      'retrieved_at':utc(),'content_sha256':checksum,'license_ref':license_ref,
      'snapshot_id':source_id+'-'+checksum,'kind':kind,'path':dest.relative_to(DATA).as_posix()}
    m=effective_manifest(m)
    if cp.exists():
        metadata=json.loads(cp.read_text(encoding='utf-8'))
        m.update({key:metadata.get(key) for key in ('etag','last_modified','bytes','checked_at')})
    manifest=DATA/'source_manifest.json'
    with FileLock(str(DATA/'manifest.lock'),timeout=30):
        rows=json.loads(manifest.read_text(encoding='utf-8')) if manifest.exists() else []
        rows=[r for r in rows if r['source_id']!=source_id]+[m]
        out=manifest.with_suffix('.tmp');out.write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
        os.replace(out,manifest)
    return m

def refresh():
    DATA.mkdir(parents=True,exist_ok=True)
    results=[]
    with FileLock(str(DATA/'acquire.lock'),timeout=0):
        definitions=[
          ('kev','kev','current','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','https://www.cisa.gov/about/website-policies/website-privacy-policy','json'),
          ('epss','epss','daily','https://epss.empiricalsecurity.com/epss_scores-current.csv.gz','https://www.first.org/epss/','.csv.gz'),
          ('cwe','cwe','5.0','https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip','https://cwe.mitre.org/about/termsofuse.html','.xml.zip')]
        for year in range(2002,datetime.now(timezone.utc).year+1):
            definitions.append((f'nvd-{year}','nvd',str(year),f'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.zip','https://nvd.nist.gov/general/terms-of-use','.zip'))
        for sid,kind,version,url,license_ref,suffix in definitions:
            try:
                m=add_snapshot(sid,kind,version,url,license_ref,suffix)
                results.append({'source_id':sid,'status':'DOWNLOADED','snapshot_id':m['snapshot_id']})
            except Exception as e:
                results.append({'source_id':sid,'status':'FAILED','error_type':type(e).__name__,'at':utc()})
                print('DOWNLOAD FAILED '+sid+' '+type(e).__name__,flush=True)
        reports=ROOT/'reports';reports.mkdir(exist_ok=True)
        (reports/'SYNC_ACQUISITION.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
        if any(r['status']=='FAILED' for r in results): raise RuntimeError('One or more sources failed; see SYNC_ACQUISITION.json')

if __name__=='__main__':refresh()
