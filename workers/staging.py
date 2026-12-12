"""Bounded-memory normalization, safe per-record quarantine and seekable resume input."""
import json
import os
import sqlite3
from collections import Counter
from datetime import datetime,timezone,timedelta
from sources.parsers import parse_events,RejectedRecord
from validation.models import canonical,digest,utc
from scripts.reuse_sources import sha

STAGING_VERSION=2

def atomic_json(path,value):
    temporary=path.with_suffix('.tmp');temporary.write_text(canonical(value),encoding='utf-8');os.replace(temporary,path)

def prepare(m,path,root,heartbeat=None):
    folder=root/'prepared'/digest([m['snapshot_id'],STAGING_VERSION]);folder.mkdir(parents=True,exist_ok=True)
    meta_path=folder/'prepared.json';spool=folder/'records.jsonl';quarantine=folder/'quarantine.jsonl'
    if meta_path.exists() and spool.exists():
        meta=json.loads(meta_path.read_text(encoding='utf-8'))
        if meta['source_sha256']==m['content_sha256'] and sha(spool)==meta['spool_sha256']:return folder,meta
        raise ValueError('Prepared input checksum mismatch')
    db_path=folder/'records.sqlite';db=sqlite3.connect(db_path)
    db.execute('DROP TABLE IF EXISTS records')
    db.execute('CREATE TABLE records (record_key TEXT PRIMARY KEY,hash TEXT,data TEXT,ordinal INTEGER,conflict INTEGER DEFAULT 0)')
    counts=Counter();counts['excluded']=0;counts['duplicate_input']=0
    try:
        with quarantine.open('w',encoding='utf-8',newline='\n') as q:
            def reject(ordinal,record_hash,reason,hash_kind='raw_record'):
                q.write(canonical({'source_id':m['source_id'],'snapshot_id':m['snapshot_id'],'ordinal':ordinal,
                  'record_sha256':record_hash,'hash_kind':hash_kind,'reason':reason})+'\n');counts['excluded']+=1
            for event in parse_events(m['kind'],path):
                counts['received']+=1;ordinal=counts['received']
                if isinstance(event,RejectedRecord):reject(ordinal,event.raw_sha256,event.reason);continue
                data=canonical(event.model_dump());record_hash=digest(event.model_dump())
                existing=db.execute('SELECT hash,ordinal,conflict FROM records WHERE record_key=?',(event.key,)).fetchone()
                if existing:
                    if not existing[2] and existing[0]==record_hash:counts['duplicate_input']+=1;continue
                    if not existing[2]:
                        reject(existing[1],existing[0],{'code':'CONFLICTING_DUPLICATE'},'normalized_record')
                        db.execute('UPDATE records SET conflict=1 WHERE record_key=?',(event.key,))
                    reject(ordinal,record_hash,{'code':'CONFLICTING_DUPLICATE'},'normalized_record');continue
                db.execute('INSERT INTO records(record_key,hash,data,ordinal) VALUES (?,?,?,?)',(event.key,record_hash,data,ordinal))
                if ordinal%5000==0:
                    db.commit()
                    if heartbeat:heartbeat()
                    if ordinal%50000==0:print('PREPARING',m['source_id'],ordinal,flush=True)
            db.commit()
        counts['valid_unique']=db.execute('SELECT count(*) FROM records WHERE conflict=0').fetchone()[0]
        if not counts['valid_unique']:
            atomic_json(folder/'rejected-summary.json',{'counts':dict(counts),'quarantine_file':quarantine.name})
            raise ValueError('Conflicting duplicate or invalid input produced no eligible records')
        with spool.open('wb') as out:
            for (data,) in db.execute('SELECT data FROM records WHERE conflict=0 ORDER BY ordinal'):
                value=json.loads(data);out.write(data.encode()+b'\n')
                counts[value['kind']]+=1;counts['declared_links']+=len(value.get('links',[]))
        meta={'snapshot_id':m['snapshot_id'],'source_sha256':m['content_sha256'],'staging_version':STAGING_VERSION,
          'spool_sha256':sha(spool),'quarantine_sha256':sha(quarantine),'prepared_at':utc(),'counts':dict(counts)}
        atomic_json(meta_path,meta);return folder,meta
    finally:
        db.close()
        if db_path.exists():db_path.unlink()

def read_checkpoint(folder,meta):
    p=folder/'checkpoint.json'
    if not p.exists():return {'byte_offset':0,'written':0,'batches':0,'snapshot_id':meta['snapshot_id']}
    value=json.loads(p.read_text(encoding='utf-8'))
    size=(folder/'records.jsonl').stat().st_size
    if (value['snapshot_id']!=meta['snapshot_id'] or type(value['byte_offset']) is not int
        or type(value['written']) is not int or type(value['batches']) is not int
        or not 0<=value['byte_offset']<=size or not 0<=value['written']<=meta['counts']['valid_unique']
        or value['batches']<0 or (value['byte_offset']==0)!=(value['written']==0)
        or (value['byte_offset']==size)!=(value['written']==meta['counts']['valid_unique'])):
        raise ValueError('Invalid import checkpoint')
    if value['byte_offset']:
        with (folder/'records.jsonl').open('rb') as spool:
            spool.seek(value['byte_offset']-1)
            if spool.read(1)!=b'\n':raise ValueError('Checkpoint is not at a record boundary')
    return value

def cleanup_completed(root,repo,days=1):
    """Remove only old, reproducible spools of completed published imports."""
    base=(root/'prepared').resolve();cutoff=datetime.now(timezone.utc)-timedelta(days=days)
    removed=[]
    if not base.exists():return removed
    for folder in base.iterdir():
        if folder.is_symlink() or not folder.is_dir() or folder.resolve().parent!=base:continue
        meta_path=folder/'prepared.json';checkpoint=folder/'checkpoint.json';spool=folder/'records.jsonl'
        if not (meta_path.is_file() and checkpoint.is_file() and spool.is_file()) or spool.is_symlink():continue
        try:
            meta=json.loads(meta_path.read_text(encoding='utf-8'));state=json.loads(checkpoint.read_text(encoding='utf-8'))
            when=datetime.fromisoformat(meta['prepared_at'].replace('Z','+00:00'))
            if not state.get('completed') or when>=cutoff or state['snapshot_id']!=meta['snapshot_id']:continue
        except (ValueError,KeyError,TypeError):continue
        if not repo.query('MATCH (p:Snapshot {snapshot_id:$id,status:"PUBLISHED"}) RETURN p.snapshot_id AS id',id=meta['snapshot_id']):continue
        if spool.resolve().parent!=folder.resolve():raise ValueError('Unsafe staging cleanup path')
        removed.append({'snapshot_id':meta['snapshot_id'],'bytes':spool.stat().st_size})
        spool.unlink()
    return removed
