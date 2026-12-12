import json
import uuid
import os
from filelock import FileLock
from app.settings import DATA,ROOT
from graph.repository import Repository
from scripts.reuse_sources import sha
from validation.models import utc,canonical,Record
from graph.lease import WriterLease
from sources.versions import effective_manifest
from workers.staging import prepare,read_checkpoint,atomic_json,cleanup_completed
from validation.storage import check_budget

def import_snapshot(m,repo):
    m.update(effective_manifest(m));path=(DATA/m['path']).resolve()
    if not path.is_relative_to(DATA.resolve()) or sha(path)!=m['content_sha256']:
        raise ValueError('Source file checksum or path mismatch')
    (DATA/'locks').mkdir(exist_ok=True)
    with FileLock(str(DATA/'locks'/f'{m["source_id"]}.lock'),timeout=0),WriterLease(repo,m['source_id']) as lease:
        repo.query('MATCH (r:ImportRun {status:$status})-[:IMPORTS]->(p:Snapshot {source_id:$source}) '
          'SET r.status=$interrupted,r.finished_at=$now,r.reason=$reason',status='RUNNING',source=m['source_id'],
          interrupted='INTERRUPTED',now=utc(),reason='Recovered after acquiring the exclusive source writer lease')
        if repo.query('MATCH (p:Snapshot {snapshot_id:$id,status:"PUBLISHED"}) RETURN p.snapshot_id AS id',id=m['snapshot_id']):
            repo.query('MATCH (s:Source {source_id:$id}) SET s.checked_at=$now,s.last_import_status="SUCCEEDED",'
              's.sync_status=CASE WHEN s.sync_status="FAILED" AND s.last_error_at IS NOT NULL AND datetime($now)<datetime(s.last_error_at) THEN "FAILED" ELSE "SUCCEEDED" END,'
              's.last_error_type=CASE WHEN s.sync_status="FAILED" THEN s.last_error_type ELSE null END',id=m['source_id'],now=m.get('checked_at') or m['retrieved_at'])
            print('UNCHANGED '+m['source_id'],flush=True);return
        cleanup_completed(DATA,repo)
        check_budget(DATA)
        run=str(uuid.uuid4())
        provenance={k:m[k] for k in ('source_id','source_url','source_version','retrieved_at','license_ref','snapshot_id')}
        provenance['snapshot_sha256']=m['content_sha256'];provenance['parser_version']=m.get('parser_version','1')
        repo.begin(provenance,run)
        try:
            folder,prepared=prepare(m,path,DATA,heartbeat=lease.renew)
            checkpoint=read_checkpoint(folder,prepared);resumed=checkpoint['written'];counts=prepared['counts']
            with (folder/'records.jsonl').open('rb') as spool:
                spool.seek(checkpoint['byte_offset']);batch=[]
                while line:=spool.readline():
                    batch.append(Record.model_validate_json(line))
                    if len(batch)>=int(os.environ.get('MEMORY_BATCH_SIZE','5000')):
                        lease.renew();repo.write(batch,provenance)
                        checkpoint.update(byte_offset=spool.tell(),written=checkpoint['written']+len(batch),batches=checkpoint['batches']+1)
                        atomic_json(folder/'checkpoint.json',checkpoint);batch=[]
                        if checkpoint['written']%20000==0:print(m['source_id'],checkpoint['written'],flush=True)
                if batch:
                    lease.renew();repo.write(batch,provenance)
                    checkpoint.update(byte_offset=spool.tell(),written=checkpoint['written']+len(batch),batches=checkpoint['batches']+1)
                    atomic_json(folder/'checkpoint.json',checkpoint)
            stored=repo.query('MATCH (f:Fact)-[:IN_SNAPSHOT]->(p:Snapshot {snapshot_id:$sid}) RETURN count(f) AS n',sid=m['snapshot_id'])[0]['n']
            if stored!=counts['valid_unique']:raise ValueError('Stored count differs from unique prepared input')
            counts.update(imported=stored,coverage_percent=100,resumed_records=resumed)
            lease.renew();repo.finish(provenance,run,counts)
            checkpoint['completed']=True;atomic_json(folder/'checkpoint.json',checkpoint)
            result={'source_id':m['source_id'],'snapshot_id':m['snapshot_id'],'finished_at':utc(),**counts,
              'checkpoint_path':(folder/'checkpoint.json').relative_to(DATA).as_posix(),
              'quarantine_path':(folder/'quarantine.jsonl').relative_to(DATA).as_posix(),
              'quarantine_sha256':prepared['quarantine_sha256']}
            reports=ROOT/'reports/imports';reports.mkdir(parents=True,exist_ok=True)
            (reports/(m['source_id']+'.json')).write_text(canonical(result),encoding='utf-8');print(canonical(result),flush=True)
        except Exception as error:
            repo.query('MATCH (s:Source {source_id:$id}) SET s.last_import_status="FAILED",s.last_error_type=$err,s.last_error_at=$now',
              id=m['source_id'],err=type(error).__name__,now=utc())
            repo.query('MATCH (r:ImportRun {run_id:$run}) SET r.status="FAILED",r.error_type=$err,r.finished_at=$now',
              run=run,err=type(error).__name__,now=utc());raise

def run():
    repo=Repository();repo.init()
    try:
        rows=[effective_manifest(m) for m in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))]
        atomic_json(DATA/'source_manifest.json',rows)
        for m in rows:
            try:import_snapshot(m,repo)
            except Exception as error:
                repo.query('MATCH (s:Source {source_id:$id}) SET s.last_import_status="FAILED",s.last_error_type=$err,s.last_error_at=$now',
                  id=m['source_id'],err=type(error).__name__,now=utc())
                raise
    finally:repo.close()

if __name__=='__main__':run()
