import time
import json
import math
from datetime import datetime
from filelock import FileLock,Timeout
from app.settings import DATA,ROOT
from graph.repository import Repository
from validation.models import utc

def save_deadline(path,value):
    temporary=path.with_suffix('.tmp')
    temporary.write_text(json.dumps({'next_sync_epoch':value}),encoding='utf-8')
    temporary.replace(path)

def load_deadline(path,now,interval=86400):
    try:
        value=float(json.loads(path.read_text(encoding='utf-8'))['next_sync_epoch'])
        if not math.isfinite(value) or value<0:raise ValueError('Invalid persisted deadline')
        return value
    except (OSError,ValueError,TypeError,KeyError):
        value=now+interval;save_deadline(path,value);return value

def record_source_failures(repo,cycle_started):
    for report_name in ('SYNC_ACQUISITION.json','MISSING_ACQUISITION.json','P1_ACQUISITION.json','P1_EXTRA_ACQUISITION.json'):
        path=ROOT/'reports'/report_name
        try:rows=json.loads(path.read_text(encoding='utf-8'))
        except (OSError,ValueError):continue
        if not isinstance(rows,list):continue
        for row in rows:
            if not isinstance(row,dict) or row.get('status')!='FAILED' or not row.get('source_id') or not row.get('at'):continue
            try:when=datetime.fromisoformat(row['at'].replace('Z','+00:00'))
            except (ValueError,TypeError,AttributeError):continue
            if when.tzinfo is None or when.timestamp()<cycle_started:continue
            repo.query('MATCH (s:Source {source_id:$id}) SET s.sync_status="FAILED",s.last_error_type=$err,s.last_error_at=$at',
              id=row['source_id'],err=row.get('error_type','SourceFetchFailure'),at=row['at'])

def main():
    DATA.mkdir(parents=True,exist_ok=True)
    with FileLock(str(DATA/'scheduler.lock'),timeout=0):
        repo=Repository(); repo.init();state=DATA/'scheduler-state.json'
        next_sync=load_deadline(state,time.time())
        p1_state=DATA/'p1-scheduler-state.json';next_p1=load_deadline(p1_state,time.time(),604800)
        while True:
            jobs=repo.query('MATCH (j:Job {status:"QUEUED"}) RETURN j.job_id AS id ORDER BY j.created_at LIMIT 1')
            p1_due=time.time()>=next_p1
            if jobs or time.time()>=next_sync or p1_due:
                jid=jobs[0]['id'] if jobs else None
                if jid: repo.query('MATCH (j:Job {job_id:$id}) SET j.status="RUNNING",j.started_at=$now',id=jid,now=utc())
                cycle_started=time.time()
                try:
                    from sources.acquire import refresh
                    refresh()
                    from scripts.acquire_missing import main as cvelist_refresh
                    cvelist_refresh()
                    from workers.importer import run
                    run()
                    from graph.linker import run as link
                    link()
                    from scripts.audit import main as audit
                    audit()
                    if p1_due:
                        from sources.refresh_p1 import refresh as refresh_p1
                        refresh_p1();run();link();audit()
                        next_p1=time.time()+604800;save_deadline(p1_state,next_p1)
                    if jid: repo.query('MATCH (j:Job {job_id:$id}) SET j.status="SUCCEEDED",j.finished_at=$now',id=jid,now=utc())
                except Exception as e:
                    record_source_failures(repo,cycle_started)
                    if p1_due:
                        next_p1=time.time()+3600;save_deadline(p1_state,next_p1)
                    if jid: repo.query('MATCH (j:Job {job_id:$id}) SET j.status="FAILED",j.error_type=$err,j.finished_at=$now',id=jid,err=type(e).__name__,now=utc())
                    print('SYNC FAILED '+type(e).__name__,flush=True)
                next_sync=time.time()+86400;save_deadline(state,next_sync)
            time.sleep(5)

if __name__=='__main__':main()
