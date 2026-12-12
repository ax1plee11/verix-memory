import json
import time
from app.settings import ROOT
from graph.repository import Repository
from workers.importer import run

def business(stats):
    return {'nodes':[n for n in stats['nodes'] if n['label'] not in {'ImportRun','WriterLock','Job'}],
      'relationships':stats['relationships'],'sources':[{'source':{k:v for k,v in row['source'].items() if k not in {'checked_at','last_import_status','sync_status','last_error_type','last_error_at'}}} for row in stats['sources']]}

if __name__=='__main__':
    r=Repository(query_timeout=120);before=r.stats();start=time.monotonic()
    run();after=r.stats();r.close()
    result={'status':'PASSED' if business(before)==business(after) else 'FAILED',
      'duration_seconds':time.monotonic()-start,'business_counts_equal':business(before)==business(after),
      'before':business(before),'after':business(after)}
    (ROOT/'reports/IDEMPOTENCE_REPORT.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(result['status'],flush=True)
    if result['status']!='PASSED':raise SystemExit(1)
