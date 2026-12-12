import concurrent.futures
import json
import statistics
import time
import random
import httpx
from app.settings import ROOT,setting
from graph.repository import Repository
from validation.models import utc

def main():
    r=Repository();ids=[];rng=random.Random(20261210)
    with r.driver.session(database='neo4j') as session:
        for count,row in enumerate(session.run('MATCH (e:Vulnerability) RETURN e.key AS id'),1):
            if len(ids)<1000:ids.append(row['id'])
            else:
                position=rng.randrange(count)
                if position<1000:ids[position]=row['id']
    r.close()
    if len(ids)<1000:raise RuntimeError('Requires at least 1000 real imported CVE records')
    client=httpx.Client(base_url=setting('API_BASE_URL','http://127.0.0.1:18090'),headers={'Authorization':'Bearer '+setting('READ_TOKEN')},timeout=10)
    def request(i):
        t=time.perf_counter();response=client.get('/api/v1/vulnerabilities/'+i)
        return (time.perf_counter()-t)*1000,response.status_code
    cold=request(ids[0])
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:list(pool.map(request,ids))
    start=time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:results=list(pool.map(request,ids))
    elapsed=time.monotonic()-start
    latencies=sorted(x[0] for x in results)
    batches=[]
    for offset in range(0,1000,50):
        t=time.perf_counter();res=client.post('/api/v1/knowledge/lookup',json={'ids':ids[offset:offset+50]})
        batches.append(((time.perf_counter()-t)*1000,res.status_code))
    def quantile(values,q):return sorted(values)[min(len(values)-1,int(len(values)*q))]
    report={'at':utc(),'requests':1000,'concurrency':5,'seed':20261210,'selection':'uniform reservoir across all canonical CVE IDs',
      'warmup_requests':1000,'cold_ms':cold[0],'p50_ms':quantile(latencies,.50),
      'p95_ms':quantile(latencies,.95),'p99_ms':quantile(latencies,.99),'throughput_per_second':1000/elapsed,
      'errors':sum(status!=200 for _,status in results),'batch_50_p95_ms':quantile([x[0] for x in batches],.95),
      'batch_errors':sum(status!=200 for _,status in batches),'full_required_graph':True}
    (ROOT/'reports/PERFORMANCE_REPORT.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (ROOT/'reports/PERFORMANCE_REQUEST_IDS.json').write_text(json.dumps(ids,indent=2),encoding='utf-8')
    print(json.dumps(report));client.close()

if __name__=='__main__':main()
