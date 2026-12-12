import json
import httpx
from app.settings import ROOT,setting
from validation.models import utc

if __name__=='__main__':
    checks=[]
    with httpx.Client(base_url='http://127.0.0.1:18090',headers={'Authorization':'Bearer '+setting('READ_TOKEN')},timeout=10) as c:
        for path in ['/health/ready','/api/v1/sources','/api/v1/documents?limit=2',
          '/api/v1/documents/CVSS:4.0','/api/v1/vulnerabilities/CVE-2026-54008/advisories']:
            r=c.get(path);checks.append({'path':path,'status':r.status_code})
            if r.status_code!=200:raise RuntimeError('Live API check failed: '+path)
        first=c.get('/api/v1/documents?source_id=cvss&limit=2').json()
        second=c.get('/api/v1/documents',params={'source_id':'cvss','limit':2,'cursor':first['next_cursor']}).json()
        if {f['fact_id'] for f in first['facts']} & {f['fact_id'] for f in second['facts']}:raise RuntimeError('Pagination repeats records')
    result={'at':utc(),'status':'PASSED','checks':checks,'pagination':'PASSED'}
    (ROOT/'reports/LIVE_API_E2E.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result))
