"""Capture actual read-only HTTP responses with no credentials in artifacts."""
import json
import httpx
from app.settings import ROOT,setting

def main():
    folder=ROOT/'docs/api-examples';folder.mkdir(exist_ok=True)
    with httpx.Client(base_url=setting('API_BASE_URL','http://127.0.0.1:18090'),timeout=10,
      headers={'Authorization':'Bearer '+setting('READ_TOKEN')}) as client:
        for name,path in [('ready','/health/ready'),('weakness','/api/v1/weaknesses/CWE-79'),
          ('vulnerability','/api/v1/vulnerabilities/CVE-1999-0002')]:
            response=client.get(path);response.raise_for_status()
            (folder/(name+'.json')).write_text(json.dumps(response.json(),ensure_ascii=False,indent=2),encoding='utf-8')
        response=client.post('/api/v1/knowledge/lookup',json={'ids':['CWE-79','CVE-9999-9999999']})
        response.raise_for_status();assert response.json()['status']=='PARTIAL'
        (folder/'partial-lookup.json').write_text(json.dumps(response.json(),ensure_ascii=False,indent=2),encoding='utf-8')

if __name__=='__main__':main()
