"""Supplement independent raw verification with actual disagreement/expiry cases."""
import json,zipfile,os
from datetime import datetime,timezone
import ijson
from fastapi.testclient import TestClient
from app.settings import ROOT,DATA,setting
from graph.repository import Repository
from validation.models import utc
from scripts.independent_verify import originals,equivalent

def main():
    manifests=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))
    sources={m['source_id']:m for m in manifests};repo=Repository(query_timeout=300)
    cases=repo.query('MATCH (a:Fact {source_id:$source})-[:IN_SNAPSHOT]->(:Snapshot {snapshot_id:$sid}) '
      'MATCH (a)-[:DESCRIBES]->(e)<-[:DESCRIBES]-(b:Fact) '
      'WHERE b.source_id STARTS WITH "nvd-" AND b.state<>a.state '
      'MATCH (b)-[:IN_SNAPSHOT]->(p:Snapshot) MATCH (s:Source {source_id:b.source_id}) WHERE s.latest_snapshot=p.snapshot_id '
      'RETURN DISTINCT a.external_id AS id,a.state AS cvelist_state,b.state AS nvd_state,b.source_id AS nvd_source LIMIT 10',
      source='cvelist',sid=sources['cvelist']['snapshot_id'])
    ids={c['id'] for c in cases};cve_raw={};nvd_raw={}
    if ids:
        with zipfile.ZipFile(DATA/sources['cvelist']['path']) as archive:
            for name in archive.namelist():
                if name.rsplit('/',1)[-1][:-5] in ids and name.endswith('.json'):
                    d=json.loads(archive.read(name));cve_raw[d['cveMetadata']['cveId']]=d['cveMetadata']['state']
        for sid in {c['nvd_source'] for c in cases}:
            with zipfile.ZipFile(DATA/sources[sid]['path']) as archive:
                with archive.open(next(n for n in archive.namelist() if n.endswith('.json'))) as stream:
                    for row in ijson.items(stream,'vulnerabilities.item',use_float=True):
                        if row['cve']['id'] in ids:nvd_raw[row['cve']['id']]=row['cve'].get('vulnStatus')
    known_published={'Analyzed','Modified','Received','Awaiting Analysis','Undergoing Analysis','Deferred'}
    for case in cases:
        raw=nvd_raw[case['id']]
        expected='REJECTED' if raw=='Rejected' else ('WITHDRAWN' if raw=='Withdrawn' else ('PUBLISHED' if raw in known_published else 'UNKNOWN'))
        assert cve_raw[case['id']]==case['cvelist_state'] and expected==case['nvd_state']
        public=repo.lookup(case['id'])
        assert any(f['source_id']=='cvelist' and f['state']==case['cvelist_state'] for f in public)
        assert any(f['source_id']==case['nvd_source'] and f['state']==case['nvd_state'] for f in public)
        case.update(raw_cvelist_state=cve_raw[case['id']],raw_nvd_state=raw,status='PASSED')
    expected=next(fields for identifier,fields in originals(sources['cwe']) if identifier=='CWE-79')
    fact=next(f for f in repo.lookup('CWE-79') if f['source_id']=='cwe')
    actual={**fact['properties'],**fact}
    assert all(equivalent(k,value,actual.get(k)) for k,value in expected.items())
    from app.main import app
    previous=os.environ.get('STALE_SECONDS');os.environ['STALE_SECONDS']='0'
    try:
        with TestClient(app) as client:
            response=client.get('/api/v1/weaknesses/CWE-79',headers={'Authorization':'Bearer '+setting('READ_TOKEN')})
            assert response.status_code==200 and response.json()['status']=='STALE'
    finally:
        if previous is None:os.environ.pop('STALE_SECONDS',None)
        else:os.environ['STALE_SECONDS']=previous
    report={'at':utc(),'status':'PASSED','disagreements':cases,
      'disagreement_selection':'First ten current cross-publisher status disagreements found by the recorded graph query; each checked directly against both original archives. Empty means no cases found, not synthetic data.',
      'expiry_case':{'id':'CWE-79','original_source_checked':True,'http_status':200,'response_status':'STALE',
        'method':'Controlled zero TTL in a separate test-client process against real published data; production TTL and source data unchanged.'}}
    (ROOT/'reports/SPECIAL_CASE_VERIFICATION.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    repo.close();print('SPECIAL_CASES_PASSED',len(cases),flush=True)

if __name__=='__main__':main()
