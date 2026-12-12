import json
from graph import linker

def test_linker_preserves_assertion_provenance(tmp_path,monkeypatch):
    (tmp_path/'reports').mkdir();calls=[]
    fact={'fact_id':'a','subject_id':'CVE-2026-1234','snapshot_id':'snapshot','source_id':'source',
      'source_url':'https://nvd.nist.gov/','source_version':'1','retrieved_at':'2026-01-01T00:00:00Z',
      'license_ref':'fixture','links':json.dumps([{'type':'CLASSIFIED_AS','target_id':'CWE-79'}])}
    class Repo:
        def __init__(self,**kwargs):pass
        def link_batches(self):yield [{'f':fact}]
        def query(self,q,**p):
            calls.append((q,p))
            if 'ORDER BY f.fact_id' in q:return [{'f':fact}] if p['cursor']=='' else []
            return [{'n':1}]
        def close(self):pass
    monkeypatch.setattr(linker,'Repository',Repo);monkeypatch.setattr(linker,'ROOT',tmp_path)
    linker.run()
    rows=next(p['rows'] for q,p in calls if 'CLASSIFICATION_ASSERTION' in q)
    assert rows[0]['source_id']=='source' and len(rows[0]['content_sha256'])==64
    report=json.loads((tmp_path/'reports/LINK_REPORT.json').read_text())
    assert report['classification_links']==report['risk_links']==1
