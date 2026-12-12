"""Real-database checks for staleness and conflicting independent statements."""
from tests.test_api import client,auth
from tests.test_graph import graph
from types import SimpleNamespace
from validation.models import utc

def test_republishing_older_local_data_does_not_clear_newer_fetch_failure(graph):
    repo,m,record,uid=graph
    older={**m,'retrieved_at':'2020-01-01T00:00:00Z','snapshot_id':uid+'-older'}
    run=uid+'-older-run'
    try:
        repo.begin(older,run);repo.write([record],older)
        repo.query('MATCH (s:Source {source_id:$id}) SET s.sync_status="FAILED",s.last_error_at=$at',id=uid,at=utc())
        repo.finish(older,run,{'imported':1})
        assert repo.query('MATCH (s:Source {source_id:$id}) RETURN s.sync_status AS status',id=uid)[0]['status']=='FAILED'
    finally:
        repo.query('MATCH (s:Snapshot {snapshot_id:$id}) DETACH DELETE s',id=older['snapshot_id'])
        repo.query('MATCH (r:ImportRun {run_id:$id}) DETACH DELETE r',id=run)

def test_failed_update_keeps_published_facts_but_marks_response_stale(graph,monkeypatch):
    import app.main as api
    repo,m,record,uid=graph
    repo.write([record],m);repo.finish(m,uid+'-run',{'imported':1})
    repo.query('MATCH (s:Source {source_id:$id}) SET s.last_import_status="FAILED"',id=uid)
    monkeypatch.setattr(api,'repo',repo)
    response=api.answer(record.external_id,SimpleNamespace(state=SimpleNamespace(request_id='fixture')))
    assert response['status']=='STALE' and response['facts']

def test_stale_reference_is_not_reported_fresh(client,monkeypatch):
    monkeypatch.setenv('STALE_SECONDS','0')
    response=client.get('/api/v1/weaknesses/CWE-79',headers=auth())
    assert response.status_code==200
    assert response.json()['status']=='STALE'
    assert response.json()['facts']

def test_conflicting_publishers_are_both_preserved(graph):
    repo,m,record,uid=graph
    other={**m,'source_id':uid+'-other','snapshot_id':uid+'-other-snapshot'}
    other_run=uid+'-other-run'
    try:
        repo.write([record],m);repo.finish(m,uid+'-run',{'imported':1})
        repo.begin(other,other_run)
        repo.write([record.model_copy(update={'state':'WITHDRAWN'})],other)
        repo.finish(other,other_run,{'imported':1})
        facts=repo.lookup(record.external_id)
        assert {f['state'] for f in facts}=={'UNKNOWN','WITHDRAWN'}
        assert {f['source_id'] for f in facts}=={m['source_id'],other['source_id']}
    finally:
        repo.query('MATCH (f:Fact {source_id:$id}) DETACH DELETE f',id=other['source_id'])
        repo.query('MATCH (s:Source {source_id:$id}) DETACH DELETE s',id=other['source_id'])
        repo.query('MATCH (s:Snapshot {snapshot_id:$id}) DETACH DELETE s',id=other['snapshot_id'])
        repo.query('MATCH (r:ImportRun {run_id:$id}) DETACH DELETE r',id=other_run)
