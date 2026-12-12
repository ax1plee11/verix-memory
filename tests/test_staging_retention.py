import json
from workers.staging import cleanup_completed

def setup_spool(tmp_path,completed):
    folder=tmp_path/'prepared'/'example';folder.mkdir(parents=True)
    (folder/'prepared.json').write_text(json.dumps({'snapshot_id':'example','prepared_at':'2020-01-01T00:00:00Z'}))
    (folder/'checkpoint.json').write_text(json.dumps({'snapshot_id':'example','completed':completed}))
    (folder/'records.jsonl').write_text('reproducible spool')
    (folder/'quarantine.jsonl').write_text('audit evidence')
    return folder

class Published:
    def query(self,*args,**kwargs):return [{'id':'example'}]

def test_completed_old_published_spool_is_removed_but_evidence_remains(tmp_path):
    folder=setup_spool(tmp_path,True)
    assert cleanup_completed(tmp_path,Published())
    assert not (folder/'records.jsonl').exists()
    assert (folder/'quarantine.jsonl').read_text()=='audit evidence'
    assert (folder/'prepared.json').exists() and (folder/'checkpoint.json').exists()

def test_incomplete_resume_spool_is_preserved(tmp_path):
    folder=setup_spool(tmp_path,False)
    assert cleanup_completed(tmp_path,Published())==[]
    assert (folder/'records.jsonl').exists()

def test_unpublished_spool_is_preserved(tmp_path):
    class Unpublished:
        def query(self,*args,**kwargs):return []
    folder=setup_spool(tmp_path,True)
    assert cleanup_completed(tmp_path,Unpublished())==[]
    assert (folder/'records.jsonl').exists()
