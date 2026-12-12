import json
from datetime import datetime,timezone
from workers import scheduler

class Recorder:
    def __init__(self):self.calls=[]
    def query(self,query,**params):self.calls.append(params)

def test_only_failed_sources_in_current_cycle_are_marked(tmp_path,monkeypatch):
    monkeypatch.setattr(scheduler,'ROOT',tmp_path);(tmp_path/'reports').mkdir()
    (tmp_path/'reports/SYNC_ACQUISITION.json').write_text(json.dumps([
      {'source_id':'old','status':'FAILED','at':'2026-01-01T00:00:00Z'},
      {'source_id':'current','status':'FAILED','at':'2026-01-02T00:00:00Z','error_type':'ReadTimeout'},
      {'source_id':'success','status':'DOWNLOADED','at':'2026-01-02T00:00:00Z'}]))
    repo=Recorder();scheduler.record_source_failures(repo,datetime(2026,1,1,12,tzinfo=timezone.utc).timestamp())
    assert len(repo.calls)==1 and repo.calls[0]['id']=='current' and repo.calls[0]['err']=='ReadTimeout'

def test_malformed_reports_do_not_mask_original_sync_failure(tmp_path,monkeypatch):
    monkeypatch.setattr(scheduler,'ROOT',tmp_path);(tmp_path/'reports').mkdir()
    (tmp_path/'reports/SYNC_ACQUISITION.json').write_text('{broken')
    (tmp_path/'reports/P1_ACQUISITION.json').write_text(json.dumps([None,{'status':'FAILED','source_id':'bad','at':'invalid'}]))
    repo=Recorder();scheduler.record_source_failures(repo,0)
    assert repo.calls==[]
