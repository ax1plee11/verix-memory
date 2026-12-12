import json
from workers.scheduler import load_deadline,save_deadline

def test_initial_sync_deadline_is_persisted(tmp_path):
    p=tmp_path/'state.json';assert load_deadline(p,100)==86500
    assert json.loads(p.read_text())['next_sync_epoch']==86500
def test_backup_restart_does_not_postpone_daily_sync(tmp_path):
    p=tmp_path/'state.json';first=load_deadline(p,100)
    assert load_deadline(p,100+3600)==first
def test_overdue_sync_remains_due_after_restart(tmp_path):
    p=tmp_path/'state.json';save_deadline(p,100)
    assert load_deadline(p,90000)==100
def test_corrupt_state_recovers_with_new_deadline(tmp_path):
    p=tmp_path/'state.json';p.write_text('broken')
    assert load_deadline(p,200)==86600
def test_non_finite_deadline_rejected(tmp_path):
    p=tmp_path/'state.json';p.write_text('{"next_sync_epoch":NaN}')
    assert load_deadline(p,200)==86600

def test_weekly_catalogue_refresh_survives_daily_restart(tmp_path):
    p=tmp_path/'weekly.json';first=load_deadline(p,100,604800)
    assert first==604900 and load_deadline(p,86500,604800)==first
