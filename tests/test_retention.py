import json
from datetime import datetime,timedelta
from pathlib import Path
import pytest
from scripts import daily_backup

def backups(tmp_path,monkeypatch,count=30):
    monkeypatch.setattr(daily_backup,'ROOT',tmp_path);base=tmp_path/'backup';base.mkdir()
    start=datetime(2026,12,10)
    for offset in range(count):
        p=base/(start-timedelta(days=offset)).strftime('%Y%m%dT%H%M%SZ');p.mkdir()
        (p/'backup_manifest.json').write_text(json.dumps({'restore_status':'PASSED'}))
        (p/'neo4j.dump').write_bytes(b'synthetic retention fixture')
        (p/'SHA256SUMS.txt').write_text('fixture')
    return base

def test_retention_dry_run_changes_nothing(tmp_path,monkeypatch):
    base=backups(tmp_path,monkeypatch);before=sorted(p.name for p in base.iterdir())
    result=daily_backup.retention(dry_run=True)
    assert result['removed'] and before==sorted(p.name for p in base.iterdir())
def test_retention_keeps_seven_recent_and_four_weeks(tmp_path,monkeypatch):
    base=backups(tmp_path,monkeypatch);result=daily_backup.retention()
    kept=[datetime.strptime(p,'%Y%m%dT%H%M%SZ') for p in result['kept']]
    assert 7<=len(kept)<=11 and len({(d.isocalendar().year,d.isocalendar().week) for d in kept})==4
    assert len(list(base.iterdir()))==len(kept)
def test_retention_preserves_unknown_files(tmp_path,monkeypatch):
    base=backups(tmp_path,monkeypatch);old=sorted(base.iterdir())[0];(old/'do-not-delete.txt').write_text('other user material')
    daily_backup.retention();assert (old/'do-not-delete.txt').exists()
def test_retention_preserves_unverified_backup(tmp_path,monkeypatch):
    base=backups(tmp_path,monkeypatch);old=sorted(base.iterdir())[0]
    (old/'backup_manifest.json').write_text(json.dumps({'restore_status':'NOT_TESTED'}))
    daily_backup.retention();assert (old/'neo4j.dump').exists()
def test_retention_preserves_unrecognized_directory(tmp_path,monkeypatch):
    base=backups(tmp_path,monkeypatch);p=base/'not-a-backup';p.mkdir();(p/'important.txt').write_text('preserve')
    daily_backup.retention();assert (p/'important.txt').exists()
def test_restore_cleanup_rejects_working_database_volume():
    with pytest.raises(ValueError):daily_backup.cleanup_restore_volume({'status':'PASSED','fresh_volume':'glebzhan-verix-memory-graph'})
