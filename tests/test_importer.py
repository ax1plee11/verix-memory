import gzip
import json
from pathlib import Path
from unittest.mock import patch
import pytest
from filelock import FileLock,Timeout
from validation.models import digest
from scripts.reuse_sources import sha
from workers import importer
from sources.versions import effective_manifest

class FakeRepo:
    def __init__(self):self.stored={};self.published=False;self.finished=False;self.fail=False;self.events=[]
    def query(self,q,**params):
        self.events.append(q)
        if 'RETURN l.owner AS owner' in q:return [{'owner':params['owner']}]
        if q.startswith('MATCH (p:Snapshot'):return [{'id':'published'}] if self.published else []
        if 'RETURN count(f)' in q:return [{'n':len(self.stored)}]
        return []
    def begin(self,m,run):self.events.append('begin')
    def write(self,rows,m):
        if self.fail:raise RuntimeError('Simulated storage failure')
        for r in rows:self.stored[r.key]=r
    def finish(self,m,run,counts):self.finished=True;self.published=True;self.counts=counts

@pytest.fixture
def source(tmp_path,monkeypatch):
    data=tmp_path/'data';data.mkdir();reports=tmp_path/'reports';reports.mkdir()
    monkeypatch.setattr(importer,'DATA',data);monkeypatch.setattr(importer,'ROOT',tmp_path)
    monkeypatch.setattr(importer,'check_budget',lambda data:None)
    p=data/'epss.gz'
    with gzip.open(p,'wt') as f:f.write('#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2026-1234,0.2,0.4\n')
    m={'source_id':'epss','source_url':'https://www.first.org/epss/','source_version':'v1',
      'retrieved_at':'2026-01-01T00:00:00Z','license_ref':'fixture','snapshot_id':'fixture',
      'content_sha256':sha(p),'path':'epss.gz','kind':'epss'}
    return data,m

def test_import_counts(source):
    _,m=source;r=FakeRepo();importer.import_snapshot(m,r)
    assert r.counts['received']==r.counts['imported']==1
def test_import_publishes_only_after_write(source):
    _,m=source;r=FakeRepo();importer.import_snapshot(m,r);assert r.finished and r.stored
def test_same_snapshot_skipped(source):
    _,m=source;r=FakeRepo();r.published=True;importer.import_snapshot(m,r);assert not r.finished
def test_corrupt_source_rejected(source):
    data,m=source;(data/'epss.gz').write_bytes(b'corrupt')
    with pytest.raises(ValueError):importer.import_snapshot(m,FakeRepo())
def test_escaped_source_rejected(source):
    _,m=source;m['path']='../outside.gz'
    with pytest.raises(ValueError):importer.import_snapshot(m,FakeRepo())
def test_storage_failure_does_not_publish(source):
    _,m=source;r=FakeRepo();r.fail=True
    with pytest.raises(RuntimeError):importer.import_snapshot(m,r)
    assert not r.published
def test_storage_failure_records_failed_run(source):
    _,m=source;r=FakeRepo();r.fail=True
    with pytest.raises(RuntimeError):importer.import_snapshot(m,r)
    assert any('FAILED' in q for q in r.events)
def test_resume_merges_existing(source):
    _,m=source;r=FakeRepo();importer.import_snapshot(m,r);r.published=False
    importer.import_snapshot(m,r);assert len(r.stored)==1
def test_source_lock_blocks_second_writer(source):
    data,m=source;(data/'locks').mkdir()
    with FileLock(str(data/'locks/epss.lock'),timeout=0):
        with pytest.raises(Timeout):importer.import_snapshot(m,FakeRepo())
def test_count_mismatch_not_published(source):
    _,m=source;r=FakeRepo()
    def drop(rows,m):pass
    r.write=drop
    with pytest.raises(ValueError):importer.import_snapshot(m,r)
    assert not r.published
def test_duplicate_input_counted(source):
    data,m=source
    with gzip.open(data/'epss.gz','at') as f:f.write('CVE-2026-1234,0.2,0.4\n')
    m['content_sha256']=sha(data/'epss.gz');r=FakeRepo();importer.import_snapshot(m,r)
    assert r.counts['received']==2 and r.counts['valid_unique']==1 and r.counts['duplicate_input']==1
def test_invalid_record_is_quarantined_without_blocking_eligible_records(source):
    data,m=source
    with gzip.open(data/'epss.gz','at') as f:f.write('CVE-2026-1235,2,0.4\n')
    m['content_sha256']=sha(data/'epss.gz');r=FakeRepo()
    importer.import_snapshot(m,r)
    assert r.published and r.counts['excluded']==1 and r.counts['imported']==1

def test_conflicting_duplicate_aborts_publication(source):
    data,m=source
    with gzip.open(data/'epss.gz','at') as f:f.write('CVE-2026-1234,0.9,0.4\n')
    m['content_sha256']=sha(data/'epss.gz');r=FakeRepo()
    with pytest.raises(ValueError,match='Conflicting duplicate'):importer.import_snapshot(m,r)
    assert not r.published

def test_adapter_revision_is_stable_across_downloads():
    m={'kind':'cwe','source_id':'cwe','content_sha256':'abc','snapshot_id':'cwe-abc'}
    v=effective_manifest(m)
    assert v['snapshot_id']=='cwe-abc-parser3' and effective_manifest(v)==v

def test_ubuntu_upstream_adapter_cannot_republish_old_revision():
    m={'kind':'osv','source_id':'ubuntu','content_sha256':'abc','snapshot_id':'ubuntu-abc'}
    assert effective_manifest(m)['snapshot_id']=='ubuntu-abc-parser3'

def test_manifest_paths_are_portable_from_windows_to_docker():
    m={'kind':'epss','source_id':'epss','content_sha256':'abc','path':'raw\\scores.csv.gz'}
    assert effective_manifest(m)['path']=='raw/scores.csv.gz'
