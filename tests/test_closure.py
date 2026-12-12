import gzip
import json
from unittest.mock import patch
from datetime import datetime,timezone
import httpx
import pytest
from sources import acquire
from validation.dates import utc_date
from workers import importer,staging
from tests.test_importer import source,FakeRepo
from tests.test_acquire import stream_client

@pytest.mark.parametrize('given,expected',[
 ('2026-01-02','2026-01-02T00:00:00Z'),('2026-01-02T03:04:05','2026-01-02T03:04:05Z'),
 ('2026-01-02T03:04:05.123456789Z','2026-01-02T03:04:05.123456789Z'),
 ('2026-01-02T03:04:05+03:00','2026-01-02T00:04:05Z'),
 ('2026-01-02T03:04:05.123456789+03:00','2026-01-02T00:04:05.123456789Z')])
def test_source_dates_are_explicit_utc(given,expected):assert utc_date(given)==expected

def test_etag_304_reuses_verified_bytes(tmp_path):
    seen=[]
    def handler(req):
        seen.append(dict(req.headers))
        return httpx.Response(304) if 'if-none-match' in req.headers else httpx.Response(200,content=b'body',headers={'ETag':'"v1"'})
    for _ in range(2):
        c=stream_client(handler)
        with patch.object(acquire.httpx,'Client',return_value=c):acquire.download('https://www.first.org/epss/',tmp_path/'body')
    assert (tmp_path/'body').read_bytes()==b'body' and seen[1]['if-none-match']=='"v1"'

def test_last_modified_conditional_request(tmp_path):
    seen=[]
    def handler(req):
        seen.append(req.headers.get('If-Modified-Since'))
        return httpx.Response(200,content=b'body',headers={'Last-Modified':'Wed, 09 Dec 2026 10:00:00 GMT'})
    for _ in range(2):
        with patch.object(acquire.httpx,'Client',return_value=stream_client(handler)):
            acquire.download('https://www.first.org/epss/',tmp_path/'body')
    assert seen[1]=='Wed, 09 Dec 2026 10:00:00 GMT'

def test_retry_after_is_respected(tmp_path,monkeypatch):
    responses=[httpx.Response(429,headers={'Retry-After':'2'}),httpx.Response(200,content=b'ok')];sleeps=[]
    monkeypatch.setattr(acquire.time,'sleep',sleeps.append)
    with patch.object(acquire.httpx,'Client',return_value=stream_client(lambda req:responses.pop(0))):
        acquire.download('https://www.first.org/epss/',tmp_path/'body')
    assert len(sleeps)==1 and 1.8<sleeps[0]<=2

def test_long_retry_after_defers_without_sleeping(tmp_path,monkeypatch):
    monkeypatch.setattr(acquire.time,'sleep',lambda delay:pytest.fail('Long sleep is forbidden'))
    with patch.object(acquire.httpx,'Client',return_value=stream_client(lambda req:httpx.Response(429,headers={'Retry-After':'3600'}))):
        with pytest.raises(acquire.RetryDeferred):acquire.download('https://www.first.org/epss/',tmp_path/'body')

def test_corrupt_cached_body_is_not_trusted(tmp_path):
    seen=[]
    def handler(req):seen.append(req.headers.get('If-None-Match'));return httpx.Response(200,content=b'good',headers={'ETag':'v1'})
    for i in range(2):
        if i:(tmp_path/'body').write_bytes(b'corrupted')
        with patch.object(acquire.httpx,'Client',return_value=stream_client(handler)):
            acquire.download('https://www.first.org/epss/',tmp_path/'body')
    assert seen==[None,None] and (tmp_path/'body').read_bytes()==b'good'

def test_checkpoint_resumes_without_parsing_original_again(source,monkeypatch):
    data,m=source
    with gzip.open(data/'epss.gz','at') as f:f.write('CVE-2026-1235,0.3,0.5\n')
    m['content_sha256']=acquire.sha(data/'epss.gz');monkeypatch.setenv('MEMORY_BATCH_SIZE','1')
    class Interrupted(FakeRepo):
        def write(self,rows,m):
            if len(self.stored)==1:raise RuntimeError('Simulated power loss after first committed batch')
            super().write(rows,m)
    r=Interrupted()
    with pytest.raises(RuntimeError):importer.import_snapshot(m,r)
    r.write=lambda rows,m:FakeRepo.write(r,rows,m)
    monkeypatch.setattr(staging,'parse_events',lambda *args:pytest.fail('Original source must not be parsed twice'))
    importer.import_snapshot(m,r)
    assert r.published and r.counts['resumed_records']==1 and len(r.stored)==2

def test_quarantine_does_not_store_source_secrets(source):
    data,m=source
    with gzip.open(data/'epss.gz','at') as f:f.write('password=DO_NOT_STORE,0.3,0.5\n')
    m['content_sha256']=acquire.sha(data/'epss.gz');r=FakeRepo();importer.import_snapshot(m,r)
    body=next((data/'prepared').glob('*/quarantine.jsonl')).read_text(encoding='utf-8')
    assert 'DO_NOT_STORE' not in body and 'record_sha256' in body and 'reason' in body
