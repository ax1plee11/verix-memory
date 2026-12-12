import json
from unittest.mock import patch
import httpx
import pytest
from sources import acquire

def stream_client(handler):
    original=httpx.Client
    return original(transport=httpx.MockTransport(handler))

def test_download_complete(tmp_path):
    c=stream_client(lambda req:httpx.Response(200,content=b'official data'))
    with patch.object(acquire.httpx,'Client',return_value=c):acquire.download('https://www.first.org/epss/',tmp_path/'data')
    assert (tmp_path/'data').read_bytes()==b'official data'
def test_download_empty_rejected(tmp_path):
    c=stream_client(lambda req:httpx.Response(200,content=b''))
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(ValueError):acquire.download('https://www.first.org/epss/',tmp_path/'data')
    assert not (tmp_path/'data').exists()
def test_download_size_limit(tmp_path):
    c=stream_client(lambda req:httpx.Response(200,content=b'123456'))
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(ValueError):acquire.download('https://www.first.org/epss/',tmp_path/'data',max_bytes=5)
    assert not list(tmp_path.glob('*.partial'))
def test_download_server_error(tmp_path):
    c=stream_client(lambda req:httpx.Response(503))
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(httpx.HTTPStatusError):acquire.download('https://www.first.org/epss/',tmp_path/'data')
def test_download_timeout(tmp_path):
    def handler(req):raise httpx.ReadTimeout('fixture timeout')
    c=stream_client(handler)
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(httpx.ReadTimeout):acquire.download('https://www.first.org/epss/',tmp_path/'data')
def test_redirect_untrusted_host_blocked(tmp_path):
    c=stream_client(lambda req:httpx.Response(302,headers={'Location':'https://evil.example/'}))
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(ValueError):acquire.download('https://www.first.org/epss/',tmp_path/'data')
def test_redirect_loop_bounded(tmp_path):
    c=stream_client(lambda req:httpx.Response(302,headers={'Location':'https://www.first.org/loop'}))
    with patch.object(acquire.httpx,'Client',return_value=c),pytest.raises(ValueError):acquire.download('https://www.first.org/epss/',tmp_path/'data')
def test_snapshot_manifest_is_atomic(tmp_path,monkeypatch):
    monkeypatch.setattr(acquire,'DATA',tmp_path)
    def fake_download(url,destination,max_bytes=0):destination.parent.mkdir(exist_ok=True);destination.write_bytes(b'fixture');return url
    monkeypatch.setattr(acquire,'download',fake_download)
    m=acquire.add_snapshot('test','documents','1','https://www.first.org/','fixture','.json')
    assert json.loads((tmp_path/'source_manifest.json').read_text())[0]['snapshot_id']==m['snapshot_id']
    assert not (tmp_path/'source_manifest.tmp').exists()
def test_repeated_download_manifest_no_duplicate(tmp_path,monkeypatch):
    monkeypatch.setattr(acquire,'DATA',tmp_path)
    def fake_download(url,destination,max_bytes=0):destination.parent.mkdir(exist_ok=True);destination.write_bytes(b'fixture');return url
    monkeypatch.setattr(acquire,'download',fake_download)
    for _ in range(2):acquire.add_snapshot('test','documents','1','https://www.first.org/','fixture','.json')
    assert len(json.loads((tmp_path/'source_manifest.json').read_text()))==1
