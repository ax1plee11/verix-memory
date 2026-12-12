"""Checks over actual offline restore and measured performance artifacts."""
import json
from pathlib import Path
import pytest
from app.settings import ROOT,setting
from scripts.reuse_sources import sha
from scripts.backup_restore import restore_test

@pytest.fixture(scope='module')
def folder():
    found=sorted((ROOT/'backup').glob('*/neo4j.dump'))
    assert found,'Real dump is required'
    return found[-1].parent

def read(name):return json.loads((ROOT/'reports'/name).read_text(encoding='utf-8-sig'))
def test_dump_checksum(folder):
    m=json.loads((folder/'backup_manifest.json').read_text(encoding='utf-8'));assert sha(folder/'neo4j.dump')==m['sha256']
def test_backup_has_version_and_no_password(folder):
    text=(folder/'backup_manifest.json').read_text(encoding='utf-8');m=json.loads(text)
    assert m['code_version'] and m['snapshot_ids'] and setting('NEO4J_PASSWORD') not in text
def test_restore_graph_counts(folder):
    m=json.loads((folder/'backup_manifest.json').read_text(encoding='utf-8'));r=read('RESTORE_REPORT.json')
    assert r['statistics_equal'] and r['restored_statistics']==m['statistics']
def test_restore_constraints():assert {'entity_key','fact_key','snapshot_key'}.issubset({r['name'] for r in read('RESTORE_REPORT.json')['constraints']})
def test_restore_http_api_and_consistency():
    r=read('RESTORE_REPORT.json');assert len(r['http_checks'])>=9 and all(c['status_code']==200 for c in r['http_checks']) and r['consistency_check']=='PASSED'
def test_corrupt_dump_is_rejected(folder,tmp_path):
    (tmp_path/'backup_manifest.json').write_bytes((folder/'backup_manifest.json').read_bytes())
    (tmp_path/'neo4j.dump').write_bytes(b'corrupted fixture - not a real dump')
    with pytest.raises(ValueError,match='checksum'):restore_test(tmp_path)
def test_point_latency_target():assert read('PERFORMANCE_REPORT.json')['p95_ms']<=200
def test_batch_latency_target():assert read('PERFORMANCE_REPORT.json')['batch_50_p95_ms']<=2000
def test_five_concurrent_readers_without_errors():
    p=read('PERFORMANCE_REPORT.json');assert p['requests']>=1000 and p['concurrency']==5 and p['errors']==p['batch_errors']==0
def test_reading_during_import_without_errors():
    p=read('PERFORMANCE_DURING_IMPORT.json');assert p['requests']>=1000 and p['errors']==0
def test_repeated_full_import_business_counts_unchanged():assert read('IDEMPOTENCE_REPORT.json')['business_counts_equal']
def test_runtime_memory_budget():
    entries=[json.loads(line) for line in (ROOT/'reports/docker-resources.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    def mib(v):
        value=v.split('/')[0].strip()
        for unit,mult in [('GiB',1024),('MiB',1),('KiB',1/1024),('B',1/(1024*1024))]:
            if value.endswith(unit):return float(value[:-len(unit)])*mult
        raise ValueError(value)
    assert sum(mib(e['MemUsage']) for e in entries if e['Name'].startswith('glebzhan-verix-memory-'))<5120
