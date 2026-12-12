import json
from app.settings import DATA
from scripts.acquire_p1_extra import alpine
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    previous=next(m for m in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8')) if m['source_id']=='alpine')
    current=alpine();r=Repository()
    import_snapshot(current,r)
    if current['snapshot_id']!=previous['snapshot_id']:
        r.query('MATCH (p:Snapshot {snapshot_id:$id}) SET p.status=$status,p.invalidation_reason=$reason',
          id=previous['snapshot_id'],status='INVALIDATED',reason='Community repository has independent EOL; superseded by repository-aware selection')
    r.close()
