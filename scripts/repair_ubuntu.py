import json
from app.settings import DATA
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    rows=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'));m=next(r for r in rows if r['source_id']=='ubuntu')
    original=m['snapshot_id'];m['snapshot_id']=original+'-parser2';m['parser_version']='2'
    r=Repository();import_snapshot(m,r)
    if original!=m['snapshot_id']:
        r.query('MATCH (p:Snapshot {snapshot_id:$id}) SET p.status=$status,p.invalidation_reason=$reason',
          id=original,status='INVALIDATED',reason='OSV upstream mapping now retained explicitly')
    (DATA/'source_manifest.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
    r.close()
