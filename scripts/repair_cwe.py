import json
from app.settings import DATA
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    rows=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))
    m=next(r for r in rows if r['kind']=='cwe')
    old=m['snapshot_id'];m['snapshot_id']=old+'-parser2';m['parser_version']='2'
    repo=Repository()
    import_snapshot(m,repo)
    if old!=m['snapshot_id']:
        repo.query('MATCH (p:Snapshot {snapshot_id:$id}) SET p.status="INVALIDATED",p.invalidation_reason="CWE namespace 8 unsupported by parser 1"',id=old)
    (DATA/'source_manifest.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
    repo.close()
