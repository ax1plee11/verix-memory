import json
from app.settings import DATA
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    repo=Repository();repo.init()
    rows=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))
    for m in rows:
        if m['kind'] not in {'nvd','cvelist'}:import_snapshot(m,repo)
    repo.close()
