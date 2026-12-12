import json
from filelock import FileLock
from app.settings import DATA
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    repo=Repository();repo.init()
    for m in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8')):
        if m['kind'] in {'cvelist','top10','documents'}:
            import_snapshot(m,repo)
    repo.close()
