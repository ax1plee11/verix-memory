import json
from app.settings import DATA
from scripts.acquire_standards import save,prevention
from graph.repository import Repository
from workers.importer import import_snapshot

if __name__=='__main__':
    repo=Repository()
    for year in ('2021','2025'):
        m=next(x for x in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8')) if x['source_id']=='top10-'+year)
        data=json.loads((DATA/m['path']).read_text(encoding='utf-8'))
        for category in data['categories']:
            code=category['id'].rsplit('-',1)[1]
            component=next(v for k,v in m['components'].items() if k.startswith(code))
            category['description']=prevention((DATA/component['local_path']).read_text(encoding='utf-8-sig'))
        p=DATA/'raw'/f'top10-{year}-with-prevention.json';p.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
        new=save(m['source_id'],'top10',year,m['source_url'],m['license_ref'],p,m['components'])
        import_snapshot(new,repo)
    repo.close()
