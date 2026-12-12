import json
from app.settings import ROOT,DATA
from graph.repository import Repository
from scripts.reuse_sources import sha
from validation.models import utc

if __name__=='__main__':
    report_path=ROOT/'reports/INDEPENDENT_VERIFICATION.json'
    report=json.loads(report_path.read_text(encoding='utf-8'));repo=Repository()
    for m in json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8')):
        if m['kind']!='top10':continue
        data=json.loads((DATA/m['path']).read_text(encoding='utf-8'));ids=[];errors=[]
        for category in data['categories']:
            identifier=category['id'];ids.append(identifier);code=identifier.rsplit('-',1)[1]
            original=next(value for name,value in m['components'].items() if name.startswith(code))
            p=DATA/original['local_path']
            if sha(p)!=original['sha256']:errors.append({'id':identifier,'reason':'Original page checksum mismatch'});continue
            raw=p.read_text(encoding='utf-8-sig');facts=repo.lookup(identifier)
            f=next((x for x in facts if x['snapshot_id']==m['snapshot_id']),None)
            if not f or not f.get('description'):errors.append({'id':identifier,'reason':'Missing verified prevention advice'});continue
            prevention_start=raw.lower().find('## how to prevent')
            if prevention_start<0 or any(line.strip() not in raw[prevention_start:] for line in f['description'].splitlines() if line.strip()):
                errors.append({'id':identifier,'reason':'Advice differs from original official prevention section'})
        replacement={'source_id':m['source_id'],'snapshot_id':m['snapshot_id'],'source_records':len(ids),'sample_size':len(ids),
          'ids':ids,'mismatches':errors,'status':'FAILED' if errors else 'PASSED',
          'method':'All categories, original page SHA-256 and direct line comparison of prevention advice'}
        report['sources']=[r for r in report['sources'] if r['source_id']!=m['source_id']]+[replacement]
        print(m['source_id'],replacement['status'],len(ids))
    report['sample_total']=sum(r.get('sample_size',0) for r in report['sources']);report['at']=utc()
    report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8');repo.close()
    if any(r['status']!='PASSED' for r in report['sources']):raise SystemExit(1)
