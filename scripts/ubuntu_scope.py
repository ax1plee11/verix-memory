"""Classify the full acquired Ubuntu snapshot without deleting history."""
import json,re
from collections import Counter
from app.settings import ROOT
from graph.repository import Repository
from validation.models import canonical,utc

def classify(ecosystems,supported):
    standard=set();subscription=set();historical=set();unknown=set()
    for ecosystem in ecosystems:
        value=ecosystem or ''
        if value.startswith('Ubuntu:Pro:'):
            subscription.add(value);continue
        match=re.fullmatch(r'Ubuntu:(Pro:)?(\d{2}\.\d{2})(?::LTS)?',value)
        if not match:unknown.add(value);continue
        if match[1]:subscription.add(value)
        elif match[2] in supported:standard.add(value)
        else:historical.add(value)
    return {'standard_supported':sorted(standard),'subscription_only':sorted(subscription),
      'historical':sorted(historical),'unclassified':sorted(unknown)}

def main():
    scope=json.loads((ROOT/'config/ubuntu-scope.json').read_text(encoding='utf-8'))
    repo=Repository();counts=Counter();ecosystems=Counter();total=0
    register=ROOT/'reports/UBUNTU_SCOPE_RECORDS.jsonl'
    with register.open('w',encoding='utf-8') as out,repo.driver.session(database='neo4j') as session:
        rows=session.run('MATCH (s:Source {source_id:"ubuntu"}) MATCH (f:Fact {source_id:"ubuntu"})-[:IN_SNAPSHOT]->(p:Snapshot {snapshot_id:s.latest_snapshot}) RETURN f.external_id AS id,f.payload AS payload,p.snapshot_id AS snapshot_id')
        for row in rows:
            fixes=json.loads(row['payload']).get('fixes',[])
            es={f.get('ecosystem') for f in fixes};groups=classify(es,set(scope['standard_supported_releases']))
            total+=1;ecosystems.update(e or 'UNKNOWN' for e in es)
            for name,values in groups.items():
                if values:counts[name]+=1
            out.write(canonical({'id':row['id'],'snapshot_id':row['snapshot_id'],**groups})+'\n')
    report={'at':utc(),'status':'PASSED' if total else 'FAILED','scope':scope,'records':total,
      'record_counts_by_scope':dict(counts),'ecosystem_record_counts':dict(ecosystems),
      'register':register.name,'note':'Counts overlap when an advisory covers several release/support classes. Full history is retained.'}
    (ROOT/'reports/UBUNTU_SCOPE_REPORT.json').write_text(canonical(report),encoding='utf-8');repo.close()
    if not total:raise RuntimeError('No published Ubuntu records')
    print(canonical(report))

if __name__=='__main__':main()
