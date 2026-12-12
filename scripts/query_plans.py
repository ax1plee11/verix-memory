"""Capture real query plans without executing arbitrary client Cypher."""
import json
from app.settings import ROOT
from graph.repository import Repository
from validation.models import utc

def main():
    repo=Repository();plans=[]
    queries=[('identity','MATCH (e:Entity {key:$id}) RETURN e.key'),
      ('fact_lookup','MATCH (f:Fact {external_id:$id})-[:IN_SNAPSHOT]->(p:Snapshot {status:"PUBLISHED"}) MATCH (s:Source {source_id:f.source_id}) WHERE s.latest_snapshot=p.snapshot_id RETURN f.fact_id'),
      ('snapshot','MATCH (p:Snapshot {snapshot_id:$id}) RETURN p.snapshot_id')]
    def operators(plan):
        return [plan['operatorType']]+[op for child in plan.get('children',[]) for op in operators(child)]
    with repo.driver.session(database='neo4j') as session:
        for name,query in queries:
            plan=session.run('EXPLAIN '+query,id='CVE-1999-0002').consume().plan
            ops=operators(plan);indexed=any('Index' in op for op in ops)
            plans.append({'name':name,'operators':ops,'indexed':indexed,'plan':plan})
    report={'at':utc(),'status':'PASSED' if all(p['indexed'] for p in plans) else 'FAILED','plans':plans}
    (ROOT/'reports/QUERY_PLANS.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str),encoding='utf-8');repo.close()
    if report['status']!='PASSED':raise RuntimeError('Expected indexed query plan')
    print(report['status'])

if __name__=='__main__':main()
