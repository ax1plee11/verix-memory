"""Stream every fact and validate materialized assertions against its declarations."""
import json
from collections import Counter,defaultdict
from app.settings import ROOT
from graph.repository import Repository
from validation.models import digest,canonical,utc

def main():
    repo=Repository(query_timeout=300)
    counts=Counter({key:0 for key in ('missing_edges','unexpected_edges','relationship_provenance_errors','relationship_content_errors')})
    by_source=defaultdict(Counter)
    missing=ROOT/'reports/UNMATCHED_CLASSIFICATIONS.jsonl'
    with missing.open('w',encoding='utf-8') as out,repo.driver.session(database='neo4j') as session:
        result=session.run('MATCH (f:Fact) RETURN properties(f) AS f')
        while rows:=result.fetch(2000):
            facts={row['f']['fact_id']:row['f'] for row in rows}
            edges=defaultdict(list)
            for row in repo.query('UNWIND $ids AS id MATCH (f:Fact {fact_id:id}) OPTIONAL MATCH (f)-[r:CLASSIFICATION_ASSERTION]->(e) RETURN id,properties(r) AS r,e.key AS target',ids=list(facts)):
                if row['r']:edges[row['id']].append(row)
            targets={link['target_id'] for f in facts.values() for link in json.loads(f['links'])}
            existing={row['key'] for row in repo.query('UNWIND $ids AS id MATCH (e:Entity {key:id}) RETURN e.key AS key',ids=list(targets))}
            for fid,f in facts.items():
                counts['facts_checked']+=1;source=by_source[f['source_id']];source['facts_checked']+=1
                declared={digest([fid,link]):link for link in json.loads(f['links'])}
                actual={r['r'].get('assertion_id'):r for r in edges[fid]}
                expected={key for key,link in declared.items() if link['target_id'] in existing}
                counts['missing_edges']+=len(expected-actual.keys());counts['unexpected_edges']+=len(actual.keys()-expected)
                source['materialized_classifications']+=len(actual)
                for key,link in declared.items():
                    source['declared_classifications']+=1
                    if link['target_id'] not in existing:
                        source['unmatched_classifications']+=1;counts['unmatched_classifications']+=1
                        out.write(canonical({'fact_id':fid,'source_id':f['source_id'],'snapshot_id':f['snapshot_id'],
                          'target_id':link['target_id'],'nature':link['type'],'reason':'TARGET_NOT_IN_IMPORTED_CANONICAL_CATALOG'})+'\n')
                for key,row in actual.items():
                    r=row['r'];link=declared.get(key,{})
                    for field in ('source_id','source_url','source_version','retrieved_at','license_ref'):
                        if r.get(field)!=f.get(field):counts['relationship_provenance_errors']+=1
                    if r.get('content_sha256')!=digest(link) or r.get('nature')!=link.get('type') or row['target']!=link.get('target_id'):
                        counts['relationship_content_errors']+=1
            if counts['facts_checked']%100000==0:print('AUDITED',counts['facts_checked'],flush=True)
    failures=sum(counts[k] for k in ('missing_edges','unexpected_edges','relationship_provenance_errors','relationship_content_errors'))
    report={'at':utc(),'status':'PASSED' if failures==0 else 'FAILED','counts':dict(counts),
      'by_source':{k:dict(v) for k,v in by_source.items()},'unmatched_register':missing.name}
    (ROOT/'reports/RELATIONSHIP_AUDIT.json').write_text(canonical(report),encoding='utf-8');repo.close()
    print(canonical(report),flush=True)
    if failures:raise RuntimeError('Relationship audit failed')

if __name__=='__main__':main()
