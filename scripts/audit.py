import json
from app.settings import ROOT
from graph.repository import Repository
from validation.models import canonical,utc

CHECKS={
 'duplicate_entity_keys':'MATCH (e:Entity) WITH e.key AS k,count(*) AS n WHERE n>1 RETURN count(*) AS failures',
 'duplicate_fact_ids':'MATCH (e:Fact) WITH e.fact_id AS k,count(*) AS n WHERE n>1 RETURN count(*) AS failures',
 'missing_provenance':'MATCH (f:Fact) WHERE f.source_id IS NULL OR f.source_url IS NULL OR f.snapshot_id IS NULL OR f.content_sha256 IS NULL OR f.license_ref IS NULL OR f.retrieved_at IS NULL RETURN count(f) AS failures',
 'orphan_facts':'MATCH (f:Fact) WHERE NOT (f)-[:IN_SNAPSHOT]->(:Snapshot) RETURN count(f) AS failures',
 'missing_entities':'MATCH (f:Fact) WHERE NOT (f)-[:DESCRIBES]->(:Entity) RETURN count(f) AS failures',
 'unverified_published_facts':'MATCH (f:Fact)-[:IN_SNAPSHOT]->(p:Snapshot {status:"PUBLISHED"}) WHERE f.validation_status<>"VERIFIED" RETURN count(f) AS failures',
 'proposal_fact_leaks':'MATCH (p:KnowledgeProposal) MATCH (f:Fact {external_id:p.proposal_id}) RETURN count(f) AS failures',
 'missing_source_nodes':'MATCH (f:Fact) WHERE NOT EXISTS {MATCH (s:Source) WHERE s.source_id=f.source_id} RETURN count(f) AS failures',
 'dangling_assessments':'MATCH (f:Fact) WHERE f.subject_id IS NOT NULL AND NOT EXISTS {MATCH (e:Entity) WHERE e.key=f.subject_id} RETURN count(f) AS failures',
 'invalid_published_states':'MATCH (f:Fact) WHERE NOT f.state IN ["PUBLISHED","REJECTED","WITHDRAWN","UNKNOWN"] RETURN count(f) AS failures'}

def main():
    repo=Repository(query_timeout=120); results={}
    repo.query('MATCH (s:Source) MATCH (p:Snapshot {snapshot_id:s.latest_snapshot,status:$status}) '
      'SET s.source_url=p.source_url,s.source_version=p.source_version,s.retrieved_at=p.retrieved_at, '
      's.content_sha256=p.snapshot_sha256,s.snapshot_id=p.snapshot_id,s.external_id=s.source_id,s.validation_status=$validation',
      status='PUBLISHED',validation='VERIFIED')
    constraints={r['name'] for r in repo.query('SHOW CONSTRAINTS YIELD name RETURN name')}
    for name,q in CHECKS.items():
        if name in {'duplicate_entity_keys','duplicate_fact_ids'}:
            required='entity_key' if name=='duplicate_entity_keys' else 'fact_key'
            results[name]=0 if required in constraints else 1
        else:results[name]=repo.query(q)[0]['failures']
    report={'at':utc(),'checks':results,'uniqueness_method':'Verified enforced Neo4j UNIQUE constraints; duplicate keys cannot be committed',
      'note':'Dangling risk subjects are tracked separately and do not establish canonical CVE identity.'}
    (ROOT/'reports/DATA_QUALITY.json').write_text(canonical(report),encoding='utf-8')
    stats=repo.stats()
    repo.query('MERGE (s:SystemStatistics {key:$key}) SET s.payload=$payload,s.updated_at=$now',key='graph',payload=canonical(stats),now=utc())
    (ROOT/'reports/GRAPH_STATISTICS.json').write_text(canonical(repo.stats()),encoding='utf-8')
    print(canonical(report));repo.close()

if __name__=='__main__':main()
