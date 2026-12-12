"""Exhaustive structural checks on memberships, identities and risk edges."""
from app.settings import ROOT
from graph.repository import Repository
from validation.models import canonical,utc

CHECKS={
 'membership_source_mismatch':'MATCH (f:Fact)-[:IN_SNAPSHOT]->(p:Snapshot) WHERE f.source_id<>p.source_id RETURN count(*) AS failures',
 'membership_missing_snapshot_provenance':'MATCH (:Fact)-[:IN_SNAPSHOT]->(p:Snapshot) WHERE p.source_id IS NULL OR p.source_url IS NULL OR p.snapshot_sha256 IS NULL OR p.license_ref IS NULL RETURN count(*) AS failures',
 'identity_mismatch':'MATCH (f:Fact)-[:DESCRIBES]->(e:Entity) WHERE f.entity_key<>e.key RETURN count(*) AS failures',
 'risk_target_mismatch':'MATCH (f:Fact)-[:ASSESSMENT_OF]->(e:Entity) WHERE f.subject_id<>e.key OR NOT e:Vulnerability RETURN count(*) AS failures',
 'missing_risk_edge_to_existing_subject':'MATCH (f:Fact) WHERE f.subject_id IS NOT NULL AND EXISTS {MATCH (e:Vulnerability {key:f.subject_id})} AND NOT EXISTS {MATCH (f)-[:ASSESSMENT_OF]->(:Vulnerability {key:f.subject_id})} RETURN count(*) AS failures',
 'source_pointer_not_published':'MATCH (s:Source) WHERE s.latest_snapshot IS NOT NULL AND NOT EXISTS {MATCH (p:Snapshot {snapshot_id:s.latest_snapshot,status:"PUBLISHED"})} RETURN count(*) AS failures'
}

def main():
    repo=Repository(query_timeout=600);checks={}
    for name,query in CHECKS.items():
        checks[name]=repo.query(query)[0]['failures'];print(name,checks[name],flush=True)
    report={'at':utc(),'status':'PASSED' if not any(checks.values()) else 'FAILED','checks':checks}
    (ROOT/'reports/EDGE_INVARIANTS.json').write_text(canonical(report),encoding='utf-8');repo.close()
    if report['status']!='PASSED':raise RuntimeError('Edge invariant failure')

if __name__=='__main__':main()
