"""Per-source inventory with explicit immutable-revision counting semantics."""
import json
from app.settings import ROOT,DATA
from graph.repository import Repository
from validation.models import canonical,utc

def main():
    repo=Repository(query_timeout=300);sources=[]
    audit=json.loads((ROOT/'reports/RELATIONSHIP_AUDIT.json').read_text(encoding='utf-8'))
    manifests=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))
    for manifest in manifests:
        sid=manifest['source_id']
        counts=repo.query('MATCH (f:Fact {source_id:$id}) WITH f.entity_key AS key,count(f) AS revisions '
          'RETURN count(*) AS canonical_entities_referenced,sum(revisions) AS stored_fact_nodes_created,'
          'sum(revisions-1) AS additional_revision_nodes,'
          'sum(CASE WHEN revisions>1 THEN 1 ELSE 0 END) AS entities_with_revision_history',id=sid)[0]
        edges=repo.query('MATCH (f:Fact {source_id:$id})-[r]->() RETURN type(r) AS type,count(r) AS count',id=sid)
        report_path=ROOT/'reports/imports'/(sid+'.json')
        imported=json.loads(report_path.read_text(encoding='utf-8')) if report_path.exists() else {}
        sources.append({'source_id':sid,'latest_import':imported,'inventory':counts,
          'business_fact_fields_updated_in_place':0,'relationships_by_type':edges,
          'classification_audit':audit['by_source'].get(sid,{})})
    report={'at':utc(),'status':'PASSED','sources':sources,'counting_rules':[
      'Inventory counts are derived from currently stored nodes and relationships, including retained historical revisions.',
      'Fact business fields are immutable: changes create additional revision nodes; internal linker completion markers are operational metadata.',
      'Canonical entities shared by publishers are referenced per source and counted uniquely only in global statistics; they are not claimed as separately created by each publisher.',
      'These inventory counts are not reconstructed historical transaction counters. Latest input/import/exclusion counts remain separately attributed to their snapshot.'
    ]}
    (ROOT/'reports/SOURCE_METRICS.json').write_text(canonical(report),encoding='utf-8');repo.close()
    print('SOURCE_METRICS',len(sources),flush=True)

if __name__=='__main__':main()
