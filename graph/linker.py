"""Materialize only source-declared classification assertions; never infer links."""
import json
from collections import Counter
from graph.repository import Repository
from validation.models import digest,canonical
from app.settings import ROOT

TYPES={'CLASSIFIED_AS','MAPS_TO','REFERS_TO','PART_OF','ChildOf','ParentOf','PeerOf','CanPrecede','CanFollow',
 'CanAlsoBe','Requires','RequiredBy','StartsWith','Overlaps','HasMember'}

def run():
    repo=Repository(query_timeout=120);counts=Counter();processed=0
    for rows in repo.link_batches():
        links=[];subjects=[];expected=[]
        for row in rows:
            f=row['f']
            declared=json.loads(f['links'])
            if declared:expected.append({'fid':f['fact_id'],'count':len(declared)})
            if f.get('subject_id'):
                subjects.append({'fid':f['fact_id'],'target':f['subject_id'],'sid':f['snapshot_id']})
            for link in declared:
                if link['type'] not in TYPES:raise ValueError('Unknown relationship type')
                links.append({'fid':f['fact_id'],'target':link['target_id'],
                  'assertion_id':digest([f['fact_id'],link]),'nature':link['type'],'sid':f['snapshot_id'],
                  'source_id':f['source_id'],'source_url':f['source_url'],'source_version':f['source_version'],
                  'retrieved_at':f['retrieved_at'],'license_ref':f['license_ref'],'content_sha256':digest(link),
                  'validation_status':'VERIFIED'})
        if subjects:
            result=repo.query('UNWIND $rows AS row MATCH (f:Fact {fact_id:row.fid}) MATCH (e:Entity {key:row.target}) '
              'MERGE (f)-[r:ASSESSMENT_OF]->(e) ON CREATE SET r.source_id=f.source_id,r.snapshot_id=row.sid '
              'RETURN count(r) AS n',rows=subjects)
            counts['risk_links']+=result[0]['n'];counts['unmatched_subjects']+=len(subjects)-result[0]['n']
        if links:
            for offset in range(0,len(links),1000):
                chunk=links[offset:offset+1000]
                result=repo.query('UNWIND $rows AS row MATCH (f:Fact {fact_id:row.fid}) MATCH (e:Entity {key:row.target}) '
                  'MERGE (f)-[r:CLASSIFICATION_ASSERTION {assertion_id:row.assertion_id}]->(e) ON CREATE SET r += row '
                  'RETURN count(r) AS n',rows=chunk)
                counts['classification_links']+=result[0]['n'];counts['unmatched_classifications']+=len(chunk)-result[0]['n']
        if expected:
            repo.query('UNWIND $rows AS row MATCH (f:Fact {fact_id:row.fid}) OPTIONAL MATCH (f)-[r:CLASSIFICATION_ASSERTION]->() '
              'WITH f,row,count(r) AS n WHERE n=row.count SET f._classifications_complete=true',rows=expected)
        processed+=len(rows)
        if processed%50000==0:print('Linked assertions from',processed,'source facts',flush=True)
    counts['risk_links']=repo.query('MATCH ()-[r:ASSESSMENT_OF]->() RETURN count(r) AS n')[0]['n']
    counts['classification_links']=repo.query('MATCH ()-[r:CLASSIFICATION_ASSERTION]->() RETURN count(r) AS n')[0]['n']
    counts['unmatched_subjects']=repo.query('MATCH (f:Fact) WHERE f.subject_id IS NOT NULL AND NOT (f)-[:ASSESSMENT_OF]->() RETURN count(f) AS n')[0]['n']
    (ROOT/'reports/LINK_REPORT.json').write_text(canonical(counts),encoding='utf-8')
    print(canonical(counts));repo.close()

if __name__=='__main__':run()
