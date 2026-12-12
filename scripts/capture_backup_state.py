from graph.repository import Repository
from validation.models import canonical

if __name__=='__main__':
    r=Repository()
    state={'active_imports':r.query('MATCH (r:ImportRun {status:$status}) RETURN count(r) AS n',status='RUNNING')[0]['n'],
      'active_jobs':r.query('MATCH (j:Job {status:$status}) RETURN count(j) AS n',status='RUNNING')[0]['n'],
      'statistics':r.stats()}
    state['schema']=r.query('MATCH (s:SchemaMetadata {key:$key}) RETURN s.version AS version,s.state AS state',key='graph')[0]
    state['active_writers']=r.query('MATCH (w:WriterLock) WHERE w.owner<>$empty AND w.expires_at>datetime() RETURN count(w) AS n',empty='')[0]['n']
    keys=[x['id'] for x in r.query('MATCH (e:Vulnerability) RETURN e.key AS id ORDER BY e.key LIMIT 5')]+['CWE-79','CWE-89','CWE-20','ASVS:5.0.0:V1.1.1']
    state['sample_keys']=keys
    state['sample_hashes']=r.query('MATCH (e:Entity) WHERE e.key IN $keys MATCH (f:Fact)-[:DESCRIBES]->(e) '
      'RETURN f.fact_id AS fact_id,f.content_sha256 AS content_sha256 ORDER BY fact_id',keys=keys)
    r.close();print(canonical(state),flush=True)
