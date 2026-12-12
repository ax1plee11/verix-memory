import json
from collections import Counter
from contextlib import contextmanager
from neo4j import GraphDatabase, Query
from app.settings import setting
from validation.models import LABELS, canonical, digest, utc

PUBLIC_FACT='f{.*,snapshot_id:p.snapshot_id,snapshot_sha256:p.snapshot_sha256,source_version:p.source_version,' \
  'retrieved_at:p.retrieved_at,source_url:p.source_url,license_ref:p.license_ref,' \
  'source_checked_at:coalesce(s.checked_at,p.retrieved_at),source_last_import_status:s.last_import_status,source_sync_status:s.sync_status}'

class Repository:
    def __init__(self, query_timeout=None):
        self.query_timeout=query_timeout or int(setting('QUERY_TIMEOUT','30'))
        self.driver = GraphDatabase.driver(setting('NEO4J_URI', 'bolt://127.0.0.1:18687'),
          auth=('neo4j', setting('NEO4J_PASSWORD')), connection_timeout=5, max_transaction_retry_time=10,
          notifications_min_severity='OFF')

    def close(self):
        self.driver.close()

    def link_batches(self):
        # A single sequential scan avoids random property reads through SHA-256 order.
        fields=['fact_id','subject_id','snapshot_id','source_id','source_url','source_version',
          'retrieved_at','license_ref','links']
        projection=','.join(k+':f.'+k for k in fields)
        with self.driver.session(database='neo4j',default_access_mode='READ') as session:
            result=session.run(Query('MATCH (f:Fact) WHERE (f.subject_id IS NOT NULL AND NOT (f)-[:ASSESSMENT_OF]->()) '
              'OR (f.links<>"[]" AND f._classifications_complete IS NULL) '
              'RETURN {'+projection+'} AS f',timeout=3600))
            while rows:=result.fetch(5000):
                yield rows

    def query(self, text, **params):
        with self.driver.session(database='neo4j') as s:
            return s.run(Query(text, timeout=self.query_timeout), **params).data()

    def init(self):
        for label, prop in [('Entity','key'), ('Fact','fact_id'), ('Source','source_id'),
          ('Snapshot','snapshot_id'), ('ImportRun','run_id'), ('KnowledgeProposal','proposal_id'),
          ('ReviewDecision','decision_id'), ('Job','job_id'), ('WriterLock','source_id'),('SystemStatistics','key')]:
            self.query(f'CREATE CONSTRAINT {label.lower()}_key IF NOT EXISTS FOR (n:{label}) REQUIRE n.{prop} IS UNIQUE')
        self.query('CREATE INDEX fact_external IF NOT EXISTS FOR (n:Fact) ON (n.external_id)')
        self.query('CREATE INDEX fact_subject IF NOT EXISTS FOR (n:Fact) ON (n.subject_id)')
        self.query('CREATE INDEX fact_source IF NOT EXISTS FOR (n:Fact) ON (n.source_id)')
        self.query('CREATE INDEX fact_snapshot IF NOT EXISTS FOR (n:Fact) ON (n.snapshot_id)')
        self.query('CREATE INDEX fact_snapshot_external IF NOT EXISTS FOR (n:Fact) ON (n.snapshot_id,n.external_id)')
        from graph.migrations import migrate
        migrate(self)

    def schema_compatible(self):
        from graph.migrations import compatible
        return compatible(self)

    def begin(self, m, run_id):
        self.query('MERGE (s:Source {source_id:$source_id}) SET s.url=$source_url, s.license_ref=$license_ref,s.last_import_status="RUNNING" '
          'MERGE (p:Snapshot {snapshot_id:$snapshot_id}) ON CREATE SET p += $m, p.status="STAGING" '
          'MERGE (p)-[:FROM_SOURCE]->(s) CREATE (r:ImportRun {run_id:$run_id, started_at:$now, status:"RUNNING"}) '
          'MERGE (r)-[:IMPORTS]->(p)', **m, m=m, run_id=run_id, now=utc())

    def write(self, records, m):
        groups = {}
        for rec in records:
            r = rec.model_dump()
            revision=digest([m['source_id'],rec.kind,rec.key,digest(r)])
            groups.setdefault(rec.kind, []).append({
              'key':rec.key,'claim_id':digest([m['snapshot_id'],rec.kind,rec.key]), 'props':{'fact_id':revision,'revision_key':revision,
                'entity_key':rec.key, 'kind':rec.kind, 'external_id':rec.external_id,
                'subject_id':rec.subject_id, 'title':rec.title, 'description':rec.description,
                'state':rec.state, 'published_at':rec.published_at, 'modified_at':rec.modified_at,
                'payload':canonical(rec.properties), 'links':canonical(rec.links),
                'content_sha256':digest(r), 'validation_status':'VERIFIED', **m}})
        for kind, rows in groups.items():
            assert kind in LABELS
            self.query('UNWIND $rows AS row MERGE (e:Entity:'+kind+' {key:row.key}) '
              'MERGE (f:Fact {fact_id:row.props.fact_id}) ON CREATE SET f += row.props '
              'MERGE (f)-[:DESCRIBES]->(e) WITH f,row MATCH (p:Snapshot {snapshot_id:$sid}) '
              'MERGE (f)-[membership:IN_SNAPSHOT {claim_id:row.claim_id}]->(p) ON CREATE SET '
              'membership.source_id=f.source_id,membership.source_url=p.source_url,membership.external_id=f.external_id, '
              'membership.source_version=p.source_version,membership.retrieved_at=p.retrieved_at, '
              'membership.content_sha256=f.content_sha256,membership.license_ref=p.license_ref, '
              'membership.snapshot_id=p.snapshot_id,membership.validation_status="VERIFIED"',rows=rows,sid=m['snapshot_id'])

    def finish(self, m, run_id, counts):
        self.query('MATCH (p:Snapshot {snapshot_id:$sid}), (s:Source {source_id:$source}), '
          '(r:ImportRun {run_id:$run}) SET p.status="PUBLISHED", p.published_at=$now, '
          'p.counts=$counts, s.latest_snapshot=$sid, s.updated_at=$now, r.status="SUCCEEDED", '
          's.source_url=$m.source_url,s.source_version=$m.source_version,s.retrieved_at=$m.retrieved_at, '
          's.content_sha256=$m.snapshot_sha256,s.snapshot_id=$sid,s.external_id=$source,s.validation_status="VERIFIED", '
          'r.finished_at=$now, r.counts=$counts,s.last_import_status="SUCCEEDED",'
          's.sync_status=CASE WHEN s.sync_status="FAILED" AND s.last_error_at IS NOT NULL AND datetime($m.retrieved_at)<datetime(s.last_error_at) THEN "FAILED" ELSE "SUCCEEDED" END,'
          's.last_error_type=CASE WHEN s.sync_status="FAILED" THEN s.last_error_type ELSE null END', sid=m['snapshot_id'], source=m['source_id'],
          run=run_id, now=utc(), counts=canonical(counts),m=m)

    def lookup(self, external_id):
        rows = self.query('MATCH (f:Fact {external_id:$id})-[:IN_SNAPSHOT]->(p:Snapshot {status:"PUBLISHED"}) '
          'MATCH (s:Source {source_id:f.source_id}) WHERE s.latest_snapshot=p.snapshot_id '
          'RETURN '+PUBLIC_FACT+' AS fact ORDER BY f.source_id, f.fact_id LIMIT 100', id=external_id)
        facts = [r['fact'] for r in rows]
        if external_id.startswith('CVE-'):
            facts += [r['fact'] for r in self.query(
              'MATCH (f:Fact {subject_id:$id})-[:IN_SNAPSHOT]->(p:Snapshot {status:"PUBLISHED"}) '
              'MATCH (s:Source {source_id:f.source_id}) WHERE s.latest_snapshot=p.snapshot_id '
              'RETURN '+PUBLIC_FACT+' AS fact ORDER BY f.source_id, f.fact_id LIMIT 100', id=external_id)]
        return self.decode_facts(facts)

    @staticmethod
    def decode_facts(facts):
        for f in facts:
            for key in list(f):
                if key.startswith('_'):f.pop(key)
            f['properties'] = json.loads(f.pop('payload', '{}'))
            f['links'] = json.loads(f.get('links', '[]'))
        return facts

    def advisory_page(self,cve_id,cursor,limit):
        rows=self.query('MATCH (e:Entity {key:$id})<-[:CLASSIFICATION_ASSERTION]-(f:Fact {kind:$kind}) '
          'WHERE f.fact_id>$cursor MATCH (s:Source {source_id:f.source_id}) '
          'MATCH (f)-[:IN_SNAPSHOT]->(p:Snapshot {status:$status}) WHERE s.latest_snapshot=p.snapshot_id '
          'WITH DISTINCT f,p,s ORDER BY f.fact_id LIMIT $limit RETURN '+PUBLIC_FACT+' AS fact',
          id=cve_id,kind='Advisory',cursor=cursor,limit=limit,status='PUBLISHED')
        return self.decode_facts([row['fact'] for row in rows])

    def document_page(self,source_id,cursor,limit):
        rows=self.query('MATCH (s:Source {source_id:$source}) MATCH (f:Fact {kind:$kind})-[:IN_SNAPSHOT]->(p:Snapshot {snapshot_id:s.latest_snapshot}) '
          'WHERE f.fact_id>$cursor WITH f,p,s ORDER BY f.fact_id LIMIT $limit RETURN '+PUBLIC_FACT+' AS fact',
          source=source_id,kind='ReferenceDocument',cursor=cursor,limit=limit)
        return self.decode_facts([row['fact'] for row in rows])

    def stats(self):
        cwe_rows=self.query('MATCH (s:Source {source_id:$id}) MATCH (f:Fact)-[:IN_SNAPSHOT]->(:Snapshot {snapshot_id:s.latest_snapshot}) RETURN f.payload AS payload',id='cwe')
        cwe_types=Counter(json.loads(row['payload']).get('catalog_type','UNKNOWN') for row in cwe_rows)
        return {'total_nodes':self.query('MATCH (n) RETURN count(n) AS n')[0]['n'],
          'total_relationships':self.query('MATCH ()-[r]->() RETURN count(r) AS n')[0]['n'],
          'cwe_catalog_types':dict(cwe_types),
          'nodes':self.query('MATCH (n) UNWIND labels(n) AS label RETURN label,count(*) AS count ORDER BY label'),
          'relationships':self.query('MATCH ()-[r]->() RETURN type(r) AS type,count(*) AS count ORDER BY type'),
          'sources':self.query('MATCH (s:Source) RETURN properties(s) AS source ORDER BY s.source_id'),
          'canonical_vulnerabilities':self.query('MATCH (e:Vulnerability) RETURN count(e) AS n')[0]['n'],
          'canonical_advisories':self.query('MATCH (e:Advisory) RETURN count(e) AS n')[0]['n'],
          'active_facts_by_kind':self.query('MATCH (s:Source) MATCH (f:Fact)-[:IN_SNAPSHOT]->(:Snapshot {snapshot_id:s.latest_snapshot}) '
            'RETURN f.kind AS kind,count(f) AS count ORDER BY kind'),
          'cve_list_states':self.query('MATCH (s:Source {source_id:$id}) MATCH (f:Fact)-[:IN_SNAPSHOT]->(:Snapshot {snapshot_id:s.latest_snapshot}) '
            'RETURN f.state AS state,count(f) AS count ORDER BY state',id='cvelist')}
