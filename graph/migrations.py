"""Append-only, checksummed migrations. Public API schema remains 1.0."""
import hashlib
from graph.lease import WriterLease
from validation.models import utc

CURRENT_VERSION=2
MIGRATIONS={
 1:[
  'CREATE CONSTRAINT schema_migration_version IF NOT EXISTS FOR (m:SchemaMigration) REQUIRE m.version IS UNIQUE',
  'CREATE CONSTRAINT schema_metadata_key IF NOT EXISTS FOR (m:SchemaMetadata) REQUIRE m.key IS UNIQUE',
 ],
 2:[
  'CREATE CONSTRAINT fact_revision_key IF NOT EXISTS FOR (f:Fact) REQUIRE f.revision_key IS UNIQUE',
  'CREATE INDEX fact_revision_lookup IF NOT EXISTS FOR (f:Fact) ON (f.source_id,f.entity_key,f.content_sha256)',
  'CREATE INDEX snapshot_source IF NOT EXISTS FOR (s:Snapshot) ON (s.source_id)',
  'CREATE CONSTRAINT snapshot_record_claim IF NOT EXISTS FOR ()-[r:IN_SNAPSHOT]-() REQUIRE r.claim_id IS UNIQUE',
 ]}

def checksum(version):
    return hashlib.sha256('\n'.join(MIGRATIONS[version]).encode()).hexdigest()

def migrate(repo):
    repo.query(MIGRATIONS[1][0]);repo.query(MIGRATIONS[1][1])
    if compatible(repo):return CURRENT_VERSION
    with WriterLease(repo,'__schema_migration__'):
        rows=repo.query('MATCH (m:SchemaMigration) RETURN m.version AS version,m.checksum AS checksum')
        applied={r['version']:r['checksum'] for r in rows}
        if any(v>CURRENT_VERSION for v in applied):raise RuntimeError('Database schema is newer than this application')
        for version in sorted(MIGRATIONS):
            expected=checksum(version)
            if version in applied:
                if applied[version]!=expected:raise RuntimeError('Applied migration checksum mismatch')
                continue
            repo.query('MERGE (m:SchemaMetadata {key:$key}) SET m.state=$state',key='graph',state='MIGRATING')
            for statement in MIGRATIONS[version]:repo.query(statement)
            repo.query('CREATE (m:SchemaMigration {version:$version,checksum:$checksum,applied_at:$now}) '
              'MERGE (s:SchemaMetadata {key:$key}) SET s.version=$version,s.state=$state,s.updated_at=$now',
              version=version,checksum=expected,now=utc(),key='graph',state='READY')
        return CURRENT_VERSION

def compatible(repo):
    rows=repo.query('MATCH (m:SchemaMetadata {key:$key}) RETURN m.version AS version,m.state AS state',key='graph')
    if not (rows and rows[0]['version']==CURRENT_VERSION and rows[0]['state']=='READY'):return False
    applied=repo.query('MATCH (m:SchemaMigration) RETURN m.version AS version,m.checksum AS checksum')
    return {r['version']:r['checksum'] for r in applied}=={v:checksum(v) for v in MIGRATIONS}
