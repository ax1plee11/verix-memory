import json
import uuid
import pytest
from graph.repository import Repository
from validation.models import Record,utc,digest

pytestmark=pytest.mark.integration

@pytest.fixture
def graph():
    r=Repository();r.init();uid='fixture-'+uuid.uuid4().hex
    m={'source_id':uid,'source_url':'https://www.first.org/cvss/','source_version':'fixture',
      'retrieved_at':utc(),'license_ref':'SYNTHETIC_TEST_ONLY','snapshot_id':uid+'-snapshot',
      'snapshot_sha256':digest(uid)}
    r.begin(m,uid+'-run')
    rec=Record(kind='ReferenceDocument',key=uid,external_id=uid,title='Synthetic fixture',state='UNKNOWN')
    yield r,m,rec,uid
    r.query('MATCH (f:Fact {source_id:$id}) DETACH DELETE f',id=uid)
    for label,prop,value in [('Source','source_id',uid),('Snapshot','snapshot_id',m['snapshot_id']),
      ('ImportRun','run_id',uid+'-run'),('Entity','key',uid)]:
        r.query(f'MATCH (n:{label} {{{prop}:$value}}) DETACH DELETE n',value=value)
    r.close()

def test_staging_not_visible(graph):
    r,m,rec,_=graph;r.write([rec],m);assert r.lookup(rec.external_id)==[]
def test_published_visible(graph):
    r,m,rec,uid=graph;r.write([rec],m);r.finish(m,uid+'-run',{'imported':1});assert len(r.lookup(rec.external_id))==1
def test_repeated_merge_fact_count(graph):
    r,m,rec,_=graph;r.write([rec],m);r.write([rec],m)
    assert r.query('MATCH (f:Fact {source_id:$id}) RETURN count(f) AS n',id=m['source_id'])[0]['n']==1
def test_repeated_merge_entity_count(graph):
    r,m,rec,_=graph;r.write([rec],m);r.write([rec],m)
    assert r.query('MATCH (e:Entity {key:$id}) RETURN count(e) AS n',id=rec.key)[0]['n']==1
def test_repeated_merge_relationship_count(graph):
    r,m,rec,_=graph;r.write([rec],m);r.write([rec],m)
    assert r.query('MATCH (f:Fact {source_id:$id})-[a]->() RETURN count(a) AS n',id=m['source_id'])[0]['n']==2
def test_fact_hash(graph):
    r,m,rec,uid=graph;r.write([rec],m)
    assert r.query('MATCH (f:Fact {source_id:$id}) RETURN f.content_sha256 AS h',id=uid)[0]['h']==digest(rec.model_dump())
def test_source_provenance_fields(graph):
    r,m,rec,uid=graph;r.write([rec],m)
    f=r.query('MATCH (f:Fact {source_id:$id}) RETURN properties(f) AS f',id=uid)[0]['f']
    assert all(f[k]==v for k,v in m.items())
def test_status_preserved(graph):
    r,m,rec,uid=graph;r.write([rec],m)
    assert r.query('MATCH (f:Fact {source_id:$id}) RETURN f.state AS state',id=uid)[0]['state']=='UNKNOWN'
def test_published_snapshot_pointer(graph):
    r,m,rec,uid=graph;r.write([rec],m);r.finish(m,uid+'-run',{})
    assert r.query('MATCH (s:Source {source_id:$id}) RETURN s.latest_snapshot AS sid',id=uid)[0]['sid']==m['snapshot_id']
def test_snapshot_source_edge(graph):
    r,m,_,uid=graph
    assert r.query('MATCH (:Snapshot {snapshot_id:$sid})-[:FROM_SOURCE]->(:Source {source_id:$id}) RETURN count(*) AS n',sid=m['snapshot_id'],id=uid)[0]['n']==1
def test_import_run_source_edge(graph):
    r,m,_,uid=graph
    assert r.query('MATCH (:ImportRun {run_id:$run})-[:IMPORTS]->(:Snapshot {snapshot_id:$sid}) RETURN count(*) AS n',sid=m['snapshot_id'],run=uid+'-run')[0]['n']==1
def test_run_completion(graph):
    r,m,rec,uid=graph;r.write([rec],m);r.finish(m,uid+'-run',{'imported':1})
    assert r.query('MATCH (r:ImportRun {run_id:$run}) RETURN r.status AS status',run=uid+'-run')[0]['status']=='SUCCEEDED'
def test_constraints_exist(graph):
    r,_,_,_=graph
    assert {'entity_key','fact_key','source_key','snapshot_key'}.issubset({x['name'] for x in r.query('SHOW CONSTRAINTS YIELD name RETURN name')})
def test_parameter_is_literal(graph):
    r,_,_,_=graph;assert r.lookup("' MATCH (n) DETACH DELETE n //")==[]
def test_immutable_fact(graph):
    r,m,rec,uid=graph;r.write([rec],m);changed=rec.model_copy(update={'title':'changed'})
    from neo4j.exceptions import ConstraintError
    with pytest.raises(ConstraintError):r.write([changed],m)
    assert r.query('MATCH (f:Fact {source_id:$id}) RETURN f.title AS title',id=uid)[0]['title']=='Synthetic fixture'
def test_entity_has_expected_label(graph):
    r,m,rec,uid=graph;r.write([rec],m)
    assert r.query('MATCH (e:Entity:ReferenceDocument {key:$id}) RETURN count(e) AS n',id=uid)[0]['n']==1
