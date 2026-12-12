import uuid
import pytest
from fastapi.testclient import TestClient
from app.main import app,rate
from app.settings import setting

pytestmark=pytest.mark.integration

@pytest.fixture(scope='module')
def client():
    with TestClient(app) as c:yield c

def auth(role='READ'):
    return {'Authorization':'Bearer '+setting(role+'_TOKEN')}

def test_liveness(client):assert client.get('/health/live').json()['status']=='UP'
def test_readiness_real_database(client):assert client.get('/health/ready').status_code==200
def test_missing_token(client):assert client.get('/api/v1/sources').status_code==401
def test_wrong_token(client):assert client.get('/api/v1/sources',headers={'Authorization':'Bearer invalid'}).status_code==401
def test_basic_token_rejected(client):assert client.get('/api/v1/sources',headers={'Authorization':'Basic invalid'}).status_code==401
def test_sources_read(client):assert client.get('/api/v1/sources',headers=auth()).status_code==200
def test_sources_evidence_forbidden(client):assert client.get('/api/v1/sources',headers=auth('EVIDENCE')).status_code==403
def test_admin_stats_read_forbidden(client):assert client.get('/api/v1/admin/stats',headers=auth()).status_code==403
def test_admin_stats_allowed(client):assert client.get('/api/v1/admin/stats',headers=auth('ADMIN')).status_code==200
def test_invalid_cve(client):assert client.get('/api/v1/vulnerabilities/CVE-1',headers=auth()).status_code==400
def test_invalid_cwe(client):assert client.get('/api/v1/weaknesses/CWE-0',headers=auth()).status_code==400
def test_parameter_injection_rejected(client):assert client.get('/api/v1/vulnerabilities/CVE-2026-1234%20OR%201=1',headers=auth()).status_code==400
def test_unknown_cve(client):assert client.get('/api/v1/vulnerabilities/CVE-9999-9999999',headers=auth()).status_code==404
def test_lookup_empty(client):assert client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':[]}).status_code==422
def test_lookup_oversized(client):assert client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':['CWE-79']*51}).status_code==422
def test_lookup_unknown_field(client):assert client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':['CWE-79'],'query':'MATCH (n)'}).status_code==422
def test_lookup_invalid_identifier(client):assert client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':['arbitrary']}).status_code==400
def test_lookup_partial(client):
    r=client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':['CWE-79','CVE-9999-9999999']})
    assert r.status_code==200 and r.json()['status']=='PARTIAL'
def test_request_id_generated(client):
    r=client.get('/health/live');assert uuid.UUID(r.headers['X-Request-ID'])
def test_no_cache(client):assert client.get('/health/live').headers['Cache-Control']=='no-store'
def test_internal_materialization_flags_not_exposed(client):
    response=client.get('/api/v1/weaknesses/CWE-79',headers=auth());assert response.status_code==200
    assert not any(key.startswith('_') for fact in response.json()['facts'] for key in fact)
def test_body_limit(client):assert client.post('/api/v1/proposals',headers=auth('EVIDENCE'),content='x'*66000).status_code==413
def test_proposal_read_token_forbidden(client):assert client.post('/api/v1/proposals',headers=auth(),json={}).status_code==403
def test_unknown_proposal(client):assert client.get('/api/v1/proposals/missing',headers=auth('EVIDENCE')).status_code==404
def test_unknown_snapshot(client):assert client.get('/api/v1/snapshots/missing',headers=auth()).status_code==404
def test_unknown_job(client):assert client.get('/api/v1/admin/jobs/missing',headers=auth('ADMIN')).status_code==404
def test_unknown_control(client):assert client.get('/api/v1/controls/ASVS/5.0.0/V999',headers=auth()).status_code==404
def test_existing_control(client):assert client.get('/api/v1/controls/ASVS/5.0.0/V1.1.1',headers=auth()).status_code==200
def test_cvss_document_lookup(client):assert client.get('/api/v1/documents/CVSS:4.0',headers=auth()).status_code==200
def test_document_batch_lookup(client):assert client.post('/api/v1/knowledge/lookup',headers=auth(),json={'ids':['CVSS:4.0']}).status_code==200
def test_documents_pagination(client):
    r=client.get('/api/v1/documents?source_id=cvss&limit=2',headers=auth());assert r.status_code==200
    assert len(r.json()['facts'])==2 and r.json()['next_cursor']
def test_documents_unknown_catalogue(client):assert client.get('/api/v1/documents?source_id=unknown',headers=auth()).status_code==404
def test_documents_evidence_forbidden(client):assert client.get('/api/v1/documents',headers=auth('EVIDENCE')).status_code==403
def test_document_invalid_id(client):assert client.get('/api/v1/documents/arbitrary',headers=auth()).status_code==400
def test_advisory_page_invalid_cve(client):assert client.get('/api/v1/vulnerabilities/not-cve/advisories',headers=auth()).status_code==400
def test_advisory_page_unknown_cve(client):assert client.get('/api/v1/vulnerabilities/CVE-9999-9999999/advisories',headers=auth()).status_code==404
def test_advisory_page_invalid_cursor(client):assert client.get('/api/v1/vulnerabilities/CVE-1999-0002/advisories?cursor=invalid',headers=auth()).status_code==422
def test_advisory_page_for_real_cve(client):assert client.get('/api/v1/vulnerabilities/CVE-1999-0002/advisories',headers=auth()).status_code==200

def body():
    return {'source_url':'https://nvd.nist.gov/','observation':'Fixture defensive recommendation',
      'observed_at':'2026-12-10T12:00:00Z','basis':'Official source should be verified',
      'applicability':'Public guidance','task_id':'integration-fixture'}

@pytest.fixture
def pid(client):
    r=client.post('/api/v1/proposals',headers=auth('EVIDENCE'),json=body());assert r.status_code==201
    identifier=r.json()['proposal_id']
    yield identifier
    import app.main as module
    module.repo.query('MATCH (p:KnowledgeProposal {proposal_id:$id}) OPTIONAL MATCH (p)-[:REVIEWED_BY]->(d) DETACH DELETE p,d',id=identifier)

def test_proposal_pending(client,pid):assert client.get('/api/v1/proposals/'+pid,headers=auth('EVIDENCE')).json()['status']=='PENDING'
def test_proposal_hidden_from_reader(client,pid):assert client.get('/api/v1/proposals/'+pid,headers=auth()).status_code==403
def test_proposal_is_not_a_fact(client,pid):
    import app.main as m
    assert m.repo.query('MATCH (f:Fact {external_id:$id}) RETURN count(f) AS n',id=pid)[0]['n']==0
def test_evidence_cannot_review(client,pid):assert client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('EVIDENCE'),json={'decision':'ACCEPT','reason':'Reviewed official source','reviewer_id':'tester'}).status_code==403
def test_reject_proposal(client,pid):
    r=client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json={'decision':'REJECT','reason':'Source is a synthetic fixture','reviewer_id':'tester'})
    assert r.status_code==200 and r.json()['status']=='REJECTED'
def test_accept_remains_quarantined(client,pid):
    r=client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json={'decision':'ACCEPT','reason':'Needs independent source verification','reviewer_id':'tester'})
    assert r.json()['status']=='ACCEPTED_PENDING_SOURCE_VERIFICATION'
def test_review_is_immutable(client,pid):
    b={'decision':'REJECT','reason':'Source is a synthetic fixture','reviewer_id':'tester'}
    assert client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json=b).status_code==200
    assert client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json=b).status_code==409
def test_review_audit_record(client,pid):
    client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json={'decision':'REJECT','reason':'Source is a synthetic fixture','reviewer_id':'tester'})
    import app.main as m
    rows=m.repo.query('MATCH (:KnowledgeProposal {proposal_id:$id})-[:REVIEWED_BY]->(d:ReviewDecision) RETURN d.reviewer_id AS reviewer,d.reason AS reason',id=pid)
    assert rows[0]['reviewer']=='tester' and rows[0]['reason']
def test_invalid_review_decision(client,pid):assert client.post('/api/v1/admin/proposals/'+pid+'/review',headers=auth('ADMIN'),json={'decision':'PUBLISH','reason':'Invalid action requested','reviewer_id':'tester'}).status_code==422
def test_no_private_data_in_proposal(client):
    b=body();b['observation']='password=private'
    assert client.post('/api/v1/proposals',headers=auth('EVIDENCE'),json=b).status_code==422
def test_rate_limit(client,monkeypatch):
    monkeypatch.setenv('RATE_LIMIT','1');rate['read'].clear()
    assert client.get('/api/v1/sources',headers=auth()).status_code==200
    assert client.get('/api/v1/sources',headers=auth()).status_code==429
    rate['read'].clear()
