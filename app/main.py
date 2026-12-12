import json
import asyncio
import re
import logging
import secrets
import time
import uuid
from collections import defaultdict,deque
from contextlib import asynccontextmanager
from datetime import datetime,timezone
from fastapi import FastAPI,Depends,Header,HTTPException,Request,Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel,Field,ConfigDict
from neo4j.exceptions import Neo4jError,ServiceUnavailable,SessionExpired
from app.settings import setting
from graph.repository import Repository
from validation.models import CVE,CWE,Proposal,canonical,utc

repo=None
MAX_BODY_BYTES=int(setting('MAX_BODY_BYTES','65536'))
MAX_LOOKUP_IDS=int(setting('MAX_LOOKUP_IDS','50'))
RESPONSE_TIMEOUT_SECONDS=float(setting('RESPONSE_TIMEOUT_SECONDS','5'))
if MAX_BODY_BYTES<1024 or not 1<=MAX_LOOKUP_IDS<=50 or not 0<RESPONSE_TIMEOUT_SECONDS<=60:
    raise RuntimeError('Invalid API resource limits')
@asynccontextmanager
async def lifespan(app):
    global repo
    keys=[setting(k,'') for k in ('READ_TOKEN','EVIDENCE_TOKEN','ADMIN_TOKEN')]
    if any(len(k)<24 for k in keys) or len(set(keys))!=3:
        raise RuntimeError('Three distinct tokens of at least 24 characters are required')
    repo=Repository(query_timeout=RESPONSE_TIMEOUT_SECONDS); repo.init()
    yield
    repo.close()

app=FastAPI(title='VERIX MEMORY',version='1.0.0',lifespan=lifespan)
LIMITATION='Справочные сведения не подтверждают наличие нарушения в системе клиента'
DOCUMENT_ID=re.compile(r'(?:CVSS:(?:3\.0|3\.1|4\.0)|OWASP-DEFENSE:[^/\s:]{1,180}:[a-f0-9]{16})$')
rate=defaultdict(deque)

@app.middleware('http')
async def envelope(request:Request,call_next):
    request.state.request_id=str(uuid.uuid4())
    length=request.headers.get('content-length','0')
    try:
        if int(length)>MAX_BODY_BYTES: return JSONResponse({'detail':'Body too large'},status_code=413)
    except ValueError:
        return JSONResponse({'detail':'Invalid Content-Length'},status_code=400)
    if request.method in {'POST','PUT','PATCH'}:
        body=b''
        async for part in request.stream():
            body+=part
            if len(body)>MAX_BODY_BYTES: return JSONResponse({'detail':'Body too large'},status_code=413)
        request._body=body
    try:
        result=await asyncio.wait_for(call_next(request),timeout=RESPONSE_TIMEOUT_SECONDS)
    except TimeoutError:
        result=JSONResponse({'status':'UNAVAILABLE','request_id':request.state.request_id,'detail':'Response deadline exceeded'},status_code=503)
    result.headers['X-Request-ID']=request.state.request_id
    result.headers['Cache-Control']='no-store'
    logging.getLogger('uvicorn.error').info('request_id=%s method=%s status=%s',request.state.request_id,request.method,result.status_code)
    return result

def authorize(authorization:str|None=Header(default=None)):
    if not authorization or not authorization.startswith('Bearer '): raise HTTPException(401,'Bearer token required')
    token=authorization[7:]
    role=None
    for r,key in [('read','READ_TOKEN'),('evidence','EVIDENCE_TOKEN'),('admin','ADMIN_TOKEN')]:
        expected=setting(key,'')
        if expected and secrets.compare_digest(token,expected): role=r
    if role is None: raise HTTPException(401,'Invalid token')
    bucket=rate[role]; now=time.monotonic()
    while bucket and now-bucket[0]>60: bucket.popleft()
    if len(bucket)>=int(setting('RATE_LIMIT','6000')): raise HTTPException(429,'Rate limit exceeded')
    bucket.append(now)
    return role

def reader(role=Depends(authorize)):
    if role not in {'read','admin'}: raise HTTPException(403,'Read permission required')
    return role

def admin(role=Depends(authorize)):
    if role!='admin': raise HTTPException(403,'Admin permission required')
    return role

def evidence(role=Depends(authorize)):
    if role not in {'evidence','admin'}: raise HTTPException(403,'Evidence permission required')
    return role

@app.exception_handler(Neo4jError)
@app.exception_handler(ServiceUnavailable)
@app.exception_handler(SessionExpired)
def db_unavailable(request,exc):
    return JSONResponse({'status':'UNAVAILABLE','request_id':request.state.request_id,'detail':'Database unavailable'},status_code=503)

@app.get('/health/live')
def live(): return {'status':'UP'}

@app.get('/health/ready')
def ready():
    if not repo.schema_compatible():raise HTTPException(503,{'status':'UNAVAILABLE','detail':'Incompatible database schema'})
    return {'status':'READY','database_schema_version':2,'api_schema_version':'1.0'}

def answer(identifier,request):
    facts=repo.lookup(identifier)
    if not facts: raise HTTPException(404,{'status':'NOT_FOUND','id':identifier,'limitations':[LIMITATION]})
    stale=False
    for f in facts:
        stale |= f.get('source_last_import_status')=='FAILED' or f.get('source_sync_status')=='FAILED'
        try:
            d=datetime.fromisoformat((f.get('source_checked_at') or f['retrieved_at']).replace('Z','+00:00'))
            stale |= (datetime.now(timezone.utc)-d).total_seconds()>int(setting('STALE_SECONDS','2592000'))
        except (ValueError,KeyError): stale=True
    return {'request_id':request.state.request_id,'schema_version':'1.0',
      'snapshot_id':sorted({f['snapshot_id'] for f in facts}),
      'status':'STALE' if stale else 'FOUND','facts':facts,'limitations':[LIMITATION]}

@app.get('/api/v1/vulnerabilities/{cve_id}',dependencies=[Depends(reader)])
def vulnerability(cve_id:str,request:Request):
    if not CVE.fullmatch(cve_id): raise HTTPException(400,'Invalid CVE ID')
    return answer(cve_id,request)

@app.get('/api/v1/weaknesses/{cwe_id}',dependencies=[Depends(reader)])
def weakness(cwe_id:str,request:Request):
    if not CWE.fullmatch(cwe_id): raise HTTPException(400,'Invalid CWE ID')
    return answer(cwe_id,request)

@app.get('/api/v1/vulnerabilities/{cve_id}/advisories',dependencies=[Depends(reader)])
def advisories(cve_id:str,request:Request,limit:int=Query(default=50,ge=1,le=50),
  cursor:str=Query(default='',pattern=r'^(?:[a-f0-9]{64})?$')):
    if not CVE.fullmatch(cve_id):raise HTTPException(400,'Invalid CVE ID')
    if not repo.query('MATCH (e:Vulnerability {key:$id}) RETURN e.key AS id',id=cve_id):raise HTTPException(404,'CVE not found')
    facts=repo.advisory_page(cve_id,cursor,limit+1);more=len(facts)>limit;facts=facts[:limit]
    return {'request_id':request.state.request_id,'schema_version':'1.0','facts':facts,
      'status':'PARTIAL' if more else ('FOUND' if facts else 'NOT_FOUND'),
      'next_cursor':facts[-1]['fact_id'] if more else None,'limitations':[LIMITATION]}

@app.get('/api/v1/documents',dependencies=[Depends(reader)])
def documents(request:Request,source_id:str='defense-cards',limit:int=Query(default=50,ge=1,le=50),
  cursor:str=Query(default='',pattern=r'^(?:[a-f0-9]{64})?$')):
    if source_id not in {'defense-cards','cvss'}:raise HTTPException(404,'Reference catalogue not found')
    facts=repo.document_page(source_id,cursor,limit+1);more=len(facts)>limit;facts=facts[:limit]
    return {'request_id':request.state.request_id,'schema_version':'1.0','facts':facts,
      'status':'PARTIAL' if more else ('FOUND' if facts else 'NOT_FOUND'),
      'next_cursor':facts[-1]['fact_id'] if more else None,'limitations':[LIMITATION]}

@app.get('/api/v1/documents/{identifier}',dependencies=[Depends(reader)])
def document(identifier:str,request:Request):
    if len(identifier)>256 or not DOCUMENT_ID.fullmatch(identifier):raise HTTPException(400,'Invalid document ID')
    return answer(identifier,request)

@app.get('/api/v1/controls/{framework}/{version}/{identifier}',dependencies=[Depends(reader)])
def control(framework:str,version:str,identifier:str,request:Request):
    facts=repo.query('MATCH (e:Control {key:$key})<-[:DESCRIBES]-(f:Fact)-[:IN_SNAPSHOT]->(p:Snapshot {status:"PUBLISHED"}) '
      'RETURN f.external_id AS id LIMIT 1',key=f'{framework}:{version}:{identifier}')
    if not facts: raise HTTPException(404,'Control not found')
    a=answer(facts[0]['id'],request)
    a['facts']=[f for f in a['facts'] if f.get('properties',{}).get('framework')==framework and f['properties'].get('version')==version]
    return a

class Lookup(BaseModel):
    model_config=ConfigDict(extra='forbid')
    ids:list[str]=Field(min_length=1,max_length=MAX_LOOKUP_IDS)

@app.post('/api/v1/knowledge/lookup',dependencies=[Depends(reader)])
def lookup(body:Lookup,request:Request):
    if any(len(i)>256 or not (CVE.fullmatch(i) or CWE.fullmatch(i) or DOCUMENT_ID.fullmatch(i)) for i in body.ids): raise HTTPException(400,'Explicit reference IDs required')
    results=[]
    for i in body.ids:
        try: results.append({'id':i,**answer(i,request)})
        except HTTPException as e:
            if e.status_code!=404: raise
            results.append({'id':i,'status':'NOT_FOUND','facts':[]})
    return {'request_id':request.state.request_id,'schema_version':'1.0','status':
      'PARTIAL' if any(r['status']=='NOT_FOUND' for r in results) else
      ('STALE' if any(r['status']=='STALE' for r in results) else 'FOUND'),'results':results,'limitations':[LIMITATION]}

@app.get('/api/v1/sources',dependencies=[Depends(reader)])
def sources():
    return repo.query('MATCH (s:Source) OPTIONAL MATCH (r:ImportRun)-[:IMPORTS]->(:Snapshot)-[:FROM_SOURCE]->(s) '
      'WITH s,r ORDER BY r.started_at DESC WITH s,head(collect(r)) AS last '
      'RETURN properties(s) AS source,last{.run_id,.status,.started_at,.finished_at,.error_type} AS last_import ORDER BY s.source_id')

@app.get('/api/v1/snapshots/{identifier}',dependencies=[Depends(reader)])
def snapshot(identifier:str):
    r=repo.query('MATCH (p:Snapshot {snapshot_id:$id,status:"PUBLISHED"}) RETURN properties(p) AS snapshot',id=identifier)
    if not r: raise HTTPException(404,'Snapshot not found')
    return r[0]

@app.post('/api/v1/proposals',status_code=201,dependencies=[Depends(evidence)])
def propose(body:Proposal):
    pid=str(uuid.uuid4())
    repo.query('CREATE (p:KnowledgeProposal {proposal_id:$id,status:"PENDING",payload:$payload,created_at:$now})',
      id=pid,payload=canonical(body.model_dump(mode='json')),now=utc())
    return {'proposal_id':pid,'status':'PENDING'}

@app.get('/api/v1/proposals/{identifier}',dependencies=[Depends(evidence)])
def proposal(identifier:str):
    r=repo.query('MATCH (p:KnowledgeProposal {proposal_id:$id}) RETURN p.proposal_id AS proposal_id,p.status AS status',id=identifier)
    if not r: raise HTTPException(404,'Proposal not found')
    return r[0]

class Review(BaseModel):
    decision:str=Field(pattern='^(ACCEPT|REJECT)$')
    reason:str=Field(min_length=10,max_length=2000)
    reviewer_id:str=Field(min_length=1,max_length=128)

@app.post('/api/v1/admin/proposals/{identifier}/review',dependencies=[Depends(admin)])
def review(identifier:str,body:Review):
    # Acceptance authorizes further source verification; it never creates facts.
    r=repo.query('MATCH (p:KnowledgeProposal {proposal_id:$id}) SET p._lock=coalesce(p._lock,0)+1 '
      'WITH p WHERE p.status="PENDING" CREATE (d:ReviewDecision {decision_id:$did,decision:$decision,reason:$reason,reviewer_id:$reviewer,decided_at:$now}) '
      'CREATE (p)-[:REVIEWED_BY]->(d) SET p.status=$status RETURN p.status AS status',id=identifier,
      did=str(uuid.uuid4()),decision=body.decision,reason=body.reason,reviewer=body.reviewer_id,
      now=utc(),status='ACCEPTED_PENDING_SOURCE_VERIFICATION' if body.decision=='ACCEPT' else 'REJECTED')
    if not r: raise HTTPException(409,'Proposal absent or already reviewed')
    return r[0]

@app.post('/api/v1/admin/sync',status_code=202,dependencies=[Depends(admin)])
def sync():
    jid=str(uuid.uuid4())
    repo.query('CREATE (j:Job {job_id:$id,status:"QUEUED",created_at:$now})',id=jid,now=utc())
    return {'job_id':jid,'status':'QUEUED'}

@app.get('/api/v1/admin/jobs/{identifier}',dependencies=[Depends(admin)])
def job(identifier:str):
    r=repo.query('MATCH (j:Job {job_id:$id}) RETURN properties(j) AS job',id=identifier)
    if not r: raise HTTPException(404,'Job not found')
    return r[0]

@app.get('/api/v1/admin/stats',dependencies=[Depends(admin)])
def stats():
    rows=repo.query('MATCH (s:SystemStatistics {key:$key}) RETURN s.payload AS payload,s.updated_at AS updated_at',key='graph')
    return {'status':'READY','as_of':rows[0]['updated_at'],'statistics':json.loads(rows[0]['payload'])} if rows else {'status':'PENDING','statistics':None}

def openapi_contract():
    if app.openapi_schema:return app.openapi_schema
    from fastapi.openapi.utils import get_openapi
    schema=get_openapi(title=app.title,version=app.version,routes=app.routes)
    schema.setdefault('components',{}).setdefault('securitySchemes',{})['BearerAuth']={
      'type':'http','scheme':'bearer','bearerFormat':'opaque',
      'description':'Distinct read, evidence and admin tokens; secrets are never included in this contract.'}
    for path,operations in schema['paths'].items():
        if not path.startswith('/api/v1/'):continue
        for operation in operations.values():
            if not isinstance(operation,dict):continue
            operation['security']=[{'BearerAuth':[]}]
            operation['parameters']=[p for p in operation.get('parameters',[]) if p.get('name','').lower()!='authorization']
            operation['x-required-role']='admin' if '/admin/' in path else ('evidence' if '/proposals' in path else 'read')
    app.openapi_schema=schema
    return schema

app.openapi=openapi_contract
