"""Offline Community dump; isolated fresh restore, no old project containers touched."""
import json
import os
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path
from app.settings import ROOT,DATA,setting
from graph.repository import Repository
from scripts.reuse_sources import sha
from validation.models import utc,canonical

def command(args,log=None):
    result=subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding='utf-8',errors='replace')
    if log is not None:log.append('$ '+' '.join(args)+'\n'+result.stdout)
    if result.returncode:raise RuntimeError('Command failed: '+' '.join(args[:5])+'\n'+result.stdout[-3000:])
    return result.stdout

def backup():
    raw=command(['docker','compose','--profile','tools','run','--rm','--no-deps','tools','python','-m','scripts.capture_backup_state'])
    state=json.loads(next(line for line in reversed(raw.splitlines()) if line.startswith('{')))
    if state['active_imports'] or state['active_jobs'] or state['active_writers'] or state['schema']['state']!='READY':raise RuntimeError('Refusing offline dump while imports, writers, sync or migration are active')
    before=state['statistics']
    folder=ROOT/'backup'/time.strftime('%Y%m%dT%H%M%SZ',time.gmtime());folder.mkdir(parents=True)
    image=setting('NEO4J_IMAGE');logs=[]
    command(['docker','compose','stop','-t','180','memory-worker','memory-api','neo4j'],logs)
    try:
        command(['docker','run','--rm','--network','none','--user','neo4j','-v','glebzhan-verix-memory-graph:/data',
          '-v',str(folder)+':/backups',image,'neo4j-admin','database','dump','neo4j','--to-path=/backups'],logs)
    finally:
        command(['docker','compose','-f','docker-compose.yml','up','-d','neo4j','memory-api','memory-worker'],logs)
    dump=folder/'neo4j.dump'
    manifest={'created_at':utc(),'neo4j_image':image,'edition':'Community','database':'neo4j','schema_version':state['schema']['version'],
      'code_version':command(['git','rev-parse','HEAD']).strip(),
      'snapshot_ids':[s['source'].get('latest_snapshot') for s in before['sources']],
      'sample_keys':state['sample_keys'],'sample_hashes':state['sample_hashes'],
      'sha256':sha(dump),'bytes':dump.stat().st_size,'statistics':before,'restore_status':'NOT_TESTED'}
    (folder/'backup_manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
    (folder/'SHA256SUMS.txt').write_text(manifest['sha256']+'  neo4j.dump\n',encoding='utf-8')
    (ROOT/'reports/BACKUP_LOG.txt').write_text('\n'.join(logs),encoding='utf-8')
    print(str(folder),flush=True)
    return folder

def restore_test(folder):
    folder=Path(folder).resolve();manifest=json.loads((folder/'backup_manifest.json').read_text(encoding='utf-8'))
    if sha(folder/'neo4j.dump')!=manifest['sha256']:raise ValueError('Dump checksum mismatch')
    logs=[];start=time.monotonic();name='glebzhan-memory-restore-'+uuid.uuid4().hex[:8]
    target=DATA/'restore-tests'/name;target.mkdir(parents=True)
    volume=name+'-data'
    command(['docker','volume','create','--label','verix-memory.restore-test=true',volume],logs)
    image=manifest['neo4j_image']
    command(['docker','run','--rm','--network','none','-v',volume+':/data','-v',str(folder)+':/backups:ro',
      image,'neo4j-admin','database','load','neo4j','--from-path=/backups'],logs)
    # A fresh system database creates fresh accounts; no source system database is included.
    restore_password=secrets.token_urlsafe(32)
    env=os.environ.copy();env['NEO4J_AUTH']='neo4j/'+restore_password
    result=subprocess.run(['docker','run','-d','--name',name,'--memory','2g','-p','127.0.0.1::7687',
      '-e','NEO4J_AUTH','-e','NEO4J_server_memory_heap_max__size=512m','-e','NEO4J_server_memory_pagecache_size=256m',
      '-v',volume+':/data',image],cwd=ROOT,env=env,capture_output=True,text=True)
    if result.returncode:raise RuntimeError(result.stderr)
    try:
        mapping=command(['docker','port',name,'7687/tcp']).strip()
        port=mapping.rsplit(':',1)[1]
        original=os.environ.get('NEO4J_URI');original_password=os.environ.get('NEO4J_PASSWORD')
        os.environ['NEO4J_URI']='bolt://127.0.0.1:'+port
        os.environ['NEO4J_PASSWORD']=restore_password
        try:
            for attempt in range(90):
                repo=Repository()
                try:
                    after=repo.stats();break
                except Exception:
                    repo.close();time.sleep(3)
            else:raise RuntimeError('Restore database startup timeout')
            passed=after==manifest['statistics']
            hashes=repo.query('MATCH (e:Entity) WHERE e.key IN $keys MATCH (f:Fact)-[:DESCRIBES]->(e) '
              'RETURN f.fact_id AS fact_id,f.content_sha256 AS content_sha256 ORDER BY fact_id',keys=manifest['sample_keys'])
            hashes_equal=hashes==manifest['sample_hashes'];passed=passed and hashes_equal
            constraints=repo.query('SHOW CONSTRAINTS YIELD name RETURN name ORDER BY name')
            sample=repo.query('MATCH (f:Fact) RETURN f.external_id AS id ORDER BY f.external_id LIMIT 10')
            for row in sample:repo.lookup(row['id'])
            cve_ids=[x['id'] for x in repo.query('MATCH (e:Vulnerability) RETURN e.key AS id ORDER BY e.key LIMIT 5')]
            repo.close()
            http_checks=check_restored_api(cve_ids,logs)
        finally:
            if original is None:os.environ.pop('NEO4J_URI',None)
            else:os.environ['NEO4J_URI']=original
            if original_password is None:os.environ.pop('NEO4J_PASSWORD',None)
            else:os.environ['NEO4J_PASSWORD']=original_password
        report={'status':'PASSED' if passed else 'FAILED','duration_seconds':time.monotonic()-start,
          'restore_code_version':command(['git','rev-parse','HEAD']).strip(),
          'restored_statistics':after,'statistics_equal':passed,'constraints':constraints,'sample_ids':sample,
          'sample_hashes_equal':hashes_equal,
          'limitations':[], 'http_checks':http_checks,
          'fresh_directory':str(target),'fresh_volume':volume,'dump_sha256':manifest['sha256'],'at':utc()}
        command(['docker','stop','-t','180',name],logs)
        command(['docker','run','--rm','--network','none','--memory','2g','-e','HEAP_SIZE=512m',
          '-v',volume+':/data','-v',str(target)+':/reports',image,'neo4j-admin','database','check','neo4j',
          '--max-off-heap-memory=512m','--threads=2','--report-path=/reports'],logs)
        report['consistency_check']='PASSED'
        report['duration_seconds']=time.monotonic()-start
        (ROOT/'reports/RESTORE_REPORT.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
        manifest['restore_status']=report['status']
        (folder/'backup_manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
        print(canonical(report),flush=True)
        if not passed:raise RuntimeError('Restored statistics differ')
    finally:
        logs.append(command(['docker','logs',name]))
        command(['docker','stop','-t','180',name],logs)
        command(['docker','rm',name],logs)
        (ROOT/'reports/RESTORE_LOG.txt').write_text('\n'.join(logs),encoding='utf-8')

def check_restored_api(cve_ids,logs):
    import socket
    import httpx
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    proc=subprocess.Popen([sys.executable,'-m','uvicorn','app.main:app','--host','127.0.0.1','--port',str(port),'--no-access-log'],
      cwd=ROOT,env=os.environ.copy(),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
      creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
    checks=[]
    try:
        with httpx.Client(base_url='http://127.0.0.1:'+str(port),timeout=10,
          headers={'Authorization':'Bearer '+setting('READ_TOKEN')}) as client:
            for attempt in range(60):
                try:
                    response=client.get('/health/ready')
                    if response.status_code==200:break
                except httpx.HTTPError:pass
                time.sleep(1)
            else:raise RuntimeError('Restored HTTP API startup failed')
            for path in ['/health/ready','/api/v1/sources','/api/v1/weaknesses/CWE-79',
              '/api/v1/controls/ASVS/5.0.0/V1.1.1']+['/api/v1/vulnerabilities/'+i for i in cve_ids]:
                response=client.get(path);checks.append({'path':path,'status_code':response.status_code})
                if response.status_code!=200:raise RuntimeError('Restored HTTP check failed: '+path)
    finally:
        proc.terminate()
        try:output=proc.communicate(timeout=10)[0]
        except subprocess.TimeoutExpired:proc.kill();output=proc.communicate()[0]
        logs.append('Restored HTTP API log:\n'+output.decode('utf-8',errors='replace'))
    return checks

if __name__=='__main__':
    if sys.argv[1]=='backup':backup()
    elif sys.argv[1]=='restore-test':restore_test(sys.argv[2])
    elif sys.argv[1]=='both':restore_test(backup())
    else:raise SystemExit('backup | restore-test DIRECTORY | both')
