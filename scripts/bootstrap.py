import secrets
from app.settings import ROOT

def bootstrap():
    p=ROOT/'.env'
    if p.exists(): raise SystemExit('Existing .env preserved')
    p.write_text('\n'.join([
      'NEO4J_PASSWORD='+secrets.token_urlsafe(32),
      'READ_TOKEN='+secrets.token_urlsafe(32),
      'EVIDENCE_TOKEN='+secrets.token_urlsafe(32),
      'ADMIN_TOKEN='+secrets.token_urlsafe(32),
      'NEO4J_URI=bolt://127.0.0.1:18687',
      'NEO4J_IMAGE=neo4j:2026.10.1@sha256:7dbd307cc8f35d6a061cf71659d3d8f783c3db9e8c2f5bb9d54f77921931952a',
      'PYTHON_IMAGE=python:3.13.11-slim@sha256:2b9c9803c6a287cafa0a8c917211dddd23dcd2016f049690ee5219f5d3f1636e',
      'API_PORT=18090','']),encoding='utf-8')
    print('Created local .env; secret values are not printed')

if __name__=='__main__': bootstrap()
