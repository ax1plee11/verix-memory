import time
from app.settings import ROOT
from graph.repository import Repository

if __name__=='__main__':
    while True:
        r=Repository();active=r.query('MATCH (r:ImportRun {status:$status}) RETURN count(r) AS n',status='RUNNING')[0]['n'];r.close()
        if not active:break
        print('Waiting for',active,'active import(s)',flush=True);time.sleep(10)
    from graph.linker import run as link
    print('LINKING',flush=True);link()
    from scripts.audit import main as audit
    print('AUDITING',flush=True);audit()
    from scripts.independent_verify import main as verify
    print('VERIFYING',flush=True);verify()
    from scripts.performance import main as measure
    print('MEASURING',flush=True);measure()
    print('FINAL CHECKS FINISHED',flush=True)
