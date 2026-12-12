import time
from graph.repository import Repository
from neo4j.exceptions import ServiceUnavailable
from validation.models import utc

if __name__=='__main__':
    for i in range(90):
        r=Repository()
        try:r.query('RETURN 1');break
        except ServiceUnavailable:time.sleep(2)
        finally:r.close()
    else:raise SystemExit('Startup failed')
    r=Repository();r.query('MATCH (r:ImportRun {status:"RUNNING"}) SET r.status="INTERRUPTED",r.finished_at=$now,r.reason="Isolated storage migration; resume by idempotent MERGE"',now=utc());r.close()
    from workers.importer import run
    run()
