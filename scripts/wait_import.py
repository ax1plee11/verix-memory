import time
from neo4j.exceptions import ServiceUnavailable
from graph.repository import Repository

if __name__=='__main__':
    for attempt in range(60):
        r=Repository()
        try:
            r.query('RETURN 1 AS ok');break
        except ServiceUnavailable:
            print('Waiting for isolated Neo4j startup',attempt+1,flush=True)
            time.sleep(5)
        finally:r.close()
    else: raise SystemExit('Neo4j unavailable after startup deadline')
    from workers.importer import run
    run()
