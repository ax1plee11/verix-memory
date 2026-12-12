from graph.repository import Repository

if __name__=='__main__':
    r=Repository()
    for label,prop in [('Fact','source_id'),('Entity','key'),('Snapshot','source_id'),
      ('ImportRun','run_id'),('Source','source_id'),('WriterLock','source_id')]:
        r.query(f'MATCH (n:{label}) WHERE n.{prop} STARTS WITH $prefix DETACH DELETE n',prefix='fixture-')
    r.close();print('Removed interrupted synthetic test fixtures only')
