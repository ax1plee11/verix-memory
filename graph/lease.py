import uuid
from filelock import Timeout

class WriterLease:
    """Database lease serializes writers even across Windows/Linux lock APIs."""
    def __init__(self,repo,source_id):self.repo=repo;self.source_id=source_id;self.owner=uuid.uuid4().hex
    def __enter__(self):
        rows=self.repo.query('MERGE (l:WriterLock {source_id:$id}) ON CREATE SET l.owner="" '
          'SET l.serial=coalesce(l.serial,0)+1 WITH l '
          'WHERE l.owner="" OR l.expires_at<datetime() '
          'SET l.owner=$owner,l.expires_at=datetime()+duration({minutes:30}) RETURN l.owner AS owner',
          id=self.source_id,owner=self.owner)
        if not rows:raise Timeout('Source writer lease is held')
        return self
    def renew(self):
        rows=self.repo.query('MATCH (l:WriterLock {source_id:$id,owner:$owner}) '
          'SET l.expires_at=datetime()+duration({minutes:30}) RETURN l.owner AS owner',id=self.source_id,owner=self.owner)
        if not rows:raise RuntimeError('Source writer lease lost')
    def __exit__(self,*args):
        self.repo.query('MATCH (l:WriterLock {source_id:$id,owner:$owner}) SET l.owner="",l.expires_at=datetime()',id=self.source_id,owner=self.owner)
