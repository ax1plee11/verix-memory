"""Conservative history maintenance: verified archives, never delete graph history."""
import gzip
import json
import os
import shutil
from datetime import datetime,timezone,timedelta
from pathlib import Path
from app.settings import ROOT,DATA
from scripts.reuse_sources import sha
from validation.models import utc,canonical
from validation.storage import check_budget

def archive_file(path,destination):
    destination.mkdir(parents=True,exist_ok=True)
    original=sha(path);target=destination/(original+'.gz')
    if not target.exists():
        temporary=target.with_suffix('.tmp')
        with path.open('rb') as src,gzip.open(temporary,'wb') as out:shutil.copyfileobj(src,out)
        os.replace(temporary,target)
    import hashlib
    actual=hashlib.sha256()
    with gzip.open(target,'rb') as src:
        while chunk:=src.read(1024*1024):actual.update(chunk)
    if actual.hexdigest()!=original:raise ValueError('History archive round-trip checksum mismatch')
    return {'original_name':path.name,'sha256':original,'archive':target.name,
      'archive_sha256':sha(target),'original_bytes':path.stat().st_size,'archive_bytes':target.stat().st_size}

def main():
    policy=json.loads((ROOT/'config/retention.json').read_text(encoding='utf-8'))
    destination=DATA/'history-archive';archives=[]
    cutoff=datetime.now(timezone.utc)-timedelta(days=policy['epss_hot_days'])
    for path in (DATA/'raw').glob('*epss*'):
        if path.is_file() and not path.is_symlink() and datetime.fromtimestamp(path.stat().st_mtime,timezone.utc)<cutoff:
            archives.append(archive_file(path,destination))
    destination.mkdir(exist_ok=True)
    atomic=destination/'manifest.tmp';atomic.write_text(canonical({'at':utc(),'archives':archives}),encoding='utf-8')
    os.replace(atomic,destination/'manifest.json')
    report={'at':utc(),'policy':policy,'archives':archives,'graph_history_deleted':0,
      'source_files_deleted':0,'storage':check_budget(DATA)}
    (ROOT/'reports/HISTORY_POLICY_REPORT.json').write_text(canonical(report),encoding='utf-8')
    print(canonical(report))

if __name__=='__main__':main()
