"""Daily verified backup with bounded retention and safe restore-volume cleanup."""
import json
import re
import shutil
from datetime import datetime
from app.settings import ROOT
from scripts.backup_restore import backup,restore_test,command
from validation.models import utc

def retention(dry_run=False):
    base=(ROOT/'backup').resolve();entries=[]
    for folder in base.iterdir():
        if not folder.is_dir() or folder.is_symlink() or not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z',folder.name):continue
        m=folder/'backup_manifest.json'
        if not m.exists():continue
        meta=json.loads(m.read_text(encoding='utf-8'))
        if meta.get('restore_status')=='PASSED':entries.append(folder)
    entries.sort(reverse=True);keep=set(entries[:7]);weeks=set()
    for folder in entries:
        iso=datetime.strptime(folder.name,'%Y%m%dT%H%M%SZ').isocalendar();week=(iso.year,iso.week)
        if week not in weeks and len(weeks)<4:keep.add(folder);weeks.add(week)
    removed=[]
    allowed={'neo4j.dump','backup_manifest.json','SHA256SUMS.txt'}
    for folder in entries:
        if folder in keep:continue
        if folder.resolve().parent!=base:raise ValueError('Retention path escapes backup root')
        files=list(folder.iterdir())
        if any(f.name not in allowed or f.is_symlink() or not f.is_file() for f in files):continue
        if not dry_run:
            for f in files:
                if f.resolve().parent!=folder.resolve():raise ValueError('Unsafe backup retention member')
                f.unlink()
            folder.rmdir()
        removed.append(folder.name)
    return {'kept':[p.name for p in sorted(keep)],'removed':removed,'dry_run':dry_run}

def cleanup_restore_volume(report):
    volume=report['fresh_volume']
    if report['status']!='PASSED' or not re.fullmatch(r'glebzhan-memory-restore-[a-f0-9]{8}-data',volume):
        raise ValueError('Refusing to remove unverified or unrelated volume')
    meta=json.loads(command(['docker','volume','inspect',volume]))[0]
    if meta.get('Labels',{}).get('verix-memory.restore-test')!='true':raise ValueError('Restore-volume label missing')
    command(['docker','volume','rm',volume])

def main():
    if shutil.disk_usage(ROOT).free<12*1024**3:raise RuntimeError('Less than 12 GiB free; offline restore not started')
    folder=backup();restore_test(folder)
    report=json.loads((ROOT/'reports/RESTORE_REPORT.json').read_text(encoding='utf-8'))
    cleanup_restore_volume(report)
    result={'at':utc(),'backup_directory':str(folder),'restore':'PASSED','restore_volume_removed':True,'retention':retention()}
    (ROOT/'reports/DAILY_BACKUP_RESULT.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')

if __name__=='__main__':main()
