import argparse
import subprocess
import sys
from app.settings import ROOT

def run(args):subprocess.run(args,cwd=ROOT,check=True)
def tools(module,*args):run(['docker','compose','--profile','tools','run','--rm','tools','python','-m',module,*args])

if __name__=='__main__':
    p=argparse.ArgumentParser(description='VERIX MEMORY operations')
    p.add_argument('command',choices=['up','init','import','sync','test','audit','backup','restore-test','stats'])
    p.add_argument('path',nargs='?');a=p.parse_args()
    if a.command=='up':run(['docker','compose','up','-d','--build'])
    elif a.command=='init':tools('scripts.init_graph')
    elif a.command=='import':tools('workers.importer')
    elif a.command=='sync':tools('sources.acquire');tools('scripts.acquire_missing');tools('workers.importer');tools('graph.linker')
    elif a.command=='test':tools('pytest','-q','--junitxml=reports/container-junit.xml')
    elif a.command=='audit':tools('scripts.audit')
    elif a.command=='stats':tools('scripts.capture_backup_state')
    elif a.command=='backup':run([sys.executable,'-m','scripts.backup_restore','backup'])
    elif a.command=='restore-test':
        if not a.path:p.error('restore-test requires a backup directory')
        run([sys.executable,'-m','scripts.backup_restore','restore-test',a.path])
