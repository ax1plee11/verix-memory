import json
from app.settings import ROOT
from scripts.acquire_p1 import main as osv
from scripts.acquire_p1_extra import main as references
from scripts.acquire_standards import top10,cvss,asvs as stable_asvs
from sources.acquire import add_snapshot
from app.settings import DATA

def refresh():
    osv();references()
    for report in ('P1_ACQUISITION.json','P1_EXTRA_ACQUISITION.json'):
        rows=json.loads((ROOT/'reports'/report).read_text(encoding='utf-8'))
        if any(row['status']=='FAILED' for row in rows):raise RuntimeError('P1 acquisition incomplete: '+report)
    add_snapshot('ubuntu','osv','download-snapshot','https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip',
      'https://documentation.ubuntu.com/security/security-updates/osv/','.zip')
    top10('2021');top10('2025');cvss()
    stable_asvs()

if __name__=='__main__':refresh()
