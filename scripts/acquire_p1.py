import json
from app.settings import ROOT,DATA
from sources.acquire import download
from scripts.acquire_standards import save
from validation.models import utc

def main():
    rows=[]
    for ecosystem in ('PyPI','npm','Go','Maven','crates.io','NuGet','Packagist'):
        sid='osv-'+ecosystem.lower();p=DATA/'raw'/(sid+'.zip')
        url=f'https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip'
        try:
            download(url,p)
            m=save(sid,'osv','download-'+utc(),url,'https://google.github.io/osv.dev/data/',p)
            rows.append({'source_id':sid,'status':'DOWNLOADED','snapshot_id':m['snapshot_id']})
        except Exception as e:
            rows.append({'source_id':sid,'status':'FAILED','error_type':type(e).__name__,'at':utc()})
        print(rows[-1],flush=True)
        (ROOT/'reports/P1_ACQUISITION.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')

if __name__=='__main__':main()
