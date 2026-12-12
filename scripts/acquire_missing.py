import json
from app.settings import ROOT,DATA
from sources.acquire import add_snapshot,download
from validation.models import utc

def main():
    results=[]
    # CVE List is distinct from NVD; never claim NVD alone as CVE List coverage.
    try:
        m=add_snapshot('cvelist','cvelist','main snapshot',
          'https://codeload.github.com/CVEProject/cvelistV5/zip/refs/heads/main',
          'https://www.cve.org/Legal/TermsOfUse','.zip')
        results.append({'source_id':'cvelist','status':'DOWNLOADED','snapshot_id':m['snapshot_id']})
    except Exception as e:
        results.append({'source_id':'cvelist','status':'FAILED','error_type':type(e).__name__,'at':utc()})
    (ROOT/'reports/MISSING_ACQUISITION.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    print(results,flush=True)
    if any(r['status']=='FAILED' for r in results):raise RuntimeError('CVE List acquisition failed')

if __name__=='__main__':main()
