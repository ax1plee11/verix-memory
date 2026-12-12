"""Capture publisher notices from explicitly configured official URLs only."""
import json,hashlib
from pathlib import Path
import httpx
from app.settings import ROOT
from validation.models import utc

NOTICES={
 'CISA':'https://raw.githubusercontent.com/cisagov/kev-data/main/LICENSE',
 'CVE':'https://www.cve.org/Resources/Media/Archives/OldWebsite/about/termsofuse.html',
 'CWE':'https://cwe.mitre.org/about/termsofuse.html',
 'NIST':'https://www.nist.gov/open/license',
 'NVD':'https://nvd.nist.gov/developers/terms-of-use',
 'EPSS':'https://www.first.org/epss/faq.html',
 'CVSS':'https://www.first.org/cvss/faq',
 'OWASP-CC-BY-SA-4.0':'https://creativecommons.org/licenses/by-sa/4.0/legalcode.en',
 'GITHUB-ADVISORY':'https://raw.githubusercontent.com/github/advisory-database/main/LICENSE.md',
 'DEBIAN':'https://www.debian.org/license',
 'UBUNTU':'https://canonical.com/legal/intellectual-property-policy',
 'ALPINE':'https://secdb.alpinelinux.org/',
 'OSV':'https://google.github.io/osv.dev/data/'
}

# Redistribute license texts and government notices. Other pages are referenced
# by checksum and URL, with our own attribution instead of copying whole FAQs.
FULL_NOTICES={'CVE','CWE','NIST','OWASP-CC-BY-SA-4.0','GITHUB-ADVISORY','CISA'}
ATTRIBUTION={
 'EPSS':'FIRST EPSS / Empirical Security. Scores retain their source date and model version. See EPSS at https://www.first.org/epss/. No endorsement is implied.',
 'CVSS':'FIRST Common Vulnerability Scoring System. Only versioned document references and published score metadata are included. No endorsement is implied.',
 'DEBIAN':'Debian Security Tracker contributors. Only factual identifiers, selected release/status and fixed-version metadata are retained; advisory prose is excluded.',
 'UBUNTU':'Canonical Ltd and Ubuntu Security contributors. Only factual advisory/package/release and fixed-version metadata are retained. Ubuntu Pro coverage is distinguished from standard support. No endorsement is implied.',
 'ALPINE':'Alpine Linux contributors, Alpine SecDB. Only factual package/release/fixed-version metadata and CVE identifiers are retained. The source index is not represented as a license grant.',
 'OSV':'OSV contributors and the upstream advisory publishers. OSV is an aggregation format, not a blanket license. Only IDs, dates, states, aliases and published package/fixed-version metadata are included; details and code are excluded.'
}

def main():
    folder=ROOT/'docs/notices';folder.mkdir(exist_ok=True);results=[]
    with httpx.Client(timeout=60,follow_redirects=False) as client:
        for name,url in NOTICES.items():
            try:
                response=client.get(url);response.raise_for_status()
                if len(response.content)<100:raise ValueError('Empty notice')
                original_sha=hashlib.sha256(response.content).hexdigest()
                filename=name+'.'+('html' if name in FULL_NOTICES and 'html' in response.headers.get('content-type','') else 'txt')
                content=response.content if name in FULL_NOTICES else (ATTRIBUTION[name]+'\n\nPublisher reference: '+url+'\nSource page SHA-256: '+original_sha+'\nThe referenced FAQ/policy page is not reproduced in this notice.\n').encode()
                (folder/filename).write_bytes(content)
                results.append({'source':name,'url':url,'file':filename,'sha256':hashlib.sha256(content).hexdigest(),
                  'source_sha256':original_sha,'capture_kind':'publisher_notice' if name in FULL_NOTICES else 'attribution_and_reference','status':'CAPTURED'})
            except Exception as error:results.append({'source':name,'url':url,'status':'UNRESOLVED','error_type':type(error).__name__})
    report={'at':utc(),'notices':results,'status':'CAPTURED' if all(r['status']=='CAPTURED' for r in results) else 'REQUIRES_REVIEW'}
    (folder/'manifest.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False))

if __name__=='__main__':main()
