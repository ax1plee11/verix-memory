import json
import pytest
from sources.parsers import parse_cvelist,parse_osv,parse_documents,nvd_record
from tests.test_parsers import zipped
from scripts.acquire_standards import prevention

def test_unknown_nvd_status_is_unknown():assert nvd_record({'cve':{'id':'CVE-2026-1234','vulnStatus':'New upstream state'}}).state=='UNKNOWN'
def test_cvelist_zip(tmp_path):
    p=zipped(tmp_path,'cvelist/cves/2026/1xxx/CVE-2026-1234.json',json.dumps({'cveMetadata':{'cveId':'CVE-2026-1234','state':'PUBLISHED'},'containers':{'cna':{'descriptions':[{'lang':'en','value':'Defensive fixture'}],'providerMetadata':{'shortName':'fixture'}}}}))
    r=list(parse_cvelist(p))[0];assert r.description=='Defensive fixture' and r.properties['publisher']=='fixture'
def test_osv_fixed_versions(tmp_path):
    p=zipped(tmp_path,'GHSA-fixture.json',json.dumps({'id':'GHSA-fixture','aliases':['CVE-2026-1234'],'details':'THIS FULL TEXT MUST NOT BE IMPORTED','affected':[{'package':{'ecosystem':'PyPI','name':'fixture'},'ranges':[{'events':[{'introduced':'0'},{'fixed':'2.0'}]}]}]}))
    r=list(parse_osv(p))[0]
    assert r.properties['fixes'][0]['fixed_versions']==['2.0'] and r.description==''
def test_osv_withdrawal(tmp_path):
    p=zipped(tmp_path,'x.json',json.dumps({'id':'GHSA-fixture','withdrawn':'2026-01-01T00:00:00Z'}))
    assert list(parse_osv(p))[0].state=='WITHDRAWN'
def test_osv_non_cve_alias_not_canonical(tmp_path):
    p=zipped(tmp_path,'x.json',json.dumps({'id':'GHSA-fixture','aliases':['PYSEC-fixture']}))
    assert list(parse_osv(p))[0].links==[]
def test_document_contract_validation(tmp_path):
    p=tmp_path/'documents.json';p.write_text(json.dumps([{'kind':'ReferenceDocument','key':'CVSS:4.0','external_id':'CVSS:4.0'}]))
    assert list(parse_documents(p))[0].kind=='ReferenceDocument'

@pytest.mark.parametrize('heading',['How to Prevent','How to prevent.'])
def test_official_top10_prevention_heading_variants(heading):
    assert prevention('## '+heading+'\n\nValidate permissions.\n\n## References\nOther text')=='Validate permissions.'

def test_weekly_refresh_entrypoint_imports():
    from sources.refresh_p1 import refresh
    assert callable(refresh)
