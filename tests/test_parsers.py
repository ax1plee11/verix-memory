import gzip
import json
import zipfile
import pytest
from pydantic import ValidationError
from sources.parsers import *
from validation.models import Record,CVE,CWE,digest,official_url,Proposal

def zipped(tmp_path,member,data):
    p=tmp_path/'input.zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr(member,data)
    return p

@pytest.mark.parametrize('status,expected',[('Analyzed','PUBLISHED'),('Rejected','REJECTED'),('Withdrawn','WITHDRAWN'),('Awaiting Analysis','PUBLISHED')])
def test_nvd_status(status,expected):
    assert nvd_record({'cve':{'id':'CVE-2026-1234','vulnStatus':status}}).state==expected

@pytest.mark.parametrize('version,key',[('2.0','cvssMetricV2'),('3.0','cvssMetricV30'),('3.1','cvssMetricV31'),('4.0','cvssMetricV40')])
def test_nvd_cvss_versions(version,key):
    r=nvd_record({'cve':{'id':'CVE-2026-1234','metrics':{key:[{'cvssData':{'version':version,'baseScore':7.5},'source':'nvd'}]}}})
    assert r.properties['cvss'][0]['version']==version

def test_nvd_missing_score_is_not_zero():
    assert nvd_record({'cve':{'id':'CVE-2026-1234'}}).properties['cvss']==[]

def test_nvd_keeps_multiple_assessments():
    r=nvd_record({'cve':{'id':'CVE-2026-1234','metrics':{'cvssMetricV31':[{'cvssData':{'version':'3.1','baseScore':5}},{'cvssData':{'version':'3.1','baseScore':7}}]}}})
    assert [x['score'] for x in r.properties['cvss']]==[5,7]

def test_nvd_filters_placeholder_cwe():
    r=nvd_record({'cve':{'id':'CVE-2026-1234','weaknesses':[{'description':[{'value':'NVD-CWE-noinfo'},{'value':'CWE-79'},{'value':'CWE-79'}]}]}})
    assert r.links==[{'type':'CLASSIFIED_AS','target_id':'CWE-79'}]

def test_nvd_english_description():
    r=nvd_record({'cve':{'id':'CVE-2026-1234','descriptions':[{'lang':'fr','value':'non'},{'lang':'en','value':'yes'}]}})
    assert r.description=='yes'

def test_nvd_archive_stream(tmp_path):
    p=zipped(tmp_path,'feed.json',json.dumps({'vulnerabilities':[{'cve':{'id':'CVE-2026-1234'}}]}))
    assert len(list(parse_nvd(p)))==1

@pytest.mark.parametrize('state',['PUBLISHED','REJECTED','WITHDRAWN'])
def test_cvelist_status(state):
    assert cve_record({'cveMetadata':{'cveId':'CVE-2026-1234','state':state}}).state==state

def test_cvelist_unknown_status_rejected():
    with pytest.raises(ValueError):cve_record({'cveMetadata':{'cveId':'CVE-2026-1234','state':'MAGIC'}})

@pytest.mark.parametrize('ns',['http://cwe.mitre.org/cwe-7','http://cwe.mitre.org/cwe-8'])
def test_cwe_namespace_and_hierarchy(tmp_path,ns):
    p=zipped(tmp_path,'cwe.xml',f'<Weakness_Catalog xmlns="{ns}"><Weakness ID="79" Name="XSS" Status="Stable"><Description>definition</Description><Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="20" View_ID="1000"/></Related_Weaknesses></Weakness></Weakness_Catalog>')
    r=list(parse_cwe(p))[0]
    assert r.description=='definition' and r.links[0]['target_id']=='CWE-20'

def test_cwe_mitigation(tmp_path):
    p=zipped(tmp_path,'cwe.xml','<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8"><Weakness ID="79" Name="XSS"><Potential_Mitigations><Mitigation><Description>Encode output</Description></Mitigation></Potential_Mitigations></Weakness></Weakness_Catalog>')
    assert list(parse_cwe(p))[0].properties['mitigations']=='Encode output'

def epss_file(tmp_path,score='0.5',percentile='0.7',header='#model_version:v1,score_date:2026-12-10'):
    p=tmp_path/'epss.gz'
    with gzip.open(p,'wt') as f:f.write(header+'\ncve,epss,percentile\nCVE-2026-1234,'+score+','+percentile+'\n')
    return p

def test_epss_metadata(tmp_path):
    r=list(parse_epss(epss_file(tmp_path)))[0]
    assert r.properties['as_of']=='2026-12-10' and r.properties['metric_version']=='v1'

@pytest.mark.parametrize('score',['-0.1','1.1','nan','inf'])
def test_epss_invalid_probability(tmp_path,score):
    with pytest.raises(ValueError):list(parse_epss(epss_file(tmp_path,score)))

@pytest.mark.parametrize('pct',['-1','1.01','nan'])
def test_epss_invalid_percentile(tmp_path,pct):
    with pytest.raises(ValueError):list(parse_epss(epss_file(tmp_path,percentile=pct)))

def test_epss_missing_metadata(tmp_path):
    with pytest.raises(ValueError):list(parse_epss(epss_file(tmp_path,header='cve,epss,percentile')))

def test_kev_preserves_required_action(tmp_path):
    p=tmp_path/'kev.json';p.write_text(json.dumps({'vulnerabilities':[{'cveID':'CVE-2026-1234','dateAdded':'2026-01-01','vulnerabilityName':'Fixture','requiredAction':'Update','dueDate':'2026-01-20'}]}))
    r=list(parse_kev(p))[0]
    assert r.properties['required_action']=='Update' and r.subject_id=='CVE-2026-1234'

def test_asvs_level(tmp_path):
    p=tmp_path/'asvs.json';p.write_text(json.dumps({'requirements':[{'req_id':'V1.1.1','section_name':'Encoding','req_description':'Check output encoding','L':'2'}]}))
    r=list(parse_asvs(p))[0]
    assert r.key=='ASVS:5.0.0:V1.1.1' and r.properties['level']==2

def test_top10_versioned_key(tmp_path):
    p=tmp_path/'top.json';p.write_text(json.dumps({'source_version':'2021','categories':[{'id':'A01','title':'Access','cwe_mapping':['CWE-79']}]}))
    r=list(parse_top10(p))[0]
    assert r.key=='OWASP-TOP10:2021:A01' and len(r.links)==1

@pytest.mark.parametrize('identifier',['CVE-2026-0001','CVE-1999-12345','CVE-2026-1234567'])
def test_valid_cve_identifiers(identifier):assert CVE.fullmatch(identifier)

@pytest.mark.parametrize('identifier',['cve-2026-1234','CVE-26-1234','CVE-2026-1','CVE-2026-1234\n','CVE-2026-1234 OR 1=1'])
def test_invalid_cve_identifiers(identifier):assert not CVE.fullmatch(identifier)

def test_canonical_hash_key_order():assert digest({'a':1,'b':2})==digest({'b':2,'a':1})
def test_canonical_hash_change():assert digest({'a':1})!=digest({'a':2})

@pytest.mark.parametrize('field,value',[('kind','Exploit'),('state','SAFE'),('key',''),('external_id','')])
def test_record_validation(field,value):
    with pytest.raises(ValidationError):Record(**({'kind':'Weakness','key':'CWE-79','external_id':'CWE-79'}|{field:value}))
