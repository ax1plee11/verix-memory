import json
import zipfile
import pytest
from pydantic import ValidationError
from validation.models import official_url,Proposal
from sources.parsers import archive_member,parse_cwe
from tests.test_parsers import zipped

@pytest.mark.parametrize('url',['http://nvd.nist.gov/','https://evil.example/','https://127.0.0.1/',
 'https://nvd.nist.gov.evil.example/','https://user:pass@nvd.nist.gov/',
 'https://nvd.nist.gov:8443/','file:///etc/passwd','https://169.254.169.254/latest/'])
def test_forbidden_source_url(url):
    with pytest.raises(ValueError):official_url(url)

@pytest.mark.parametrize('member',['../file.json','/file.json','C:/file.json','..\\file.json'])
def test_unsafe_archive_path(tmp_path,member):
    p=zipped(tmp_path,member,'{}')
    with pytest.raises(ValueError):
        with archive_member(p,'.json'):pass

def test_multiple_archive_members(tmp_path):
    p=tmp_path/'x.zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr('1.json','{}');z.writestr('2.json','{}')
    with pytest.raises(ValueError):
        with archive_member(p,'.json'):pass

def test_xml_entities_forbidden(tmp_path):
    p=zipped(tmp_path,'x.xml','<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Weakness_Catalog>&xxe;</Weakness_Catalog>')
    with pytest.raises(Exception):list(parse_cwe(p))

def proposal(**kwargs):
    return Proposal(**({'source_url':'https://nvd.nist.gov/','observation':'Official statement',
      'observed_at':'2026-12-10T12:00:00Z','basis':'Source reference','applicability':'Public guidance','task_id':'task-1'}|kwargs))

@pytest.mark.parametrize('text',['password=abc','api_key: abc','-----BEGIN RSA PRIVATE KEY-----','AKIA1234567890123456','user@example.com'])
def test_private_data_rejected(text):
    with pytest.raises(ValidationError):proposal(observation=text)

def test_naive_proposal_date_rejected():
    with pytest.raises(ValidationError):proposal(observed_at='2026-12-10T12:00:00')

def test_proposal_date_normalized():assert str(proposal(observed_at='2026-12-10T15:00:00+03:00').observed_at).startswith('2026-12-10 12:00:00')
