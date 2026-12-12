import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlparse
from pydantic import BaseModel, Field, field_validator
from validation.dates import utc_date

CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}$')
CWE = re.compile(r'CWE-[1-9][0-9]{0,7}$')
LABELS = {'Vulnerability', 'Weakness', 'RiskAssessment', 'Control', 'Advisory', 'ReferenceDocument'}
ALLOWED_HOSTS = {'nvd.nist.gov', 'www.cve.org', 'github.com', 'raw.githubusercontent.com',
 'api.github.com', 'codeload.github.com', 'cwe.mitre.org', 'www.cisa.gov', 'www.first.org',
 'epss.cyentia.com', 'epss.empiricalsecurity.com', 'owasp.org', 'top10.owasp.org', 'secdb.alpinelinux.org',
 'security-tracker.debian.org', 'www.nist.gov', 'csrc.nist.gov', 'storage.googleapis.com', 'alpinelinux.org'}

def utc():
    return datetime.now(timezone.utc).isoformat()

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def official_url(value):
    u = urlparse(value)
    if u.scheme != 'https' or u.hostname not in ALLOWED_HOSTS or u.username or u.password or u.port not in (443, None):
        raise ValueError('URL is not an allowed official HTTPS source')
    return value

class Record(BaseModel):
    kind: str
    key: str = Field(min_length=1, max_length=256)
    external_id: str = Field(min_length=1, max_length=256)
    subject_id: str | None = None
    title: str = Field(default='', max_length=2000)
    description: str = Field(default='', max_length=30000)
    state: str = 'UNKNOWN'
    published_at: str | None = None
    modified_at: str | None = None
    properties: dict = Field(default_factory=dict)
    links: list[dict] = Field(default_factory=list)

    @field_validator('published_at','modified_at',mode='before')
    @classmethod
    def dates_utc(cls,v):return utc_date(v)

    @field_validator('kind')
    @classmethod
    def kind_valid(cls, v):
        if v not in LABELS:
            raise ValueError('Unsupported record kind')
        return v

    @field_validator('state')
    @classmethod
    def state_valid(cls, v):
        if v not in {'PUBLISHED', 'REJECTED', 'WITHDRAWN', 'UNKNOWN'}:
            raise ValueError('Unsupported publication state')
        return v

class Proposal(BaseModel):
    source_url: str = Field(max_length=2048)
    observation: str = Field(min_length=1, max_length=4000)
    observed_at: datetime
    basis: str = Field(min_length=1, max_length=2000)
    applicability: str = Field(min_length=1, max_length=1000)
    task_id: str = Field(min_length=1, max_length=128)

    @field_validator('source_url')
    @classmethod
    def url_valid(cls, v):
        return official_url(v)

    @field_validator('observation', 'basis', 'applicability', 'task_id')
    @classmethod
    def no_secrets(cls, v):
        if re.search(r'(?i)(-----BEGIN .*PRIVATE KEY|\b(?:password|api[_-]?key|token|secret)\s*[:=]|AKIA[A-Z0-9]{16}|[\w.+-]+@[\w.-]+\.[a-z]{2,})', v):
            raise ValueError('Potential private data is forbidden')
        return v

    @field_validator('observed_at')
    @classmethod
    def timezone_required(cls, v):
        if v.tzinfo is None:
            raise ValueError('UTC offset is required')
        return v.astimezone(timezone.utc)
