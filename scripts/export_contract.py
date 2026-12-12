import yaml
from app.main import app
from app.settings import ROOT

if __name__=='__main__':
    (ROOT/'docs/API_CONTRACT.yaml').write_text(yaml.safe_dump(app.openapi(),allow_unicode=True,sort_keys=False),encoding='utf-8')
