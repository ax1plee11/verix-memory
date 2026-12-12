import json
from app.settings import DATA

def normalize(value):
    if isinstance(value,dict):
        return {k:(v.replace('\\','/') if k in {'path','local_path'} and isinstance(v,str) else normalize(v)) for k,v in value.items()}
    if isinstance(value,list):return [normalize(v) for v in value]
    return value

if __name__=='__main__':
    p=DATA/'source_manifest.json';m=json.loads(p.read_text(encoding='utf-8'))
    p.write_text(json.dumps(normalize(m),ensure_ascii=False,indent=2),encoding='utf-8')
