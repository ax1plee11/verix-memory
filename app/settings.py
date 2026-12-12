import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load_env():
    p = ROOT / '.env'
    if p.exists():
        for line in p.read_text(encoding='utf-8').splitlines():
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                os.environ.setdefault(k, v)
load_env()

def setting(name, default=None):
    return os.environ.get(name, default)

DATA = Path(setting('MEMORY_DATA', str(ROOT / 'data')))
