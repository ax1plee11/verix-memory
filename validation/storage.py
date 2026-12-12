import json
import shutil
import os
from pathlib import Path
from app.settings import ROOT,DATA

class StorageBudgetExceeded(RuntimeError):pass

def directory_size(path):
    return sum(p.stat().st_size for p in path.rglob('*') if p.is_file() and not p.is_symlink()) if path.exists() else 0

def check_budget(data=DATA,policy=None):
    policy=policy or json.loads((ROOT/'config/retention.json').read_text(encoding='utf-8'))
    free=shutil.disk_usage(data).free
    if free<policy['minimum_free_gib']*1024**3:raise StorageBudgetExceeded('Minimum free-space reserve reached')
    for name,key in [('raw','maximum_raw_gib'),('prepared','maximum_prepared_gib')]:
        if directory_size(data/name)>policy[key]*1024**3:raise StorageBudgetExceeded(name+' storage budget exceeded')
    graph=Path(os.environ.get('GRAPH_DATA_PATH','/graph-store'))
    graph_bytes=directory_size(graph) if graph.exists() else None
    if graph_bytes is not None and graph_bytes>policy['maximum_graph_gib']*1024**3:
        raise StorageBudgetExceeded('Graph storage budget exceeded; status history is retained')
    return {'free_bytes':free,'policy_version':policy['version'],'graph_bytes':graph_bytes}
