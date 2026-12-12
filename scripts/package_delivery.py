import json
import shutil
import zipfile
from pathlib import Path
from app.settings import ROOT,setting
from scripts.reuse_sources import sha

def main():
    delivery=ROOT.parent/'VERIX_MEMORY_DELIVERY';delivery.mkdir(exist_ok=True)
    reports=delivery/'reports';reports.mkdir(exist_ok=True)
    for p in (ROOT/'reports').rglob('*'):
        if p.is_file():
            out=reports/p.relative_to(ROOT/'reports');out.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,out)
    backup=sorted((ROOT/'backup').glob('*/backup_manifest.json'))[-1].parent
    manifest=json.loads((backup/'backup_manifest.json').read_text(encoding='utf-8'))
    if manifest.get('restore_status')!='PASSED':raise RuntimeError('Refusing to deliver unverified backup')
    out_backup=delivery/'backup';out_backup.mkdir(exist_ok=True)
    for name in ('neo4j.dump','backup_manifest.json','SHA256SUMS.txt'):shutil.copy2(backup/name,out_backup/name)
    source=delivery/'verix-memory-source.zip'
    exclude={'.git','.venv','data','backup','work','__pycache__','.pytest_cache','htmlcov'}
    with zipfile.ZipFile(source,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for p in ROOT.rglob('*'):
            rel=p.relative_to(ROOT)
            if not p.is_file() or any(part in exclude for part in rel.parts):continue
            if p.name in {'.env','.coverage','work-import.log'}:continue
            data=p.read_bytes()
            if any(setting(k,'').encode() in data for k in ('NEO4J_PASSWORD','READ_TOKEN','EVIDENCE_TOKEN','ADMIN_TOKEN') if setting(k,'')):
                raise RuntimeError('Secret detected in source deliverable: '+str(rel))
            z.write(p,'verix-memory/'+rel.as_posix())
    shutil.copy2(ROOT/'docs/RESTORE_GUIDE.md',delivery/'RESTORE_GUIDE.md')
    (delivery/'README.md').write_text('''# VERIX MEMORY — передача

Исходники: verix-memory-source.zip. Проверенный offline dump: backup/neo4j.dump.
Контрольные суммы: SHA256SUMS.txt и backup/SHA256SUMS.txt.
Фактические результаты и оставшиеся пункты приёмки: reports/VERIX_MEMORY_FINAL_REPORT.md.
Восстановление: RESTORE_GUIDE.md. API-контракт: reports/API_CONTRACT.yaml.

Секреты не включены. После распаковки создайте собственную .env командой bootstrap.
Полные исходные снимки находятся рядом в ../verix-memory/data/raw; в zip кода
они не включены. Точные версии и инструкции повторного получения — в манифестах.
При переносе графа не загружайте dump в старую базу VERIX.
''',encoding='utf-8')
    entries=[]
    for p in (source,out_backup/'neo4j.dump',out_backup/'backup_manifest.json'):
        entries.append(sha(p)+'  '+p.relative_to(delivery).as_posix())
    (delivery/'SHA256SUMS.txt').write_text('\n'.join(entries)+'\n',encoding='utf-8')
    print(str(delivery),flush=True)

if __name__=='__main__':main()
