import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter
from app.settings import ROOT,DATA
from graph.repository import Repository
from validation.models import utc

def load(name,default=None):
    p=ROOT/'reports'/name
    return json.loads(p.read_text(encoding='utf-8-sig')) if p.exists() else default

def write(name,text):
    (ROOT/'reports'/name).write_text(text,encoding='utf-8')

def main():
    # Consume the completed audit artifact; production Bolt remains unexposed.
    stats=load('GRAPH_STATISTICS.json')
    if not stats:raise RuntimeError('Run the graph audit before generating delivery reports')
    verified_restore=load('RESTORE_REPORT.json',{})
    if verified_restore.get('status')=='PASSED':stats=verified_restore['restored_statistics']
    write('GRAPH_STATISTICS.json',json.dumps(stats,ensure_ascii=False,indent=2))
    manifests=json.loads((DATA/'source_manifest.json').read_text(encoding='utf-8'))
    for m in manifests:
        imported=load('imports/'+m['source_id']+'.json',{})
        m['actual_import']=imported
    write('SOURCE_MANIFEST.json',json.dumps(manifests,ensure_ascii=False,indent=2))
    p0=[m for m in manifests if m['kind'] in {'nvd','cvelist','epss','kev','cwe','asvs','top10'} or m['source_id']=='cvss']
    p1=[m for m in manifests if m not in p0]
    write('P1_SOURCE_MANIFEST.json',json.dumps(p1,ensure_ascii=False,indent=2))
    quality=load('DATA_QUALITY.json',{});independent=load('INDEPENDENT_VERIFICATION.json',{})
    perf=load('PERFORMANCE_REPORT.json',{});restore=load('RESTORE_REPORT.json',{})
    idem=load('IDEMPOTENCE_REPORT.json',{})
    junit=ET.parse(ROOT/'reports/junit.xml').getroot()
    totals=Counter()
    for suite in junit.iter('testsuite'):
        for key in ('tests','failures','errors','skipped'):totals[key]+=int(suite.attrib.get(key,0))
    ops=ROOT/'reports/delivery-junit.xml'
    if ops.exists():
        for suite in ET.parse(ops).getroot().iter('testsuite'):
            for key in ('tests','failures','errors','skipped'):totals[key]+=int(suite.attrib.get(key,0))
    coverage=ET.parse(ROOT/'reports/coverage.xml').getroot();cov=float(coverage.attrib['line-rate'])*100
    write('COVERAGE_REPORT.txt',f'Business modules line coverage: {cov:.2f}%\nSee coverage.xml and all-tests.log. Scheduler lines are included; not executed in tests.\n')
    table=['| Источник | Версия | Получено | Уникальных пригодных | Импортировано | Дубли входа | Покрытие |',
      '|---|---|---:|---:|---:|---:|---:|']
    for m in manifests:
        a=m['actual_import']
        table.append(f'| {m["source_id"]} | {m["source_version"]} | {a.get("received","НЕ ВЫПОЛНЕНО")} | {a.get("valid_unique","—")} | {a.get("imported","—")} | {a.get("duplicate_input",0)} | {a.get("coverage_percent","—")}% |')
    table='\n'.join(table)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    blockers="""- Внешнее согласование OpenAPI-контракта владельцем AXIOM не подтверждено; локальные API/авторизация проверены автоматизированно.
- Второй физический носитель не предоставлен. Локальная поставка и резервные копии находятся на том же компьютере.
- ARM64: образ собран и тесты выполнены под эмуляцией (точный состав — arm64-junit.xml); это не замер производительности на физическом Apple M1.
- Ежедневное резервирование зарегистрировано на 01:00 по Минску. Для выполнения нужны включённый компьютер, Docker Desktop и пользовательская сессия; неудачный запуск не считается подтверждением RPO.
- Условия и атрибуция источников перечислены в LICENSES_AND_SOURCES.md; OSV импортируется в пределах справочных метаданных, без полных details/PoC.
- Предложения ACCEPT остаются в карантине до независимой проверки источника.
"""
    schedule=load('BACKUP_SCHEDULE_PROPOSAL.json',{})
    if schedule.get('registered'):
        lines=blockers.splitlines()
        lines=[('- Ежедневный offline backup зарегистрирован на '+schedule['at_local_time']+' по Минску, с хранением 7 daily / 4 weekly и проверкой восстановления. Требуются работающий компьютер, Docker Desktop и пользовательская сессия; первое автономное выполнение ещё не наступило. Второй физический носитель не предоставлен.') if line.startswith('- Ежедневный offline backup') else line for line in lines]
        blockers='\n'.join(lines)+'\n'
    observed_schedule=load('SCHEDULE_EXECUTION.json',{})
    if observed_schedule.get('LastTaskResult')==0:
        blockers=blockers.replace('- Ежедневное резервирование зарегистрировано на 01:00 по Минску. Для выполнения нужны включённый компьютер, Docker Desktop и пользовательская сессия; неудачный запуск не считается подтверждением RPO.', '- Ежедневное задание на 01:00 по Минску проверено запуском через Планировщик Windows: код завершения 0, backup/restore PASSED. Автоматический запуск в 01:00 ещё не наблюдался; нужны включённый компьютер, Docker Desktop и пользовательская сессия. Это не гарантия непрерывного RPO.')
    write('VERIX_MEMORY_FINAL_REPORT.md',f'''# VERIX MEMORY — фактический отчёт

Дата UTC: {utc()}. Commit кода: `{commit}`.

## Статус

Создан отдельный работающий микросервис и заполненная Neo4j. Передача содержит
исходники, официальные снимки в локальной data, манифесты, реальные тесты,
измерения и резервную копию. **Полная приёмка всех организационных и
эксплуатационных пунктов ТЗ не заявляется**: ограничения перечислены ниже.

Старая папка `C:\\Users\\User\\Desktop\\VERIX KB` не менялась. Переиспользованы
только проверенные по SHA-256 исходные снимки. Старый dump и атакующие справочники
не загружались. Цифры старого README не использовались как результат.

## Стенд и архитектура

Neo4j Community 2026.10.1; Python образ 3.13.11, локальный Python 3.13.1;
FastAPI 0.162.0, neo4j driver 6.4.1. Все зависимости закреплены с хешами.
Digest образов — docker-compose.yml/.env.example. Фактический CPU/RAM/ОС/диск —
cpu.json, os-memory.json, disk.json; потребление контейнеров — docker-resources.jsonl.
Граф вынесен в отдельный Docker-том после измеренного замедления Windows bind mount.

API и worker — разные процессы. Каноническая Entity отделена от версионированных
Fact. STAGING не читается API; история и конфликты источников сохраняются.
Официальные классификации сохраняются как утверждения с происхождением.
READ/EVIDENCE/ADMIN имеют разные случайные токены; Bolt и Browser не публичны.
См. README.md, docs/GRAPH_SCHEMA.md и docs/API_CONTRACT.yaml.

## Фактический состав

Уникальных канонических CVE: **{stats['canonical_vulnerabilities']:,}**.
Уникальных advisory по каноническому ключу: **{stats['canonical_advisories']:,}**.
Это разные показатели; оценки EPSS/KEV и уведомления не прибавляются к CVE.

Состояния CVE List: `{json.dumps(stats['cve_list_states'],ensure_ascii=False)}`.
Активные факты по типам: `{json.dumps(stats['active_facts_by_kind'],ensure_ascii=False)}`.
Все узлы/рёбра, включая историю и служебные сущности: GRAPH_STATISTICS.json.
Для CWE catalog_type различает слабости, категории и views; CSF сохраняет withdrawn.

{table}

Точные URL, SHA-256, даты и пути — SOURCE_MANIFEST.json. P1 выделен в отдельный
P1_SOURCE_MANIFEST.json. В derived-снимках покрытие относится к явно выбранным
и описанным справочным полям/веткам, а не всему содержимому сайтов.

## Качество и проверки

Автоматический аудит: `{json.dumps(quality.get('checks',{}),ensure_ascii=False)}`.
Несопоставленные субъекты/классификации перечислены количественно в LINK_REPORT.json;
связи не додумываются. Независимая сверка: {independent.get('sample_total','не выполнена')}
записей, seed 20261210, списки ID и расхождения — INDEPENDENT_VERIFICATION.json.
Идемпотентность полного повторного импорта: {idem.get('status','НЕ ПРОВЕРЕНА')}.

Тесты: {totals['tests']} проверок, failures={totals['failures']}, errors={totals['errors']},
skipped={totals['skipped']}. Покрытие строк основной логики: {cov:.2f}%.
Реальная Neo4j использована в API/graph/lease tests; тестовые fake/mocks относятся
только к отказам ввода-вывода и бизнес-логике, не к доказательству работы базы.
Первоначальный namespace CWE и выбор EOL Alpine исправлены переимпортом;
старые ошибочные снимки INVALIDATED. Сводные JUnit и исходные логи переданы.

## Производительность и backup

На полном выбранном графе: {perf.get('requests','—')} запросов, concurrency={perf.get('concurrency','—')},
p50={perf.get('p50_ms','—')} мс, p95={perf.get('p95_ms','—')} мс,
p99={perf.get('p99_ms','—')} мс, throughput={perf.get('throughput_per_second','—')}/с,
ошибок={perf.get('errors','—')}, пакет 50 p95={perf.get('batch_50_p95_ms','—')} мс.
Чтение во время первоначального импорта измерено отдельно: PERFORMANCE_DURING_IMPORT.json.

Восстановление: **{restore.get('status','НЕ ПРОВЕРЕНО')}**.
Время полного restore/check: {restore.get('duration_seconds','—')} секунд.
Сравнение статистики, выборочных хешей, HTTP API и штатный offline consistency check —
RESTORE_REPORT.json и RESTORE_LOG.txt. Dump и SHA-256 — в backup/<UTC>/;
в delivery копируется только принятая копия. Секреты и system database не передаются.

## Оставшиеся ограничения

{blockers}
''')
    write('TEST_REPORT.md',f'# Реальные результаты тестов\n\n{dict(totals)}\n\nПокрытие: {cov:.2f}%. См. junit.xml, delivery-junit.xml, coverage.xml, all-tests.log, delivery-tests.log.\n\nОсновной набор использует реальную Neo4j для API, графа и lease. I/O failure-тесты используют mocks/fakes, явно названы в коде. Проверки backup/performance проверяют артефакты фактически выполненных операций.\n')
    write('DATA_QUALITY_REPORT.md','# Аудит данных\n\n```json\n'+json.dumps(quality,ensure_ascii=False,indent=2)+'\n```\n\nНезависимая сверка: INDEPENDENT_VERIFICATION.json. Исходные SHA-256 проверены до импорта; все исключения и дубли входа считаются отдельно.\n')
    write('PERFORMANCE_REPORT.md','# Измерения\n\n```json\n'+json.dumps(perf,indent=2)+'\n```\n\nРезультаты относятся к фактическому локальному стенду. Диск и RAM — отдельные JSON. Ранний Windows bind mount оказался непригоден по скорости; окончательный граф размещён в отдельном Docker-томе.\n')
    write('RESTORE_REPORT.md','# Восстановление\n\n```json\n'+json.dumps(restore,ensure_ascii=False,indent=2)+'\n```\n')
    shutil.copy2(ROOT/'docs/LICENSES_AND_SOURCES.md',ROOT/'reports/LICENSES_AND_SOURCES.md')
    shutil.copy2(ROOT/'docs/API_CONTRACT.yaml',ROOT/'reports/API_CONTRACT.yaml')
    supplemental={name:load(name) for name in ('RELATIONSHIP_AUDIT.json','EDGE_INVARIANTS.json','QUERY_PLANS.json','UBUNTU_SCOPE_REPORT.json','SCHEDULE_EXECUTION.json')}
    write('TECHNICAL_CLOSURE.md','# Повторная техническая проверка\n\nЛимиты API конфигурируются; описание схемы обновлено до версии 2.\nUbuntu: поддерживаемые, Pro, исторические и специализированные варианты отражены отдельно.\nNotices и атрибуция: docs/NOTICE-DATA.md и docs/notices/manifest.json в архиве исходников.\nСтраница NVD недоступна с HTTP 403; это ограничение сохранено явно.\n\n```json\n'+json.dumps(supplemental,ensure_ascii=False,indent=2)+'\n```\n')
    print('Reports generated',dict(totals),flush=True)

if __name__=='__main__':main()
