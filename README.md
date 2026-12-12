# VERIX MEMORY

Отдельный справочный сервис для VERIX/AXIOM. Все исходники, снимки, резервные
копии и отчёты этой работы находятся в новой папке `глебжан`. Исходная папка
`C:\Users\User\Desktop\VERIX KB` используется только для чтения.

**Статус приёмки смотрите в `reports/VERIX_MEMORY_FINAL_REPORT.md`. Наличие
этого README не означает, что выполнены все пункты ТЗ.**

## Запуск

Проверены Python 3.13 и Docker Desktop с Linux containers. Образы закреплены
тегом и digest, зависимости — `requirements.lock` с SHA-256. Образы Python и
Neo4j публикуются для amd64/arm64; фактически проверяется стенд amd64.

```powershell
cd 'C:\Users\User\Desktop\глебжан\verix-memory'
uv venv --python 3.13
uv pip sync requirements.lock --require-hashes
.\.venv\Scripts\python.exe -m scripts.bootstrap
docker compose up -d --build
docker compose --profile tools run --rm tools python -c "from graph.repository import Repository;r=Repository();r.init();r.close()"
```

`bootstrap` создаёт случайные разные секреты и отказывается перезаписывать `.env`.
Не запускайте его повторно для уже настроенного экземпляра. Ротация API токенов:
заменить соответствующую переменную `.env` и пересоздать API и worker.
Пароль Neo4j меняют штатной командой базы, а не только заменой переменной.

API: `http://127.0.0.1:18090`; `/health/live`, `/health/ready`, `/docs`.
По умолчанию Bolt/Browser не опубликованы. `compose.local-import.yml` — временное
открытие Bolt исключительно на localhost для локальных проверок; в обычном запуске
его не подключать. Для доступа извне обязательны TLS и аутентификация на reverse proxy.

Рабочий граф хранится в изолированном Docker-томе `glebzhan-verix-memory-graph`.
Это устраняет медленные fsync на Windows bind mount. Переносимый результат графа
находится в `backup/` после успешного выполнения `backup` и `restore-test`.
Не применять `docker compose down -v`, если граф нужен.

## Источники и импорт

```powershell
# Только чтение старых файлов и проверенное копирование выбранных снимков:
.\.venv\Scripts\python.exe -m scripts.reuse_sources 'C:\Users\User\Desktop\VERIX KB'
# Недостающий CVE List и версии стандартов:
.\.venv\Scripts\python.exe -m scripts.acquire_missing
.\.venv\Scripts\python.exe -m scripts.acquire_standards
# Опциональное P1:
.\.venv\Scripts\python.exe -m scripts.acquire_p1
# Импорт из манифеста в контейнерной сети:
docker compose --profile tools run --rm tools python -m workers.importer
# Получение обновлённых P0 (KEV, EPSS, CWE, полные годовые NVD):
docker compose --profile tools run --rm tools python -m sources.acquire
```

Не выполняйте импорт одновременно с offline backup. Один импортёр на источник;
блокировки размещаются в `data/locks`. Все штатные процессы записи запускаются
в контейнерах одной ОС. Дополнительная lease-блокировка в Neo4j защищает от
одновременных писателей Windows/Linux; lease продлевается при каждой записи пакета.
После аварийного завершения lease истекает через 30 минут. Не снимать её вручную,
пока старый процесс может продолжать запись.

`memory-worker` проверяет очередь заданий и запускает синхронизацию раз в 24 часа
с сохранением срока в data/scheduler-state.json; рестарт при backup не откладывает
следующую синхронизацию. `POST /api/v1/admin/sync` ставит задание. Получение нового файла ещё
не публикует его: парсинг/запись должны завершиться и число уникальных записей
должно совпасть. Ошибка оставляет STAGING, а API продолжает читать прежний снимок.
P1 и выбранные справочные стандарты обновляются раз в неделю; срок также сохраняется
между перезапусками. Карточки CVSS/OWASP доступны через `/api/v1/documents`, а
обновления и исправления для конкретной CVE — через `/api/v1/vulnerabilities/{id}/advisories`.
Повторный импорт того же файла использует MERGE. Прерванный импорт воспроизводит
поток с начала; уже записанные факты не дублируются. Удаление истории не настроено.

Первоначальный перенесённый NVD — полные годовые архивы 2002–2026 из старой папки.
Это исторические снимки ноября 2026 года, не обещание актуальности на сегодня.
Точные даты, URL, SHA-256 и старые пути — `reports/REUSE_MANIFEST.json`.
Фактические данные приобретения и ошибки — отдельные `*ACQUISITION.json`.
Архивы старого графа, CAPEC, матрицы ATT&CK, правила сканеров, `.env`, логи и
клиентские данные из старой папки не переносятся в новый граф.

## API и AXIOM

Заголовок: `Authorization: Bearer <READ_TOKEN|EVIDENCE_TOKEN|ADMIN_TOKEN>`.
Не вставляйте секреты в URL или отчёты. OpenAPI экспортируется в `docs/API_CONTRACT.yaml`.
Чтение требует роли read/admin; предложения — evidence/admin; модерация — admin.
Lookup допускает до 50 явно заданных CVE/CWE ID. Произвольный Cypher и поиск
клиентских систем API не предоставляет. Ответы различают FOUND, STALE, PARTIAL,
NOT_FOUND (404), UNAVAILABLE (503). Отсутствие сведений не означает безопасность.

Evidence Agent передаёт `source_url`, `observation`, дату с UTC offset, `basis`,
`applicability`, `task_id`. Разрешены только общедоступные справочные наблюдения.
Клиент обязан не передавать секреты, персональные данные и клиентский код; базовый
фильтр очевидных секретов не заменяет проверку клиента и уполномоченного сотрудника.
ACCEPT оставляет предложение `ACCEPTED_PENDING_SOURCE_VERIFICATION`; оно не попадает
в Fact и публикуется только через проверенный импорт официального источника.

## Проверки и резервирование

```powershell
.\.venv\Scripts\python.exe -m pytest -q --junitxml=reports/junit.xml --cov=app --cov=graph --cov=workers --cov=sources --cov=validation --cov-report=term --cov-report=xml:reports/coverage.xml
.\.venv\Scripts\python.exe -m graph.linker
.\.venv\Scripts\python.exe -m scripts.audit
.\.venv\Scripts\python.exe -m scripts.independent_verify
.\.venv\Scripts\python.exe -m scripts.performance
.\.venv\Scripts\python.exe -m scripts.backup_restore both
```

Локальные Python-команды к графу требуют временного localhost Bolt override.
Бэкап Community — только offline dump/load; останавливаются только контейнеры
этого Compose-проекта. Для согласованного ежедневного резервирования в 01:00 по
Минску предусмотрен `scripts/schedule_backup.ps1 -At 01:00 -Register`: offline dump,
отдельное полное восстановление и проверка, затем хранение 7 ежедневных и
4 еженедельных копий. Компьютер, Docker Desktop и пользовательская сессия должны
быть доступны в выбранное время.
Подробности: `docs/RESTORE_GUIDE.md`, `docs/GRAPH_SCHEMA.md`.

## Параметры и границы данных

MAX_BODY_BYTES (65536), MAX_LOOKUP_IDS (50, допустимо уменьшение) и
RESPONSE_TIMEOUT_SECONDS (5) задаются в .env и передаются в API через Compose.
После изменения выполните docker compose up -d memory-api.

Ubuntu: config/ubuntu-scope.json фиксирует выбранные стандартно поддерживаемые
выпуски на 11.12.2026. reports/UBUNTU_SCOPE_REPORT.json и
UBUNTU_SCOPE_RECORDS.jsonl раздельно показывают текущие, Pro, исторические
и не классифицированные специализированные варианты. Один advisory может
покрывать несколько групп; их суммы не являются числом уникальных уведомлений.
Полный официальный снимок сохранён; подписка Pro не подразумевается доступной
клиенту, специализированные варианты не объявляются стандартно поддерживаемыми.

Расширенный аудит: python -m scripts.audit_relationships и
python -m scripts.audit_edge_invariants. Планы: python -m scripts.query_plans.
Эти команды запускаются через tools в контейнерной сети. Notices: docs/NOTICE-DATA.md.

При ошибке загрузки/импорта опубликованные данные сохраняются; ответ отмечается
STALE до успешной проверки источника. Локальная перепубликация старого архива
не снимает более новый флаг ошибки удалённой загрузки. /api/v1/sources возвращает
последний ImportRun. Детальные счётчики источников — reports/SOURCE_METRICS.json;
неизменяемые Fact меняются созданием ревизий, а не перезаписью деловых полей.
