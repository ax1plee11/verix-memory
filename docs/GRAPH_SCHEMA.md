# Схема базы 2 / API 1.0

`Entity {key}` — каноническая идентичность. Дополнительная метка определяет тип:
Vulnerability, Weakness, Advisory, RiskAssessment, Control, ReferenceDocument.
Для CVE ключ равен CVE ID, для CWE — CWE ID. Для контроля ключ включает framework,
version и внешний ID; для оценки — источник, CVE, дату и версию метрики.

`Fact {fact_id}` — неизменяемое утверждение о Entity в снимке. Ключ SHA-256 от source_id, kind, entity_key и хеша нормализованной записи.
Неизменившаяся ревизия переиспользуется в нескольких снимках. Fact DESCRIBES Entity и IN_SNAPSHOT Snapshot.
Snapshot FROM_SOURCE Source; ImportRun IMPORTS Snapshot. `Source.latest_snapshot`
меняется только при завершённом импорте. Предыдущие факты не перезаписываются.
Каноническая CVE может иметь независимые факты CVE List и NVD; статусы и CVSS
разных источников не сливаются в неподтверждённое единое заключение.

Fact содержит источник, URL, внешнюю идентичность, версию источника, UTC получения,
даты публикации/изменения при наличии, SHA-256 нормализованной записи, ссылку на
лицензию, статус валидации, snapshot_id и SHA-256 исходного снимка. `payload` хранит
JSON справочных свойств. `links` хранит только заявленные источником соответствия.

После импорта linker создаёт CLASSIFICATION_ASSERTION от Fact к Entity; nature
различает CWE hierarchy, классификацию CVE и официальные соответствия OWASP.
У утверждения собственный hash/key и происхождение; разные источники не теряются.
ASSESSMENT_OF связывает оценку с уже существующей CVE. Неизвестные CVE не создаются
на основании одного EPSS. Несопоставленные субъекты/классификации отражаются в отчёте.

CWE категории и views сохраняются вместе со слабостями, но `catalog_type` отличает
Weakness/Category/View. Статистика обязана разделять эти типы. CVSS NVD хранятся как
массив отдельных опубликованных оценок с version/source; missing не превращается в 0.

KnowledgeProposal и ReviewDecision изолированы от Fact. REVIEWED_BY — аудит решения.
Job — очередь синхронизации. Нет перехода из предложения в достоверный факт по
одному решению агента. Уникальность обеспечивают ограничения Entity.key, Fact.fact_id,
Source.source_id, Snapshot.snapshot_id, ImportRun.run_id, proposal_id, decision_id, job_id.
Индексы Fact.external_id, subject_id, source_id, snapshot_id и (snapshot_id,external_id).

Текущие ограничения: полный состав полей и контракт интеграции AXIOM требуют
приёмки владельцем AXIOM; изменения версии парсера должны менять snapshot_id.
Текущая версия CWE parser — 3; прежние ошибочные снимки помечены INVALIDATED.

Миграции graph/migrations.py имеют неизменяемые контрольные суммы. SchemaMetadata
хранит версию и READY/MIGRATING; readiness проверяет совместимость. Уникальный
IN_SNAPSHOT.claim_id запрещает разные ревизии одного ключа в одном снимке.
Публичная проекция берёт происхождение выбранного снимка из Snapshot, а не
первого появления переиспользуемого Fact. Fact.revision_key уникален.
