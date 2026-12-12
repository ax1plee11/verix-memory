# Аудит данных

```json
{
  "at": "2026-12-11T15:05:08.729179+00:00",
  "checks": {
    "dangling_assessments": 0,
    "duplicate_entity_keys": 0,
    "duplicate_fact_ids": 0,
    "invalid_published_states": 0,
    "missing_entities": 0,
    "missing_provenance": 0,
    "missing_source_nodes": 0,
    "orphan_facts": 0,
    "proposal_fact_leaks": 0,
    "unverified_published_facts": 0
  },
  "note": "Dangling risk subjects are tracked separately and do not establish canonical CVE identity.",
  "uniqueness_method": "Verified enforced Neo4j UNIQUE constraints; duplicate keys cannot be committed"
}
```

Независимая сверка: INDEPENDENT_VERIFICATION.json. Исходные SHA-256 проверены до импорта; все исключения и дубли входа считаются отдельно.
