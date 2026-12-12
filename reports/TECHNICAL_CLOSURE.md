# Повторная техническая проверка

Лимиты API конфигурируются; описание схемы обновлено до версии 2.
Ubuntu: поддерживаемые, Pro, исторические и специализированные варианты отражены отдельно.
Notices и атрибуция: docs/NOTICE-DATA.md и docs/notices/manifest.json в архиве исходников.
Страница NVD недоступна с HTTP 403; это ограничение сохранено явно.

```json
{
  "RELATIONSHIP_AUDIT.json": {
    "at": "2026-12-11T15:45:26.493575+00:00",
    "by_source": {
      "alpine": {
        "declared_classifications": 67437,
        "facts_checked": 67437,
        "materialized_classifications": 66657,
        "unmatched_classifications": 780
      },
      "asvs": {
        "facts_checked": 345,
        "materialized_classifications": 0
      },
      "cvelist": {
        "facts_checked": 889772,
        "materialized_classifications": 0
      },
      "cvss": {
        "facts_checked": 3,
        "materialized_classifications": 0
      },
      "cwe": {
        "declared_classifications": 4057,
        "facts_checked": 3138,
        "materialized_classifications": 3735,
        "unmatched_classifications": 322
      },
      "debian": {
        "declared_classifications": 79797,
        "facts_checked": 79797,
        "materialized_classifications": 79340,
        "unmatched_classifications": 457
      },
      "defense-cards": {
        "facts_checked": 221,
        "materialized_classifications": 0
      },
      "epss": {
        "facts_checked": 830379,
        "materialized_classifications": 0
      },
      "kev": {
        "facts_checked": 5427,
        "materialized_classifications": 0
      },
      "nist-csf": {
        "declared_classifications": 219,
        "facts_checked": 225,
        "materialized_classifications": 219
      },
      "nvd-2002": {
        "declared_classifications": 1114,
        "facts_checked": 13542,
        "materialized_classifications": 904,
        "unmatched_classifications": 210
      },
      "nvd-2003": {
        "declared_classifications": 660,
        "facts_checked": 3110,
        "materialized_classifications": 524,
        "unmatched_classifications": 136
      },
      "nvd-2004": {
        "declared_classifications": 512,
        "facts_checked": 5414,
        "materialized_classifications": 418,
        "unmatched_classifications": 94
      },
      "nvd-2005": {
        "declared_classifications": 960,
        "facts_checked": 9540,
        "materialized_classifications": 770,
        "unmatched_classifications": 190
      },
      "nvd-2006": {
        "declared_classifications": 2108,
        "facts_checked": 14290,
        "materialized_classifications": 1700,
        "unmatched_classifications": 408
      },
      "nvd-2007": {
        "declared_classifications": 5570,
        "facts_checked": 13160,
        "materialized_classifications": 4482,
        "unmatched_classifications": 1088
      },
      "nvd-2008": {
        "declared_classifications": 12906,
        "facts_checked": 14358,
        "materialized_classifications": 10556,
        "unmatched_classifications": 2350
      },
      "nvd-2009": {
        "declared_classifications": 8484,
        "facts_checked": 10108,
        "materialized_classifications": 6776,
        "unmatched_classifications": 1708
      },
      "nvd-2010": {
        "declared_classifications": 8173,
        "facts_checked": 10501,
        "materialized_classifications": 6543,
        "unmatched_classifications": 1630
      },
      "nvd-2011": {
        "declared_classifications": 7823,
        "facts_checked": 9799,
        "materialized_classifications": 6083,
        "unmatched_classifications": 1740
      },
      "nvd-2012": {
        "declared_classifications": 8908,
        "facts_checked": 11890,
        "materialized_classifications": 6692,
        "unmatched_classifications": 2216
      },
      "nvd-2013": {
        "declared_classifications": 10296,
        "facts_checked": 13672,
        "materialized_classifications": 7738,
        "unmatched_classifications": 2558
      },
      "nvd-2014": {
        "declared_classifications": 15024,
        "facts_checked": 18022,
        "materialized_classifications": 9544,
        "unmatched_classifications": 5480
      },
      "nvd-2015": {
        "declared_classifications": 14098,
        "facts_checked": 17574,
        "materialized_classifications": 10956,
        "unmatched_classifications": 3142
      },
      "nvd-2016": {
        "declared_classifications": 17726,
        "facts_checked": 21314,
        "materialized_classifications": 14410,
        "unmatched_classifications": 3316
      },
      "nvd-2017": {
        "declared_classifications": 27516,
        "facts_checked": 34228,
        "materialized_classifications": 27158,
        "unmatched_classifications": 358
      },
      "nvd-2018": {
        "declared_classifications": 30722,
        "facts_checked": 35641,
        "materialized_classifications": 30416,
        "unmatched_classifications": 306
      },
      "nvd-2019": {
        "declared_classifications": 30157,
        "facts_checked": 35373,
        "materialized_classifications": 29751,
        "unmatched_classifications": 406
      },
      "nvd-2020": {
        "declared_classifications": 35385,
        "facts_checked": 42283,
        "materialized_classifications": 35223,
        "unmatched_classifications": 162
      },
      "nvd-2021": {
        "declared_classifications": 43301,
        "facts_checked": 46995,
        "materialized_classifications": 43169,
        "unmatched_classifications": 132
      },
      "nvd-2022": {
        "declared_classifications": 50849,
        "facts_checked": 55276,
        "materialized_classifications": 50647,
        "unmatched_classifications": 202
      },
      "nvd-2023": {
        "declared_classifications": 61535,
        "facts_checked": 63029,
        "materialized_classifications": 61413,
        "unmatched_classifications": 122
      },
      "nvd-2024": {
        "declared_classifications": 80896,
        "facts_checked": 78758,
        "materialized_classifications": 80780,
        "unmatched_classifications": 116
      },
      "nvd-2025": {
        "declared_classifications": 99689,
        "facts_checked": 91250,
        "materialized_classifications": 99425,
        "unmatched_classifications": 264
      },
      "nvd-2026": {
        "declared_classifications": 213650,
        "facts_checked": 199839,
        "materialized_classifications": 213122,
        "unmatched_classifications": 528
      },
      "osv-crates.io": {
        "declared_classifications": 4454,
        "facts_checked": 6608,
        "materialized_classifications": 4450,
        "unmatched_classifications": 4
      },
      "osv-go": {
        "declared_classifications": 18848,
        "facts_checked": 20288,
        "materialized_classifications": 18832,
        "unmatched_classifications": 16
      },
      "osv-maven": {
        "declared_classifications": 14302,
        "facts_checked": 14636,
        "materialized_classifications": 14292,
        "unmatched_classifications": 10
      },
      "osv-npm": {
        "declared_classifications": 13882,
        "facts_checked": 468594,
        "materialized_classifications": 13810,
        "unmatched_classifications": 72
      },
      "osv-nuget": {
        "declared_classifications": 2306,
        "facts_checked": 4112,
        "materialized_classifications": 2304,
        "unmatched_classifications": 2
      },
      "osv-packagist": {
        "declared_classifications": 13366,
        "facts_checked": 15266,
        "materialized_classifications": 13338,
        "unmatched_classifications": 28
      },
      "osv-pypi": {
        "declared_classifications": 28722,
        "facts_checked": 54488,
        "materialized_classifications": 28668,
        "unmatched_classifications": 54
      },
      "top10-2021": {
        "declared_classifications": 394,
        "facts_checked": 20,
        "materialized_classifications": 366,
        "unmatched_classifications": 28
      },
      "top10-2025": {
        "declared_classifications": 498,
        "facts_checked": 20,
        "materialized_classifications": 492,
        "unmatched_classifications": 6
      },
      "ubuntu": {
        "declared_classifications": 652598,
        "facts_checked": 240159,
        "materialized_classifications": 651594,
        "unmatched_classifications": 1004
      }
    },
    "counts": {
      "facts_checked": 3569901,
      "missing_edges": 0,
      "unexpected_edges": 0,
      "unmatched_classifications": 31645,
      "relationship_provenance_errors": 0,
      "relationship_content_errors": 0
    },
    "status": "PASSED",
    "unmatched_register": "UNMATCHED_CLASSIFICATIONS.jsonl"
  },
  "EDGE_INVARIANTS.json": {
    "at": "2026-12-11T15:39:28.602695+00:00",
    "checks": {
      "identity_mismatch": 0,
      "membership_missing_snapshot_provenance": 0,
      "membership_source_mismatch": 0,
      "missing_risk_edge_to_existing_subject": 0,
      "risk_target_mismatch": 0,
      "source_pointer_not_published": 0
    },
    "status": "PASSED"
  },
  "QUERY_PLANS.json": {
    "at": "2026-12-11T15:32:57.922421+00:00",
    "status": "PASSED",
    "plans": [
      {
        "name": "identity",
        "operators": [
          "ProduceResults@neo4j",
          "Projection@neo4j",
          "NodeUniqueIndexSeek@neo4j"
        ],
        "indexed": true,
        "plan": {
          "args": {
            "planner-impl": "IDP",
            "Details": "`e.key`",
            "planner-version": "2026.10.1",
            "string-representation": "Cypher 25\n\nPlanner COST\n\nRuntime SLOTTED\n\nRuntime version 2026.10.1\n\n+----------------------+----+----------------------------------------------------+----------------+\n| Operator             | Id | Details                                            | Estimated Rows |\n+----------------------+----+----------------------------------------------------+----------------+\n| +ProduceResults      |  0 | `e.key`                                            |              1 |\n| |                    +----+----------------------------------------------------+----------------+\n| +Projection          |  1 | cache[e.key] AS `e.key`                            |              1 |\n| |                    +----+----------------------------------------------------+----------------+\n| +NodeUniqueIndexSeek |  2 | UNIQUE e:Entity(key) WHERE key = $id, cache[e.key] |              1 |\n+----------------------+----+----------------------------------------------------+----------------+\n\nTotal database accesses: ?\n",
            "runtime-version": "2026.10.1",
            "runtime": "SLOTTED",
            "Id": 0,
            "runtime-impl": "SLOTTED",
            "EstimatedRows": 1.0,
            "planner": "COST",
            "version": "25"
          },
          "children": [
            {
              "args": {
                "EstimatedRows": 1.0,
                "Details": "cache[e.key] AS `e.key`",
                "Id": 1
              },
              "children": [
                {
                  "args": {
                    "EstimatedRows": 1.0,
                    "Details": "UNIQUE e:Entity(key) WHERE key = $id, cache[e.key]",
                    "Id": 2
                  },
                  "identifiers": [
                    "e"
                  ],
                  "operatorType": "NodeUniqueIndexSeek@neo4j"
                }
              ],
              "identifiers": [
                "e",
                "`e.key`"
              ],
              "operatorType": "Projection@neo4j"
            }
          ],
          "identifiers": [
            "e",
            "`e.key`"
          ],
          "operatorType": "ProduceResults@neo4j"
        }
      },
      {
        "name": "fact_lookup",
        "operators": [
          "ProduceResults@neo4j",
          "Projection@neo4j",
          "Filter@neo4j",
          "Apply@neo4j",
          "Filter@neo4j",
          "Expand(All)@neo4j",
          "NodeIndexSeek@neo4j",
          "NodeUniqueIndexSeek@neo4j"
        ],
        "indexed": true,
        "plan": {
          "args": {
            "planner-impl": "IDP",
            "Details": "`f.fact_id`",
            "planner-version": "2026.10.1",
            "string-representation": "Cypher 25\n\nPlanner COST\n\nRuntime SLOTTED\n\nRuntime version 2026.10.1\n\n+------------------------+----+----------------------------------------------------------+----------------+\n| Operator               | Id | Details                                                  | Estimated Rows |\n+------------------------+----+----------------------------------------------------------+----------------+\n| +ProduceResults        |  0 | `f.fact_id`                                              |              0 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +Projection            |  1 | f.fact_id AS `f.fact_id`                                 |              0 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +Filter                |  2 | s.latest_snapshot = p.snapshot_id                        |              0 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +Apply                 |  3 |                                                          |              0 |\n| |\\                     +----+----------------------------------------------------------+----------------+\n| | +NodeUniqueIndexSeek |  4 | UNIQUE s:Source(source_id) WHERE source_id = f.source_id |              0 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +Filter                |  5 | p.status = $autostring_0 AND p:Snapshot                  |              0 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +Expand(All)           |  6 | (f)-[anon_0:IN_SNAPSHOT]->(p)                            |              2 |\n| |                      +----+----------------------------------------------------------+----------------+\n| +NodeIndexSeek         |  7 | RANGE INDEX f:Fact(external_id) WHERE external_id = $id  |              2 |\n+------------------------+----+----------------------------------------------------------+----------------+\n\nTotal database accesses: ?\n",
            "runtime-version": "2026.10.1",
            "runtime": "SLOTTED",
            "Id": 0,
            "runtime-impl": "SLOTTED",
            "EstimatedRows": 0.004273945699757961,
            "planner": "COST",
            "version": "25"
          },
          "children": [
            {
              "args": {
                "EstimatedRows": 0.004273945699757961,
                "Details": "f.fact_id AS `f.fact_id`",
                "Id": 1
              },
              "children": [
                {
                  "args": {
                    "EstimatedRows": 0.004273945699757961,
                    "Details": "s.latest_snapshot = p.snapshot_id",
                    "Id": 2
                  },
                  "children": [
                    {
                      "args": {
                        "EstimatedRows": 0.08547891399515922,
                        "Id": 3
                      },
                      "children": [
                        {
                          "args": {
                            "EstimatedRows": 0.08547891399515922,
                            "Details": "p.status = $autostring_0 AND p:Snapshot",
                            "Id": 5
                          },
                          "children": [
                            {
                              "args": {
                                "EstimatedRows": 1.7095782799031842,
                                "Details": "(f)-[anon_0:IN_SNAPSHOT]->(p)",
                                "Id": 6
                              },
                              "children": [
                                {
                                  "args": {
                                    "EstimatedRows": 1.7095782799031842,
                                    "Details": "RANGE INDEX f:Fact(external_id) WHERE external_id = $id",
                                    "Id": 7
                                  },
                                  "identifiers": [
                                    "f"
                                  ],
                                  "operatorType": "NodeIndexSeek@neo4j"
                                }
                              ],
                              "identifiers": [
                                "f",
                                "anon_0",
                                "p"
                              ],
                              "operatorType": "Expand(All)@neo4j"
                            }
                          ],
                          "identifiers": [
                            "f",
                            "anon_0",
                            "p"
                          ],
                          "operatorType": "Filter@neo4j"
                        },
                        {
                          "args": {
                            "EstimatedRows": 0.08547891399515922,
                            "Details": "UNIQUE s:Source(source_id) WHERE source_id = f.source_id",
                            "Id": 4
                          },
                          "identifiers": [
                            "f",
                            "p",
                            "anon_0",
                            "s"
                          ],
                          "operatorType": "NodeUniqueIndexSeek@neo4j"
                        }
                      ],
                      "identifiers": [
                        "f",
                        "anon_0",
                        "p",
                        "s"
                      ],
                      "operatorType": "Apply@neo4j"
                    }
                  ],
                  "identifiers": [
                    "f",
                    "anon_0",
                    "p",
                    "s"
                  ],
                  "operatorType": "Filter@neo4j"
                }
              ],
              "identifiers": [
                "s",
                "f",
                "p",
                "anon_0",
                "`f.fact_id`"
              ],
              "operatorType": "Projection@neo4j"
            }
          ],
          "identifiers": [
            "s",
            "f",
            "p",
            "anon_0",
            "`f.fact_id`"
          ],
          "operatorType": "ProduceResults@neo4j"
        }
      },
      {
        "name": "snapshot",
        "operators": [
          "ProduceResults@neo4j",
          "Projection@neo4j",
          "NodeUniqueIndexSeek@neo4j"
        ],
        "indexed": true,
        "plan": {
          "args": {
            "planner-impl": "IDP",
            "Details": "`p.snapshot_id`",
            "planner-version": "2026.10.1",
            "string-representation": "Cypher 25\n\nPlanner COST\n\nRuntime SLOTTED\n\nRuntime version 2026.10.1\n\n+----------------------+----+------------------------------------------------------------------------------+----------------+\n| Operator             | Id | Details                                                                      | Estimated Rows |\n+----------------------+----+------------------------------------------------------------------------------+----------------+\n| +ProduceResults      |  0 | `p.snapshot_id`                                                              |              1 |\n| |                    +----+------------------------------------------------------------------------------+----------------+\n| +Projection          |  1 | cache[p.snapshot_id] AS `p.snapshot_id`                                      |              1 |\n| |                    +----+------------------------------------------------------------------------------+----------------+\n| +NodeUniqueIndexSeek |  2 | UNIQUE p:Snapshot(snapshot_id) WHERE snapshot_id = $id, cache[p.snapshot_id] |              1 |\n+----------------------+----+------------------------------------------------------------------------------+----------------+\n\nTotal database accesses: ?\n",
            "runtime-version": "2026.10.1",
            "runtime": "SLOTTED",
            "Id": 0,
            "runtime-impl": "SLOTTED",
            "EstimatedRows": 1.0000000000000002,
            "planner": "COST",
            "version": "25"
          },
          "children": [
            {
              "args": {
                "EstimatedRows": 1.0000000000000002,
                "Details": "cache[p.snapshot_id] AS `p.snapshot_id`",
                "Id": 1
              },
              "children": [
                {
                  "args": {
                    "EstimatedRows": 1.0000000000000002,
                    "Details": "UNIQUE p:Snapshot(snapshot_id) WHERE snapshot_id = $id, cache[p.snapshot_id]",
                    "Id": 2
                  },
                  "identifiers": [
                    "p"
                  ],
                  "operatorType": "NodeUniqueIndexSeek@neo4j"
                }
              ],
              "identifiers": [
                "p",
                "`p.snapshot_id`"
              ],
              "operatorType": "Projection@neo4j"
            }
          ],
          "identifiers": [
            "p",
            "`p.snapshot_id`"
          ],
          "operatorType": "ProduceResults@neo4j"
        }
      }
    ]
  },
  "UBUNTU_SCOPE_REPORT.json": {
    "at": "2026-12-11T15:37:14.752328+00:00",
    "ecosystem_record_counts": {
      "Ubuntu:14.04:LTS": 11540,
      "Ubuntu:16.04:LTS": 43290,
      "Ubuntu:18.04:LTS": 41441,
      "Ubuntu:20.04:LTS": 40281,
      "Ubuntu:22.04:LTS": 42257,
      "Ubuntu:22.04:LTS:for:NVIDIA:BlueField": 2,
      "Ubuntu:23.10": 28,
      "Ubuntu:24.04:LTS": 39066,
      "Ubuntu:24.10": 186,
      "Ubuntu:25.04": 222,
      "Ubuntu:25.10": 13737,
      "Ubuntu:26.04": 6,
      "Ubuntu:26.04:LTS": 22428,
      "Ubuntu:26.10": 16095,
      "Ubuntu:Nvidia-BlueField:22.04:LTS": 11669,
      "Ubuntu:Nvidia-BlueField:24.04:LTS": 9659,
      "Ubuntu:Pro:14.04:LTS": 17955,
      "Ubuntu:Pro:16.04:LTS": 25017,
      "Ubuntu:Pro:18.04:LTS": 23785,
      "Ubuntu:Pro:20.04:LTS": 22037,
      "Ubuntu:Pro:22.04:LTS": 7607,
      "Ubuntu:Pro:22.04:LTS:Realtime:Kernel": 2,
      "Ubuntu:Pro:24.04:LTS": 5975,
      "Ubuntu:Pro:24.04:LTS:Realtime:Kernel": 1,
      "Ubuntu:Pro:25.10": 2,
      "Ubuntu:Pro:26.04:LTS": 2890,
      "Ubuntu:Pro:FIPS-preview:22.04:LTS": 10578,
      "Ubuntu:Pro:FIPS-updates:16.04:LTS": 6530,
      "Ubuntu:Pro:FIPS-updates:18.04:LTS": 8478,
      "Ubuntu:Pro:FIPS-updates:20.04:LTS": 10282,
      "Ubuntu:Pro:FIPS-updates:22.04:LTS": 10418,
      "Ubuntu:Pro:FIPS-updates:24.04:LTS": 11774,
      "Ubuntu:Pro:FIPS:16.04:LTS": 6187,
      "Ubuntu:Pro:FIPS:18.04:LTS": 8204,
      "Ubuntu:Pro:FIPS:20.04:LTS": 9772,
      "Ubuntu:Pro:Realtime:22.04:LTS": 15296,
      "Ubuntu:Pro:Realtime:24.04:LTS": 16454
    },
    "note": "Counts overlap when an advisory covers several release/support classes. Full history is retained.",
    "record_counts_by_scope": {
      "historical": 64956,
      "standard_supported": 49226,
      "subscription_only": 45443,
      "unclassified": 13961
    },
    "records": 80053,
    "register": "UBUNTU_SCOPE_RECORDS.jsonl",
    "scope": {
      "as_of": "2026-12-11",
      "policy": "Retain the complete acquired Ubuntu OSV snapshot. Publish separate standard-supported, subscription-only and historical record registers; never describe historical or Ubuntu Pro coverage as standard support. Unknown ecosystems remain unclassified.",
      "source": "https://wiki.ubuntu.com/Releases",
      "standard_supported_releases": [
        "22.04",
        "24.04",
        "26.04",
        "26.10"
      ]
    },
    "status": "PASSED"
  },
  "SCHEDULE_EXECUTION.json": {
    "LastRunTime": "2026-12-11T18:45:34+03:00",
    "LastTaskResult": 0,
    "NextRunTime": "2026-12-12T01:00:00+03:00"
  }
}
```

Дополнительные результаты: TECHNICAL_COMPLETION.md, SOURCE_METRICS.json и SPECIAL_CASE_VERIFICATION.json.
