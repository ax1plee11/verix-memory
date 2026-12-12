# Измерения

```json
{
  "at": "2026-12-11T16:29:45.154706+00:00",
  "requests": 1000,
  "concurrency": 5,
  "seed": 20261210,
  "selection": "uniform reservoir across all canonical CVE IDs",
  "warmup_requests": 1000,
  "cold_ms": 47.72735899996405,
  "p50_ms": 32.34906499983481,
  "p95_ms": 41.62018900001385,
  "p99_ms": 48.92058600012206,
  "throughput_per_second": 152.95764439804367,
  "errors": 0,
  "batch_50_p95_ms": 164.46205399984137,
  "batch_errors": 0,
  "full_required_graph": true
}
```

Результаты относятся к фактическому локальному стенду. Диск и RAM — отдельные JSON. Ранний Windows bind mount оказался непригоден по скорости; окончательный граф размещён в отдельном Docker-томе.
