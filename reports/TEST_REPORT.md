# Реальные результаты тестов

{'tests': 220, 'failures': 0, 'errors': 0, 'skipped': 0}

Покрытие: 86.01%. См. junit.xml, delivery-junit.xml, coverage.xml, all-tests.log, delivery-tests.log.

Основной набор использует реальную Neo4j для API, графа и lease. I/O failure-тесты используют mocks/fakes, явно названы в коде. Проверки backup/performance проверяют артефакты фактически выполненных операций.
