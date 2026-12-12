# Offline backup и проверка восстановления

Версия Neo4j и digest берутся из `.env`; dump пользовательской базы не содержит
системную базу с аккаунтами. Нужен запас диска под исходники, граф, dump и новый граф.

1. Дождаться завершения всех импортов. Не выполнять синхронизацию во время backup.
2. `python -m scripts.backup_restore backup` проверяет отсутствие RUNNING ImportRun,
   фиксирует статистику, останавливает worker/API/Neo4j только нового проекта,
   выполняет `neo4j-admin database dump neo4j --to-path=/backups` тем же образом.
3. Сервис запускается снова. В `backup/<UTC>/` появляются neo4j.dump, SHA256SUMS.txt,
   backup_manifest.json. Пароли в комплект не добавляются.
4. `python -m scripts.backup_restore restore-test 'backup/<UTC>'` сначала проверяет
   SHA-256, создаёт отдельный пустой Docker-том и каталог отчётов в data/restore-tests, выполняет database load,
   поднимает отдельный контейнер со свежей system DB, новым локальным назначением
   порта и новым случайным паролем, который не записывается в отчёты.
5. Проверяется полное совпадение количеств по меткам/связям/источникам и выборочных
   хешей, ограничения, реальные HTTP API ответы и штатный offline consistency check.
   Отдельный контейнер останавливается и удаляется; прямой restore-test сохраняет
   Docker-том для разбора. daily_backup удаляет только успешно проверенный тестовый
   том с подходящими именем и label, сохраняя отчёты и исходный dump.
6. Логи и фактический статус — reports/RESTORE_LOG.txt и RESTORE_REPORT.json.
   Если штатная проверка консистентности или HTTP E2E не выполнены, это указывается
   отдельно; PASSED сравнения статистики не заменяет все проверки приёмки ТЗ.

Не загружать dump в старую базу. Не использовать живой tar /data как проверенный
backup. При переносе использовать тот же digest/edition и следовать документации
Neo4j: https://neo4j.com/docs/operations-manual/current/docker/dump-load/ .
Не включать `.env` в архив исходников или резервную копию.

## Восстановление сервиса на другом чистом компьютере

Распакуйте исходники в `VERIX_MEMORY_DELIVERY/verix-memory` рядом с каталогом
`VERIX_MEMORY_DELIVERY/backup`. Команды ниже предназначены для пустого нового тома,
не для замены действующей базы на этом компьютере. Сначала сравните SHA-256 dump
с backup/SHA256SUMS.txt. Не используйте флаг перезаписи существующей базы.

```powershell
cd verix-memory
uv venv --python 3.13
uv pip sync requirements.lock --require-hashes
.\.venv\Scripts\python.exe -m scripts.bootstrap
New-Item -ItemType Directory -Force backup/incoming
Copy-Item ../backup/neo4j.dump backup/incoming/neo4j.dump
docker compose --profile maintenance run --rm maintenance neo4j-admin database load neo4j --from-path=/backups/incoming
docker compose up -d --build
```

Новый пароль и API-токены находятся только в локальном `.env`, аккаунты источника
не переносятся. Проверка: `http://127.0.0.1:18090/health/ready` и запрос карточки
с новым read-токеном. Для тестов используйте `python manage.py test`: они идут
в контейнерной сети без публикации Bolt. Если исходные архивы не переносились,
worker создаёт новый манифест при получении P0 и затем P1; API работает с dump
независимо от наличия raw-файлов. Не копируйте манифест с путями к отсутствующим
архивам вместо команды получения источников.
