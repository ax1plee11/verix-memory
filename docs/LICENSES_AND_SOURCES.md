# Источники и условия использования

Снимки и их точные SHA-256, URL, версии, время получения и прежние пути записаны в
SOURCE_MANIFEST.json и REUSE_MANIFEST.json. Код нового проекта самостоятелен;
старые скрипты, секреты и граф не включены в новую поставку.

| Идентификатор / источник | Условия и атрибуция |
|---|---|
| NVD_TERMS_VERIFY / NVD | https://nvd.nist.gov/general/terms-of-use ; атрибуция NIST NVD, без заявления об одобрении NIST |
| MITRE_CWE_TERMS_VERIFY / CWE | https://cwe.mitre.org/about/termsofuse.html ; атрибуция MITRE CWE, сохранение notices исходного XML |
| CVE List | https://www.cve.org/Legal/TermsOfUse ; CVE Program / CNA, источник состояния CVE |
| CISA KEV / CISA_KEV_CC0 | https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; атрибуция CISA, reference facts |
| FIRST_EPSS_ATTRIBUTION / EPSS | https://www.first.org/epss/ ; FIRST EPSS / Empirical Security, дата и версия модели сохраняются |
| CVSS | https://www.first.org/cvss/ ; FIRST CVSS, ссылки на спецификации, версии 3.0/3.1/4.0 |
| OWASP Top 10, ASVS, Cheat Sheet Series | CC-BY-SA-4.0; OWASP и авторы соответствующего проекта, версии и ссылки сохранены; адаптированные материалы с сохранением атрибуции и ShareAlike |
| OSV | https://google.github.io/osv.dev/data/ ; условия исходного advisory зависят от издателя, сохраняются идентификаторы и опубликованные метаданные обновления; полные details/PoC не импортируются |
| Debian | https://www.debian.org/license ; Debian Security Tracker, выбранные bookworm/trixie |
| Ubuntu | https://documentation.ubuntu.com/security/security-updates/osv/ ; Canonical Ubuntu OSV через официальный экспорт OSV |
| Alpine | https://secdb.alpinelinux.org/ ; Alpine SecDB; ветки выбираются по опубликованной дате EOL |
| NIST CSF | https://www.nist.gov/open/license ; NIST OSCAL catalog 2.0, включая помеченные withdrawn элементы |

Это реестр происхождения и ссылок на условия, а не юридическое заключение о
лицензировании всех исходных advisory. Перед внешним распространением полного
комплекта данных требуется проверить notices и лицензии каждого поставщика.
Сырые данные не включаются в архив исходного кода. Платные стандарты, Cisco VLoc
Bench, CAPEC и полные матрицы ATT&CK в поставку нового графа не включены.

## Комплект notices

Полная атрибуция и границы переносимых полей — NOTICE-DATA.md.
Страницы издателей с SHA-256 и результатами получения — notices/manifest.json.
Страница NVD вернула HTTP 403: отсутствие доступа отражено явно; условия NIST
сохранены отдельно. Индекс Alpine не объявляется лицензионным разрешением.
Полные тексты OSV/Ubuntu/Debian/Alpine не копируются в граф: остаются
идентификаторы, даты, состояния, версии исправлений и явные соответствия.
