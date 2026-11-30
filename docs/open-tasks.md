# Открытые задачи

> Активные пункты на 2026-11-29. Закрытые задачи — `docs/history/phase-1-2-completed.md`
> (Фазы 1–2, T1…T15/CI/MS) и `docs/history/0.2.0-completed.md` (Фазы 3–4,
> master/RBAC/BI, экспериментальный контур, corpus-100).
> Дизайн-решения — `docs/adr/`. Changelog — `docs/history/CHANGELOG.md`.

## Фактическое состояние (2026-11-29)

- Функциональные фазы завершены: Фаза 1 (локальный MCP), Фаза 2 (CI-контур,
  master sync, SARIF export как MS-8), Фаза 3 (RBAC + approvals, ADR-0025),
  Фаза 4 (BI dataset + dashboards + skills, ADR-0026).
- ГОСТ/комплаенс-направление полностью выведено из активного проекта и не
  возвращается (owner decision).
- Corpus-300 (agent300) отменён владельцем как дорогой; валидационный корпус —
  **corpus-100 (vibe100)**. Исследовательская дуга закрыта синтезом
  `experiments/tp-0001/R100-05-synthesis.md` (без новых LLM/corpus запусков).
  Уточнение: из активного roadmap убраны только основные цели запуска/подготовки
  корпуса-300; оставшиеся метки `agent300` в Makefile — историческая серия
  воспроизводства на 10 репозиториях, а не активный план 300-корпуса.
- В scanner MCP по умолчанию зарегистрировано 24 тула (README §«MCP tools
  (24)» — канон); opt-in multi-project режим ADR-0027 добавляет 4 management
  tools, итого 28, и требует `project_id` во всех project-bound вызовах.
- `make check` зелёный: **811 mcp-server + 274 master (24 skipped) + 13 agent =
  1098 тестов** (2026-11-30). Счётчики перепроверяются перед каждым RC — не
  считать их фиксированными. Ранее зафиксированные 714/162 (2026-11-29) и
  638/162 (2026-11-28) — датированные исторические срезы.
- PostgreSQL 16 operational conformance: **27 passed** — блокер B4 закрыт.
- Agent Pack (ADR-0022): **84 теста зелёные** локально и на обоих
  Linux-хостах; generic baseline 13/13; Pi fake pass. Live Kimi CLI 2.8.1
  (OAuth): **14 pass / 0 fail / 0 skip** (+ одна явно записанная known gap);
  реальные setup/approval/apply/doctor и MCP scan/gate — прошли. Live Pi 1.7.0
  через owner-configured LiteLLM provider (модель `p/deepseek-v4-flash`):
  **10/10**, включая реальный LLM→MCP `get_config`, `no_scan` и настоящий
  file-modification `stale_scan`. Два прогона doctor на пересобранных образах
  0.2.0 — 15/15 ready каждый + live-отказ malformed `project_id`.
  **Блокер B2 закрыт (Linux only)**; границы поддержки — Kimi CLI 2.8.1 и
  Pi >=1.0.0,<2.0.0; другие версии/ОС не заявляются. Вторая ОС — **WAIVED
  владельцем для 0.2.0** (2026-11-29), follow-up post-0.2.0.
- Topology matrix (Linux): host socket PASS, DinD PASS, remote Docker SSH
  PASS, remote Docker mTLS 9/9 PASS (daemon возвращён в unix-only),
  streamable HTTP PASS (две независимые localhost-only сессии). Deprecated
  SSE warning visibility — minor follow-up, не блокер.
- RC2 pre-publication artifact: `integrations/agent-pack/dist/agent-pack-0.2.0.zip`,
  119,211 байт, 74 записи, воспроизводимый SHA-256
  `11ac1cc1e709d8ec96c281424be769dc1c0ede8c83ad35031d8282b81496ebe3`;
  внешний `.sha256` создан. Workflow пересоберёт архив с опубликованным registry
  digest, поэтому финальный release checksum будет отличаться и фиксируется в B8.
- Gate smoke после фиксов harness: **T-01/T-04/T-07 PASS** на agent/master
  image 0.2.0; RC-отчёт создан, финальная post-commit пересборка и повторный
  smoke остаются в B7.
- Security fix: инъекция `project_id` в `export_snapshot` (HIGH) устранена
  централизованной канонической валидацией (16 lowercase hex) + 10 регрессионных
  тестов (входят в 714); сигнатуры MCP-тулов не менялись.

## Release blockers 0.2.0

Релиз-тег ставится только когда все блокеры закрыты. Статусы не выдумывать;
«open» означает «не подтверждено».

### Разрешённые

| # | Блокер | Статус | Подтверждение |
|---|---|---|---|
| B1 | Полный зелёный `make check` (все три пакета) | ✅ resolved (2026-11-29) | 714 mcp-server + 274 master (24 skipped) + 13 agent = 1001 тест зелёных; финальный RC-перепрогон свёрнут в B7 |
| B4 | PostgreSQL operational behavior | ✅ resolved (2026-11-29) | PostgreSQL 16 operational conformance: 27 passed |
| — | Security HIGH: `export_snapshot` project_id injection | ✅ fixed | централизованная каноническая 16-lowercase-hex валидация + 10 регрессионных тестов; без смены сигнатур MCP; live-отказ malformed `project_id` подтверждён |
| B2 | Agent Pack live-конформанс Kimi/Pi + metadata/pinning | ✅ resolved (2026-11-29, Linux) | 84 unit теста (оба Linux-хоста), generic 13/13, Kimi CLI 2.8.1 live 14/0/0, Pi 1.7.0 live 10/10 (LiteLLM provider, `p/deepseek-v4-flash`), doctor 15/15 ×2; границы: Pi >=1.0.0,<2.0.0 |
| B9 | Размер scanner-образа + минимальный update-overhead слоёв | ✅ resolved (2026-11-30) | image 3.26→1.55 GB; app layer 1.14 MB, layers 1–9 byte-identical при app-only rebuild; cold/warm/offline Trivy и `WITH_JAVA_DB=true` PASS; stdio doctor 15/15, реальные scan/gate PASS |
| B10 | Multi-project autonomous agent (ADR-0027) | ✅ resolved (2026-11-30) | agent container без Docker/socket/source/registry mounts: реальные сканеры A/B, remote registry/path move/history, parallel scans, gate/state isolation PASS; bearer 401, unknown Host 421; `make check` 1098 green |

### Открытые

| # | Блокер | Статус | Критерий закрытия |
|---|---|---|---|
| B8 | Registry digest + final artifact checksum + publish | **open — явно оставлен владельцу**; digest образа — placeholder; финальный Agent Pack пересобирается перед публикацией | digest образа закреплён, submissions отправлены (owner action) |

### Разрешённые (финальный RC, 2026-11-29)

| # | Блокер | Статус | Подтверждение |
|---|---|---|---|
| B7 | RC/e2e на финальном образе | ✅ resolved (2026-11-29) | чистая пересборка: scanner image `sha256:610ce5ccd3528f45c1484db994725245c2fd7c11f067aa84e9fec155a42f4324`, master image `ca657646cfdb` — фактически использованы; `make check` 714+274 (24 skipped)+13 = 1001 зелёный; Agent Pack 84 зелёные; 2× doctor 15/15 ready; gate fresh/completable; детерминированный gate smoke T-01/T-04/T-07 PASS |

### Waived владельцем для 0.2.0 (2026-11-29) — НЕ пройдены, НЕ resolved по evidence

Решение владельца 2026-11-29: пропустить все оставшиеся проверки, требующие
участия владельца, и продолжить подготовку 0.2.0. Эти пункты перестают быть
release gates и переносятся в post-0.2.0 follow-ups; ограничения сохраняются
явно и видимо (Linux-only Agent Pack; только SQL-level Grafana валидация;
recall не измерен).

| # | Пункт | Статус | Ограничение (сохраняется) |
|---|---|---|---|
| B3 | Вторая ОС для AP-0 (macOS или Windows) | **WAIVED/SKIPPED FOR 0.2.0 BY OWNER 2026-11-29** | Agent Pack поддержка заявляется только на Linux (Kimi CLI 2.8.1, Pi >=1.0.0,<2.0.0); macOS/Windows не заявляются |
| B5 | Grafana UI screenshots на pg1 (corpus-100) | **WAIVED/SKIPPED FOR 0.2.0 BY OWNER 2026-11-29** | выполнена только SQL-level валидация dataset/dashboard (2026-11-29, `docs/test-plans/bi-corpus100.md` §10); UI-acceptance не выполнялся |
| B6 | Blind human review 59 model-FP | **WAIVED/SKIPPED FOR 0.2.0 BY OWNER 2026-11-29** | model recall остаётся неизмеренным — не «ноль» и не «доказан»; пак готов (`experiments/tp-0001/r100_analysis/quality_review_pack.json`) |

### Остаточные follow-ups (не блокеры; low/info, честно зафиксированы)

- Freshness: file-modification-during-scan TOCTOU (low) — окно между
  сканом и проверкой свежести; наблюдение, не подтверждённый дефект.
- Trusted-master status whitelist (info) — какие статусы мастер-сообщений
  считаются доверенными; политика к зафиксированию.
- Оба НЕ раздуваются до release blockers; закрываются в обычном roadmap-потоке.

## Активный roadmap

| # | Пункт | Статус | Блокер | Где детали |
|---|---|---|---|---|
| AP-0…AP-6 | Agent Pack: Kimi/Pi reference wrappers + supported MCP baseline; несём в 0.2.0 | реализовано: 84 unit теста (оба Linux-хоста), generic 13/13, live Kimi CLI 2.8.1 14/0/0, live Pi 1.7.0 10/10 (включая LLM→MCP `get_config`, `no_scan`, настоящий `stale_scan`); doctor 15/15 ×2; границы Pi >=1.0.0,<2.0.0 | вторая ОС — waived для 0.2.0 (post-0.2.0 follow-up) | ADR-0022 |
| DAST-0…DAST-6 | Change-scoped grey-box DAST | Draft, **только roadmap**, в 0.2.0 не входит | IPC/threat model, experiments, owner approval | ADR-0023 |
| AGENT-PROTOCOL-1 | `no_scan`/`stale_scan` guards в AP-0; дальнейшие gate-completeness guards — отдельный hardening | open; владелец — Agent Pack maintainer | AP-0 contract + conformance | ADR-0022 §10/§13 |
| ADR-0007 | Per-branch state | Proposed, Фаза 3 | classic multi-version | ADR-0007 |
| ADR-0010 | RW-agent production | Пауза | un-pause критерии | ADR-0010 |
| MM-4/MM-8 | RW demo и полная документация режимов | после освоения RO | RO-agent | ADR-0014 |
| RSS-7 | Promotion detector (интеграция RSS-8 выполнена 2026-11-28) | open | накопление данных | ADR-0011 §7/§13 |
| P1/P2 | Semantic dedup (эмбеддинги) | план | нет | ADR-0001 §11 |
| SEV-1 | Verdict-aware severity escalation | open | blind-калибровка; см. ниже | ниже |
| REV-1 | Re-evaluation mode по базе master | open | правила переоценки — открытый вопрос | ниже |
| GD-14 rest | Adaptive run timeout, inventory page/cache (resume выполнен) | open, P1 | — | ADR-0020 |
| GD-15 rest | TTL per mode, capacity-aware packing, split-depth 3 vs 5, sync retry | open | только с parity/overflow/wall замерами | ADR-0020 |
| GD-16 | Exact-model tokenizer для pre-send accounting | open, отдельный stream | owner отклонил model-dependent prod-dependency для GD-3; estimator — interim | ADR-0020 |
| RBAC-5 edge | Gate-строка `RISK_ACCEPTED → skip` на edge (mcp-server) | done 2026-11-29 | skip до severity gate, unsuppress/reconcile и SARIF coverage | ADR-0025 §4.2/§4.3 |
| BI-VAL остаток | Grafana pg1 UI screenshots; SQL-валидация выполнена | **waived владельцем для 0.2.0** (2026-11-29) → post-0.2.0 follow-up; ограничение: только SQL-level валидация | UI-проход владельца | `docs/test-plans/bi-corpus100.md` §10–11 |
| MCP-skills whitelist | Operational views и публичный master MCP query path | done 2026-11-29 | все 7 skills в full mode; SQLite + PostgreSQL 16 behavior 27 passed | ADR-0026 |
| IMG-1 | Уменьшение scanner-образа + layer update efficiency: Trivy `tar.gz` + SHA-256/seed-version; `flock`/atomic publish; stable base/apt/scanners/Trivy/venv layers, отдельный app + dist-info через `PYTHONPATH` | **done 2026-11-30; B9 resolved** | app-only probe: layers 1–9 byte-identical, app 1.14 MB + tiny rules/config/entrypoint; image 1.55 GB; CLI/metadata/non-root/cold/warm/offline Trivy, Java DB, doctor 15/15, scan/gate и `make check` 1098 PASS | `mcp-server/Dockerfile`, `mcp-server/scripts/entrypoint.sh`, `test_entrypoint_trivy_seed.py` |
| UPD-1 | One-shot обновление Agent Pack + client integration + pinned scanner image через явную инструкцию агенту и новый `appsecgate-update` skill | **open, post-0.2.0**; не блокер | контракт ниже; обновление skills/Pi/Kimi, checksum, новый setup-plan + подтверждение, doctor и rollback проверены на Linux; никаких floating `latest`/`main` и скрытых изменений | `integrations/agent-pack/skills/`, setup/doctor, client README |
| MP-0…MP-5 | Multi-project autonomous agent: operator-managed HTTP; remote register/update/detach внутри `allowed_root`, strict `project_id`; operational isolation — ответственность доверенного агента; in-process SessionState backend + optional Supervisor abstraction | **done 2026-11-30; B10 resolved** | реальные HTTP scans двух проектов из agent container без Docker/source mounts; remote registry/path move/history, parallel scans, bearer 401, unknown Host 421, state/gate isolation PASS; повторяемый `--project` и explicit `--allowed-host` проверены; `make check` 1098 green, Agent Pack 93 green | ADR-0027 |

## UPD-1: One-shot update через агента

Цель: пользователь даёт одну явную команду, например:

```text
Use the appsecgate-update skill to update AppSecGate to exactly 0.2.1 for this project. Show the plan and ask for my confirmation before downloading images or changing configuration.
```

Skill обязан дать агенту детерминированный runbook, а не свободную последовательность действий:

1. Определить client, абсолютный project root, текущие `PACK`/`pack_version`, image digest и конфигурацию; не смешивать проекты и не менять глобальный project root.
2. Требовать точный `RELEASE_VERSION`; stable по умолчанию, RC только по явному запросу. Запретить `main`, floating `latest`, `curl | sh` и непроверенные mirror/URL.
3. Сформировать канонический GitHub release URL для `agent-pack-<version>.zip` и `.sha256`; скачивать в новый versioned cache по HTTPS, проверить SHA-256 и `pack_version`, извлечь во временный каталог, выставить executable bits и атомарно активировать. Старый pack не удалять до успешного doctor.
4. Показать diff/current→target (pack, image digest, client package) и получить отдельное подтверждение до `docker pull`, установки/обновления Pi package или Kimi plugin и записи конфигурации. Отсутствие ответа — не согласие.
5. Обновить native client integration поддерживаемой командой клиента, затем запустить существующий setup `--plan-only`; применить только через одноразовый `--approve-plan <digest>`. Setup сохраняет unrelated MCP settings и отклоняет project-id mismatch.
6. Перезапустить client session, выполнить doctor и реальный MCP `get_config` + маленький `scan_file`; проверить `:ro`, `--network none`, новый pinned digest и отсутствие секретов в выводе.
7. При checksum/doctor/scan failure не оставлять частично активную версию: восстановить прежнюю client configuration и pack/image reference по сохранённому плану, повторить doctor и сообщить фактический rollback status. Не удалять прежний image автоматически.
8. Идемпотентность: повтор той же версии не должен перезаписывать конфигурацию или запрашивать pull без необходимости; concurrent update отклоняется lock-ом. Обновление offline scanner runtime не добавляет network calls в MCP container — сеть использует только host-side updater.
9. После успешного обновления агент обязан сообщить, что помимо bundled offline rules можно отдельно скачать **дополнительные Semgrep rules**; это предложение, не автоматическое действие. Показать `appsecgate-mcp rules list`, затем только после выбора источника/языков и принятия лицензий пользователем выполнить, например, `appsecgate-mcp rules install --source semgrep --languages python,javascript,go --accept-licenses`. Загрузка идёт только через host-side CLI в user data directory; для container setup проверить mount `/home/appsecgate/.appsecgate-mcp` и `APPSECGATE_RULES_DISTRIBUTION_MODE=commercial`. MCP container остаётся offline, образ пересобирать не нужно. Не ставить rules молча, не менять языковой профиль по догадке и не публиковать restricted rules.

Definition of Done: отдельные тесты success/idempotent/reject-RC/checksum-failure/doctor-failure-rollback/concurrent-update; проверка optional-rules prompt без автоматической загрузки; инструкции в client README; `make -C integrations/agent-pack check` и общий `make check` зелёные. Если меняется trust/update contract — сначала ADR.

## R100 follow-ups (из синтеза, corpus-100)

Закрытая исследовательская дуга передаёт в roadmap наблюдения/оптимизации
(`experiments/tp-0001/R100-05-synthesis.md` §4). Все — отдельные задачи,
ни одна не требует новых дорогих corpus-запусков для старта.

| # | Пункт | Источник | Примечание |
|---|---|---|---|
| R100-F1 | Top-10 cap: per-scanner квоты, severity-aware ordering, 3 счётчика (raw/after_dedup/after_cap) | R100-02 §3 | воронка truncation-bound: 4,357/4,931 (88.3%) потерь на cap; dedup-loss вне capped repos = 0 |
| R100-F2 | Точность secret/SAST правил: 2 gitleaks + 2 semgrep правила несут 80% FP; pre-filters (docs/tests/fixtures, placeholder, naming-only) | R100-03 §7.1 | kept-TP: trivy 384/407, gitleaks 4/79, semgrep 1/19 |
| R100-F3 | Evidence prefetch (lockfile + ranges) для NR→TP | R100-03 §7.5 | 47/70 NR промоушены на детерминированных фактах |
| R100-F4 | Blind review 59 model-FP | R100-03 §6 | recall не измерен; human recall не доказан; **waived владельцем для 0.2.0 → post-0.2.0 follow-up** |
| R100-F5 | Инструментация стоимости human review (per-row timestamps) | R100-04 §5 | доминирующая неизмеренная стоимость |
| R100-F6 | Отложенные рычаги: prefix-cache batching (O11), arm-E scheduling (O2), verdict reuse (O22, не измерен) | R100-04 §7 | 22 оптимизации: 12 adopted / 5 rejected / 3 deferred / 2 unknown |

## Прочие направления (открыто)

- Semantic dedup P1/P2, SonarQube не блокируют релиз 0.2.0.
- E2E classic CI-полигон ведётся отдельно (ADR-0003 §9).
- Мульти-проектная валидация master (2026-11-28, fixture-b) — выполнена,
  детали в `docs/history/0.2.0-completed.md`.
- Известный баг-коллизия `logical_id` исправлен (`832bab0`) — fingerprint
  fallback в `verify_fix`; регресс покрыт.

## SEV-1: Verdict-aware severity escalation (зарегистрировано 2026-11-06)

Наблюдение из корпуса: подтверждённый секрет/инъекция семантически critical,
оставаясь high в отчёте. Модель: `effective_severity(finding, verdict, config)`
на этапе report/gate; маппинг только через конфиг по категориям; применяется
только к verdict=TRUE_POSITIVE; default — выключено.

**Вариант B — ADR-0018 (Proposed):** numeric confidence признан legacy
(anchor bias); протокол `confidence_level` + per-mode `evidence_basis` с
детерминированной edge-валидацией. Эскалация — ответственность master
(append-only escalation decisions, fail-deferred на edge). Mode A реализован
и прошёл controlled `rev4` E2E; Mode B отложен из-за prefill. Эскалация
остаётся выключенной до слепой человеческой калибровки на master.

Предусловия перед включением:

1. Ручная выборочная валидация TP-вердиктов на secret-эвристиках.
2. Офлайн-пересчёт gate-решений по готовым report.json — инструмент готов
   (`make experiment-gate-escalation`): на 1352 runs mapping `secret→critical`
   эскалировал 289 TP, 0 newly blocked. Пересчёт под актуальный корпус —
   корпус-100, не 300.
3. Оценка влияния на долю gate_block.

### ADR-0018 follow-ups (по итогам adr18smoke)

- done 2026-11-06 (`e338f26`): `quote_hash` вычисляет edge, не модель;
  арифметическая проверка заменена содержательной (whitespace-normalized
  substring). Open: формальная политика redaction-vs-matching для секретов —
  отдельный маленький ADR/addendum.
- Правило серий: smoke обязан проверять, что измеряемая величина вообще
  измерима протоколом, до baseline (ADR-0016/0017/0018 — три повтора паттерна).
  Spec-writing checklist «judgment vs computation» из AGENTS.md обязателен
  для каждого нового поля в контракте модели.

## REV-1: Re-evaluation mode (зарегистрировано 2026-11-06, правила — открытый вопрос)

Режим поверх базы master: переоценка накопленных вердиктов и верификация
reuse (дрейф: vibetunnel 9/86 — первый сигнал). TTL/revision/provenance
accepted 2026-11-06 (ADR-0017): reuse только пока вердикт младше `reuse_ttl`
(default `1w`) и имеет numeric confidence; revisions append-only с
`supersedes_verdict_id`. Controlled `rev1v3` validation прошёл.
`--force-reevaluate` — future explicit trigger, отдельная задача.

Открытые вопросы: триггеры (смена модели/промпта, ruleset_hash, CVE-снапшот,
TTL, случайная выборка), объём, определение расхождения, куда писать
(append-only ревизия), взаимодействие с gate (ретроактивность).
Связано: SEV-1, ADR-0015 §4 (journal append-only внутри run не нарушается).

## Ссылки на закрытые задачи

- T1…T15, CI-1…CI-7, MS-1…MS-7 — `docs/history/phase-1-2-completed.md`.
- Фазы 3–4 (DB-1…9, RSS-2…9, MCP-M-1…7, RBAC-1…7, BI-1…5), OR-1/2, AG-5/8/9,
  MM-1…9 (кроме MM-4/MM-8), TP-PREP/TP-EXEC (corpus-100), MS-8 (ADR-0024),
  SARIF-import (ADR-0021), GD-1…GD-17 (статусы), guided RC-пакет, corpus-100
  (R100-01…05) — `docs/history/0.2.0-completed.md`.
