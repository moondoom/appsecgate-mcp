# Открытые задачи

> Активные пункты на 2026-11-01. Закрытые задачи — `docs/history/phase-1-2-completed.md`,
> детали реализации — `docs/history/implementation-notes.md`.
> Дизайн-решения — `docs/adr/`.

## Фактическое состояние

- Фаза 1 и технические этапы CI-1…CI-7, MS-1…MS-7 завершены.
- В scanner MCP зарегистрировано 24 тула (17 базовых + 7 observability/advisory
  ADR-0011); `check_gate` реализован (OR-1).
- `GET /v1/findings` поддерживает фильтры `state`, `branch` и `commit` (OR-2).
- `appsecgate-agent` реализует детерминированный report MVP без LLM + action
  log (NDJSON) с push в master `POST /v1/audit` (AG-9, 2026-11-28); LLM-триаж
  (AG-6) superseded — покрыт guided-агентом `appsecgate-mcp agent --mode=ro`.
- Master поддерживает SQLite WAL (default) и PostgreSQL 16 с RLS/API-key auth;
  read-only MCP-master реализован (ADR-0013/0015), `scan_run` не реализован.
- `appsecgate-mcp agent --mode=ro` — autonomous triage с полным inventory,
  controller loop/restart/compaction и master knowledge (ADR-0015).
- ADR-0007…ADR-0015 содержат проектные решения, но не все означают реализацию.

## Сводка

| # | Пункт | Статус | Блокер | Где детали |
|---|---|---|---|---|
| OR-1/OR-2 | Gate API для agent mode | выполнено | — | ADR-0008/0009 |
| AG-5/AG-8 | Server-agent report MVP + workflow | выполнено | — | ADR-0009 §13 |
| AG-6/AG-9 | Triage, action log и audit push | частично: AG-9 выполнено 2026-11-28, AG-6 superseded | — | ADR-0009 §13 |
| MM-1/MM-2 | Общий CLI `serve`/`sync`/`ci`/`agent` | выполнено | — | ADR-0014 §5 |
| MM-3/MM-5/MM-6 | Autonomous RO-agent, LLM tools, prompt, controller и лимиты | выполнено | — | ADR-0014/0015 |
| MM-7/MM-9 | Multi-mode Docker и тесты RO-agent | выполнено | — | ADR-0014 §5 |
| TP-PREP | Тестовый контур и утверждённый пакет TP-0001 | в работе | параметры стенда и утверждение | TP-0001 §6 |
| TP-EXEC | Выполнение TP-0001, отчёт и выбор модели | назначено Kimi | TP-PREP | TP-0001 |
| MM-4/MM-8 | RW demo и полная документация режимов | после TP-0001 | RO-agent | ADR-0014 |
| DB-1…DB-9 | PostgreSQL + auth-фундамент | выполнено | — | ADR-0012 |
| RSS-2…RSS-6/RSS-9 | Scan run observability MVP | выполнено 2026-11-28 | — | ADR-0011 |
| RSS-7/RSS-8 | Promotion detector + интеграция в агент | RSS-8 выполнено 2026-11-28; RSS-7 после TP-0001 | накопление данных | ADR-0011 §7/§13 |
| MCP-M-1…MCP-M-7 | Read-only MCP master | выполнено | — | ADR-0013/0015 |
| BI-1…BI-5 | BI dataset, один Grafana dashboard, MCP-skills (Фаза 4) | выполнено 2026-11-28 | — | ADR-0026 |
| BI-VAL | Валидация BI dataset + Grafana dashboard на реальных данных корпуса 300 | open (тест-план готов 2026-11-28, выполняет владелец на узле с результатами корпуса) | результаты корпуса на другом узле | `docs/test-plans/bi-corpus300.md` |
| AP-0…AP-6 | Agent Pack: Kimi/Pi reference wrappers + supported MCP baseline | Draft | AP-0 spike и owner approval | ADR-0022 |
| DAST-0…DAST-6 | Change-scoped grey-box DAST с отдельным flow lifecycle | Draft | IPC/threat model, experiments, owner approval | ADR-0023 |
| AGENT-PROTOCOL-1 | Серверные `no_scan`/`stale_scan` и gate-completeness guards | open; владелец направления — Agent Pack maintainer | отдельный server hardening stage | ADR-0022 §10/§12 |
| ADR-0007 | Per-branch state | Proposed, Фаза 3 | classic multi-version | ADR-0007 |
| RBAC-1 | Ролевая модель + версионированная policy-таблица + deny-by-default на REST и read-only master MCP + legacy scope mapping (reader→developer(read), writer→developer+event:ingest, admin→admin; сервисные ключи не аппрувят) | выполнено 2026-11-28 | — | ADR-0025 §2–§3, §8 |
| RBAC-2 | Идентичности: `api_keys.user_id`/`scope`/`label`/`scan_run_id`, user-bound ключи + membership-резолв, legacy scope→role mapping для записанных scope (scope-less ключи = admin fallback, G4), admin-only key management REST (`/v1/keys`, scope ceiling, ≤90d для service-ключей, revocation), audit auth_key_issued/revoked/revoked/expired; POLICY_VERSION 1.1.0 (`key:manage` → admin) | выполнено 2026-11-29 | — | ADR-0025 §2.2/§2.4/§2.5, §8 |
| RBAC-3 | RLS/parity: user-ветка `app.current_can_access_project()` (membership) на PG — политики не изменились; principal GUCs на запрос (REST + MCP); SQLite parity через `AuthStore.can_access` (application-layer enforcement — единственный механизм на SQLite); тесты: user без membership → пустой результат, без контекста → fail-closed, оба backend'а | выполнено 2026-11-29 | — | ADR-0025 §6, §8; ADR-0012 §6.9.3 |
| RBAC-4 | Approval workflows: события `approval_requested/approved/rejected/withdrawn` в append-only events (колонка `request_id`), детерминированный fold PENDING→terminal, read-model `approval_requests` (RLS на PG), REST `/v1/approvals` + approve/reject/withdraw, двухшаговая suppression-цепочка maintainer→appsec (scope global), lifecycle-эффект suppressed только после финального аппрува, снапшот actor+role в payload, dedup по client_event_id | выполнено 2026-11-29 | — | ADR-0025 §4.1/§7, §8 |
| RBAC-5 | RISK_ACCEPTED: first-class статус + событие `risk_accepted` (только из APPROVED risk_accept-запроса), матрица переходов (валиден из SHOWN/PF/REOPENED/FIXED, терминален до unsuppressed), инертное edge `suppressed(ci/global)` без request_id (`affects_ci=False`), self-transition повторного suppressed (LWW), pull `/v1/suppressions` — только APPROVED (контракт ADR-0004 §4.6 сохранён). Gate-строка `RISK_ACCEPTED → skip` — edge-side (mcp-server), задокументирована, edge-изменение отложено владельцем | выполнено 2026-11-29 | gate-строка на edge (mcp-server) | ADR-0025 §4.2/§4.3, §8 |
| RBAC-6 | Fold-правило 7 (decision-class события взвешены по рангу роли из снапшота actor_role: auditor>appsec>maintainer>developer, ties→LWW; scan-события не взвешиваются) + amended правило 3 (reaffirmed после suppressed → REOPENED); снапшот роли в payload — demotion не переписывает историю; POLICY_VERSION 1.2.0 (ROLE_RANK) | выполнено 2026-11-29 | — | ADR-0025 §5, §8 |
| RBAC-7 | MCP read-тулы: `list_approvals` (очередь, finding:view:team, фильтры state/kind) + `get_policy` (POLICY_VERSION + матрица, policy:view); per-role allow/deny, user-bound ключи (single-membership read model), write-тулы OUT of scope (provisional, owner-ratified 2026-11-29 — read-only инвариант ADR-0013) | выполнено 2026-11-29 | — | ADR-0025 §7/§8, ADR-0013 |
| ADR-0010 | RW-agent production | Пауза | un-pause критерии | ADR-0010 |
| MS-8 | DefectDojo/ASOC экспорт | реализовано 2026-11-28 (SARIF-export из CI/edge, one-shot local, ADR-0024); ASOC-интеграционное тестирование (live DefectDojo import smoke, E2E upload) **отменено владельцем 2026-11-28** — функциональность закрыта самим SARIF-экспортом, артефакт и есть deliverable | — | ADR-0024, ADR-0004 §8 |
| P1/P2 | Semantic dedup (эмбеддинги) | план | нет | ADR-0001 §11 |
| SEV-1 | Verdict-aware severity escalation (TP secret/injection → critical) | open | после корпуса 300 | ниже |
| REV-1 | Режим переоценки (re-evaluation) по базе master с верификацией reuse | open | правила переоценки — открытый вопрос | ниже |

## Минимальный GAP до TP-0001

Цель — начать тестирование RO-agent без реализации RW, RSS и MCP-master.

1. **MM-1/MM-2:** единый `appsecgate-mcp` CLI; существующие `serve`, `sync`, `ci`
   сохраняют контракты. Тестовый сценарий использует `agent --mode=ro`, не `ci`.
2. **MM-3:** MCP-клиент, запуск `serve` child, цикл `scan → get_fix_context →
   triage → check_gate → report`; Markdown/JSON, exit `0/2`.
3. **MM-5/MM-6:** опциональный `openai`, LiteLLM/OpenAI-compatible конфигурация,
   неизменяемый system prompt, `AGENTS.md`/config как контекст, таймауты и лимиты.
4. **MM-7/MM-9:** запуск режимов из одного образа; mock-LLM, `:ro`, недоступность
   LLM/master, JSON-контракт и полный `make check`.
5. **TP-PREP:** `scenario.md`, env трёх моделей, `invoke.sh`, ground truth,
   `master_checks.py`, `gate_tests`, `eval.py`, схема отчёта, fault injection,
   хэши prompt и журналы. Пакет утверждает человек.

PostgreSQL (DB-1…DB-9) не блокирует Стадию 1: она выполняется на текущем SQLite
master. До параллельной Стадии 2 нужен PostgreSQL с проверкой конкурентной
идемпотентности. ADR-0011 полезен для наблюдаемости, но не входит в минимальный GAP:
`run_id` теста не следует выдавать за реализованный master `scan_run_id`.

## Назначение TP-0001

**Исполнитель:** Kimi — подготовка стенда, запуски, watchdog, master-проверки,
оценка, fix-and-resume и итоговый отчёт. **Утверждение пакета и приёмка:** человек.
Тестируется только `appsecgate-mcp agent --mode=ro`; классический hard-gate `ci`
и RW-agent в объект теста не входят. Ключевые пороги и две стадии сохранены.

## Release candidate guided-agent (заморожено 2026-11-05)

Пакет решений по итогам эксперимента (логи ClickHouse + прогоны g1…g5,
DeepSeek-сравнение, mock smoke T-01/T-04/T-07):

- **Guided — основной режим корпуса.** Free сохранён как опция для сильных
  моделей. Скан всегда завершается до старта LLM; scan-инструментов у модели нет.
- **Batching от output-бюджета:** `min(20, (llm_max_tokens//2)//120)` verdicts
  на запрос. Не привязано к конкретной модели.
- **Детерминированный prefetch:** `get_fix_context_batch` + dependency
  манифесты (до 400 строк, ≤20k chars) в каждый batch.
- **Bounded evidence reads:** `read_project_file` (gated by `APPSECGATE_MODE_B=1`
  since GD-13; master knowledge tools removed from guided after 0 calls in 40
  runs) до единственного `submit_verdicts` на finding, лимит 4 итерации на batch.
  Verdicts не пересматриваются, журнал append-only (ADR-0015 §4, important).
- **FP по неполноте доказательств запрещён** промптом; недостаток данных →
  NEEDS_REVIEW.
- **Retry-логика:** truncation/невалидный JSON → split batch пополам;
  частичный пропуск ID → повтор (depth-limited); одиночный невалидный →
  явный pending (`failed_findings`, `guided_incomplete`), не NEEDS_REVIEW.
- **Токен-бюджет:** превышение — ошибка только при pending; полный triage
  завершается с warning (ADR-0015 §10).
- **Ollama:** `FLASH_ATTENTION=1`, `KV_CACHE_TYPE=q4_0` (2026-11-06 probes:
  verdict/throughput parity with q8, ~2× lower KV memory), `PREFILL_CACHE=1`,
  `KEEP_ALIVE=-1`, `LOAD_TIMEOUT=20m`, explicit `NUM_PARALLEL=4` (auto gave
  one slot), per-request `num_ctx=36864` constant.
- **Эталоны:** CodeWiki 85/85 (175–186 сек), zep 256/256 (582–650 сек,
  ~0,5M tokens). DeepSeek-4.1 guided: те же покрытия в ~2× быстрее.
- **Инфраструктура:** `APPSECGATE_AGENT_MODE` проброшен в `invoke-docker.sh`;
  `BENCH_MODELS` переопределяем в `make experiment-dev-run`.
- `make check` зелёный: 638 mcp-server + 162 master (2 skipped) + 13 agent (2026-11-28, после RSS-8/AG-9).

## Перед основным корпусом 300 (зафиксировано 2026-11-05)

- Основной режим — `--agent-mode=guided` (ADR-0015 §4): полное покрытие на
  development suite (CodeWiki 85/85, zep 256/256), free остаётся опцией.
- **Обязательно:** несколько валидационных прогонов с оптимизированной
  конфигурацией ollama до preflight. Раньше оптимизация была дефолтной,
  теперь параметры подобраны под конкретную модель (владелец стенда).
- **KV cache: q4_0 принят 2026-11-06.** Salted-context probes показали
  паритет q4/q8 на ctx 4k–32k и par 1–4; q4 экономит ~2× KV memory. Дополнительная
  проверка verdicts относится к acceptance guided-redesign ниже.
- Включение prefix caching влияет только на latency/cost, не на verdicts;
  в guided общий префикс мал (~10–15% prompt), поэтому это throughput-оптимизация,
  а не условие корректности эксперимента.
- Токен-бюджет guided: ~2k токенов на finding, `APPSECGATE_AGENT_MAX_TOKENS`
  с запасом (zep ≈ 0,5M).
- **Выполнено:** валидация ollama `FLASH_ATTENTION=1`, `KV_CACHE_TYPE=q8_0`,
  `PREFILL_CACHE=1`, `KEEP_ALIVE=-1` — g4/g5: verdicts совпали с эталоном
  (CodeWiki 85/85, zep 256/256, 0 failed). Позднее q4_0 заменил q8_0 по
  отдельным probe-замерам 2026-11-06.

## Ступени основного эксперимента и лимиты времени (2026-11-05)

Прогон разбивается на ступени с go/no-go между ними; переход дальше только
после разбора предыдущей ступени. Прогноз: 10–25 ч суммарно (1 GPU),
уточняется после ступени 1.

| Ступень | Содержание | Лимит | Критерий перехода |
|---|---|---|---|
| 0. Setup | docker-build/master-build, run config, master + knowledge + OSV, readiness-check | 2 ч | readiness зелёный |
| 1. Preflight + первые 20 | `experiment-agent300-preflight`, затем 20 репозиториев корпуса | 2 ч | ≥90% runs с полным покрытием; уточнённый прогноз по findings/repo и p95 |
| 2. Следующие 100 | основной корпус, часть 1 | 8 ч | доля failed/missing разобрана, нет системных багов |
| 3. Оставшиеся 180 | основной корпус, часть 2 | 14 ч | 300/300 отчётов |
| 4. Повторы | `experiment-agent300-repeat` (10 dev) | 1 ч | стабильность verdicts |
| 5. Отчёт | funnel, blind review, итог | 2 ч | — |

**Лимиты на уровне репозитория (обновлены 2026-11-06 после fix1):**
- agent `--timeout` управляется `APPSECGATE_AGENT_TIMEOUT` (default 7200 s),
  внешний `APPSECGATE_RUN_WALL_TIMEOUT` (default 130m); превышение → явный
  `exit_reason=timeout`, не зависание. Старые 1800 s/35m оказались недостаточны
  для bitcore. CLI-значения в launcher больше не перекрывают env молча.
- Per-call LLM timeout `APPSECGATE_LLM_TIMEOUT=600`; guided-redesign вводит
  отдельный `APPSECGATE_LLM_FAILURE_TIMEOUT_S` с калибровкой по ADR-0019.
- Токен-бюджет `APPSECGATE_AGENT_MAX_TOKENS`: ошибка только при pending.

**Завершение ступени/эксперимента по лимиту времени:**
- По достижении лимита ступени новые репозитории не запускаются; текущий run
  завершается своим `--timeout` или останавливается вручную.
- Незапущенные репозитории переносятся на следующий запуск: `run_agent300.py`
  выставляет `BENCH_RESUME=1`, и runs с готовым `report.json`
  (`report_generated`/`gate_block`) пропускаются; timeout/error перезапускаются.
- Каждая остановка фиксируется в отчёте ступени: сколько runs завершено,
  сколько перенесено, причина. Прерванный run не считается покрытым корпусом.

## Guided redesign and acceptance (registered 2026-11-07)

Source of truth: ADR-0019; protocol changes: ADR-0015 §4 addendum,
ADR-0016 §12/§14. These are planned tasks, not completed
implementation. The earlier fixes (constant request `num_ctx`, four explicit
ollama slots, LLM timeout 600 s, agent timeout 7200 s) are already committed.

| ID | Task | Status | Gate / blocker |
|---|---|---|---|
| GD-1 | Fold `guided_sched` into one `guided`; remove classifier/lane switching/lane affinity, retain lane counters as telemetry | done | ADR-0016 §8 remains proposed until GD-6 |
| GD-2 | Add terminal `NEEDS_REVIEW(model_failed)` with `failure_reason=context_overflow|timeout|llm_error` and `failure_detail` after retries; update journal queries/tests | done | ADR-0015 §4 addendum; coverage excludes these from `failed_findings` |
| GD-3 | Pre-send token check with `llm_max_tokens + output_safety_margin`; pre-flight split, terminal `context_overflow` without LLM call | done | implemented with weighted-average chars/token estimator (owner decision 2026-11-07); exact tokenizer deferred to GD-16 |
| GD-4 | Add `internal_parallel`, `batch_sort=mode_major|none` with explicit `(mode,lane,fingerprint)` ordering; launcher fail-fast on `internal × external > 4` | done | external process count belongs to launcher, not agent |
| GD-5 | Per-call journal telemetry (`llm_calls.ndjson`) + Prometheus GPU/clock/VRAM/RAM windows; explicit cache counters or `cache_metrics_unavailable` | done (agent side) | host Prometheus scrape/clock config on appsecgate-lab verified via GD-11 preflight before measured runs; cache hits never inferred from `prompt_eval_count` |
| GD-6 | Acceptance ACC-B (1×2) and ACC-D (2×2) on atopile/costrict/CodeWiki plus ACC-E (4×1, current production) on atopile; reuse OFF, timeout 600 s | done, 74 min | `artifacts/acceptance-guided-gd6.json`: G4–G6 pass; G1a pass heavy, CodeWiki ambiguous; G1b=0.52 rejects D → retain E; G3 drift 5/377 judged → root-cause before corpus |
| GD-7 | Full A–E sweep, D1/D2 sorting, timeout calibration at arm D, ≥30 min sustained load | done, 9240 s | `artifacts/guided-tuning-summary.json` + `gpu-per-arm.json` + `model-failure-breakdown.json`: G4/G5 pass, G3 keeps mode_major (wall-only rule), variant arm V rejected (2.65× wall, 3.5× tok/finding, drift 13 %), sustained 4×1 thermally stable (64 °C max), timeout p99 176–199 s → derived 270–300 s |
| GD-8 | Apply ADR-0016 status changes and decide corpus-300 production point | done | ADR-0016 §14 filled, §8 superseded / §11 historical / §12 baseline; operating point **E (4×1, mode_major, fixed batch, num_ctx 36864, timeout 600 s)**; corpus remains a separate delivery; pending owner sign-off on ADR-0019 status flip |
| GD-9 | Move LLM timeout/call errors from run-fatal to batch-fatal; only then emit terminal model-failure NR. Count `timed_out_calls`; never invent token usage for timed-out calls | done | evaluate one transport retry for transient 5xx/connection-reset; no silent retry on timeout/invalid output |
| GD-10 | Add `ruleset_hash` to reuse freshness and reject reuse of human-sourced verdicts; log reuse reasons and known saved tokens | done | ADR-0017 amendment + reuse tests |
| GD-11 | Pre-flight environment check: slot budget, constant `num_ctx`, model digest, Prometheus names/interval | done | `make experiment-preflight` (`experiments/tp-0001/preflight.py`), fail-fast before any LLM call; agent always sends `config.llm_num_ctx` |
| GD-12 | Measure deterministic CVE signals on existing findings (`in_range`, fixed, dependency scope); propose `version_out_of_range` and `dependency_scope_only` to ADR-0018 | measured, do not integrate | `make experiment-cve-signals` → `artifacts/cve-signals.json` (29 runs, 2470 CVE rows): 0 CVE FPs exist to explain; same-major-branch compare leaves 28/2436 (1.2 %) model-TPs contradicted, 590 unparseable; dependency scope not in artifacts (needs manifest parse). Below the 30–40 % adoption gate |
| GD-13 | Measure guided master-tool usage; if ≈0 and no verdict depends on it, remove `master_describe_schema`/`master_query_findings_db`; gate `read_project_file` behind `APPSECGATE_MODE_B=1` | done | `artifacts/master-tools-usage.json`: 0 master calls in 40 runs (fix1/adr18/review/acc*), usage is file reads; master tools removed from guided, mode_b gate added. Note: GD-6/GD-7 runs still had `read_project_file` model-visible (pre-gate image) |
| GD-14 | Checkpoint/resume per accepted batch; adaptive run timeout; inventory page/cache improvements | resume done, rest open | `agent/resume.py`: restart of the same run id restores journaled verdicts without LLM calls (opt-out `APPSECGATE_AGENT_RESUME_JOURNAL=0`); adaptive run timeout and inventory page/cache still open, P1 |
| GD-15 | Measured P1 batching/reuse/robustness: per-mode batch size and TTL, capacity-aware packing, one transient transport retry, adaptive `max_tokens`, split-depth 3 vs 5, sync retry, `budget_partial`, distinct sync/MCP errors | partially done | done: per-mode batch sizes + adaptive max_tokens (variant arm), reserved-token ledger, transient transport retry, `budget_partial` and `sync_error` exit reasons, journal resume (GD-14); open: TTL per mode, capacity-aware packing, split-depth 3 vs 5, sync retry — no adoption without parity/overflow/wall measurements |
| GD-16 | Exact-model tokenizer for pre-send accounting (source/version pinned, incl. tools/template); replace the GD-3 estimator | open, separate stream | owner rejected a model-dependent production dependency for GD-3; estimator is interim; acceptance G6a reads as estimator-based until GD-16 |
| GD-17 | Corpus-300 run-config updated to retained point E (internal=4, num_ctx=36864, failure timeout 600 s); `prepare_agent_run_config.py` merges existing keys instead of overwriting | done (script) | corpus session must rerun `make experiment-cve-prepare` + `experiment-run-config` after the final image rebuild: readiness requires `knowledge_cutoff <= cve.fetched_at` and matching image id |

## Прочие направления

- AG-6/AG-9 относятся к отдельному `appsecgate-agent` и не заменяют MM-3.
- **Мульти-проектная валидация master (2026-11-28):** второй проект `fixture-b`
  прошёл полный контур (контейнерный скан → sync → master на PostgreSQL);
  findings/scans/repo-status видны per-project, изоляция API-ключей подтверждена
  (чужой проект → 403), `POST /v1/audit` проверен на живом PG (recorded=2,
  дедуп по `client_event_id`). Найден и исправлен баг: sync в docker не мог
  писать кэш pattern library (`patterns=failed`) — путь перенесён под
  `APPSECGATE_MCP_HOME` (2026-11-28).
- Semantic dedup P1/P2, SonarQube, дашборды и MS-8 не блокируют TP-0001.
- E2E classic CI-полигон ведётся отдельно от TP-0001 (ADR-0003 §9).
- SARIF-импорт отчётов внешних сканеров: ADR-0021 принят 2026-11-08,
  **реализовано 2026-11-28** — `appsecgate-mcp import --format sarif`
  (host-side, не MCP-тул), scanner `sarif:<name>`, multi-run, scanner-scoped
  negative-merge, union в `check_gate`/`get_scan_findings` (scope=full);
  29 тестов + E2E import → gate → triage. Открыто: `partialFingerprints` и
  sha256 файла не персистятся (redactor, инвариант #4) — политика хранения
  correlation-ключей откладывается к P1/P2 (semantic dedup).
- **BUG (найден E2E 2026-11-28, исправлен в `832bab0`):** коллизия `logical_id` — две находки одного
  правила в одном файле/line-bucket делят logical_id; `finding_identity`
  хранит один `last_fingerprint`. Решение: fingerprint-fallback в
  `verify_fix` (поле `match` в результате), см. `server/tools/verify.py`.

## ADR-0026: BI dataset / dashboard / skills (реализовано 2026-11-28, Фаза 4)

Реализация в `appsecgate-master/bi/`: версионируемые SQL-виды `bi_*` (PostgreSQL
only, роль `appsecgate_bi_reader` — SELECT на `bi.*`, NOBYPASSRLS), один
dashboard-as-code с ровно 5 переменными (project/severity/category/status/branch),
7 SKILL.md под реально реализованные master MCP тулы
(`describe_schema`, `query_findings_db`). Структурные тесты:
`appsecgate-master/tests/test_bi_dataset.py` (checksum MANIFEST, структура SQL,
валидность dashboard JSON + ≤5 переменных, навыки ↔ реальные тулы).

Открытые вопросы:

- Валидация dataset/dashboard на реальных данных корпуса 300: тест-план
  `docs/test-plans/bi-corpus300.md` (BI-VAL), выполняется владельцем на узле
  с результатами корпуса; deliverables — screenshot set + discrepancy report.
  Без перезапуска сканов/LLM и без переработки тайлов dashboard в этом проходе.
- Четыре skill'а (`master-release-readiness`, `master-my-unresolved`,
  `master-risk-acceptance-candidates`, `master-suppression-debt`) +
  `master-scan-run-health` сейчас **blocked**: в whitelist master MCP нет
  findings/status/suppressions/scan-runs видов (только
  `v_triage_verdicts`/`v_triage_knowledge`/`v_cve`/`v_cve_affected`). Нужен
  осознанный src-change (ADR-0013) — расширение whitelist; навыки заработают без
  изменений через `describe_schema`.
- Открытые вопросы ADR-0026 §7 не закрыты: availability TTFF/SLA (нужны новые
  типы событий), Grafana version floor (принято 10+, schemaVersion 39),
  retention `bi_funnel_daily`, долгосрочный ownership dashboard.json.

## REV-1: Re-evaluation mode (зарегистрировано 2026-11-06, правила — открытый вопрос)

Идея: отдельный режим агента, который работает не по свежему скану, а по базе
master — переоценивает накопленные вердикты и **верифицирует корректность
reuse**: если reuse подставил старый вердикт, а условия изменились (модель,
промпт, правила, CVE-снапшот, контекст), режим перепроверяет находку и
фиксирует расхождение.

Зачем: reuse делает повторные прогоны почти бесплатными (в корпусе до 100%
вердиктов без LLM), но ценой «замораживания» прошлых решений модели.
Re-evaluation — это аудит этого замораживания: выборочная или полная
переоценка показывает, какая доля reused-вердиктов воспроизводится, а какая
была дрейфом (vibetunnel 9/86 — первый сигнал).

**TTL/revision/provenance accepted on 2026-11-06 (working tree, ADR-0017):**
the latest verdict per fingerprint is reused only while younger than `reuse_ttl`
(default `1w`) and has numeric confidence. Expired and legacy records without
confidence return to triage. Cross-run revisions are append-only with
`supersedes_verdict_id`, `revision_reason`, model/actor, prompt, ruleset and
per-rule provenance. Controlled `rev1v3` validation on structlog/aitextgen passed:
5 fresh reused verdicts with zero LLM/events, 2 TTL supersedes and 3 legacy
supersedes. Severity escalation remains disabled pending human calibration;
bitcore sizing and AIWriteX failures remain corpus blockers.

**Future explicit trigger:** add `--force-reevaluate` (and a matching env flag)
to bypass TTL freshness for every reuse candidate while still reading prior
verdicts and writing `supersedes_verdict_id` with `revision_reason=manual`.
Unlike `--no-reuse-verdicts`, it preserves retrospective lineage. It remains a
separate future task and was not part of the controlled rev1v3 validation.

**Remaining re-evaluation questions:**

- Что триггерит переоценку: смена модели/промпта (prompt_sha256), смена
  ruleset_hash, новый CVE-снапшот, истечение TTL вердикта, случайная выборка
  (аудит n%)?
- Объём: все находки проекта, только TP (самые дорогие ошибки), только
  reused, только старше N дней?
- Что считается расхождением: смена verdict, смена severity/confidence
  (если REV-1 заведётся после SEV-1 варианта B), изменение обоснования?
- Куда писать результат: новая ревизия вердикта append-only (старое не
  затирается) vs отдельный журнал аудита.
- Взаимодействие с gate: может ли переоценка отменить прошлый gate_block/
  report_generated ретроактивно или только влиять на будущие runs.

Связано: SEV-1 (confidence как вход для правил переоценки), ADR-0015 §4
(journal append-only — verdicts не пересматриваются внутри run; REV-1 это
внешний пересмотр между runs, инвариант не нарушается).

## SEV-1: Verdict-aware severity escalation (зарегистрировано 2026-11-06)

Наблюдение из корпуса agent300: сканерный severity описывает подозрение, но не
учитывает вердикт агента. Подтверждённый секрет (работающий credential) или
подтверждённая инъекция семантически являются critical, оставаясь high в отчёте.

Предлагаемая модель (этап формирования report/gate, не сканер и не агент):

- `effective_severity(finding, verdict, config)` как отдельная функция; сырой
  severity сканера сохраняется для диагностики.
- Эскалация задаётся **только через конфиг, помаппингово по категориям**
  находки (`secret`/`sast`/`sca`/`iac`/`license`), никаких захардкоженных
  списков в коде:

  ```yaml
  severity_escalation:
    secret: critical    # TP по gitleaks/trufflehog → critical
    sast: critical      # TP по injection-классам → critical (см. rule_classes ниже)
  ```

- Опциональный фильтр классов правил внутри категории
  (`severity_escalation_rule_classes.sast: [sqli, eval, deserialization,
  command-injection, ssrf]`) — чтобы не эскалировать весь SAST скопом.
- Применяется только к verdict=TRUE_POSITIVE. NEEDS_REVIEW не повышается
  (не подтверждено); FP severity не играет.
- Default: пустой маппинг (эскалация выключена), поведение как сейчас;
  включение — явным полем в config.yaml, валидируется `update_config`.

**Вариант B — ADR-0018 (Proposed):** numeric confidence 0…100 признан legacy из-за
anchor bias. Новый протокол использует `confidence_level`
(`high/medium/low/speculative`) и per-mode `evidence_basis` с детерминированной
edge-валидацией и downgrade journal. `high` означает проверяемый тип evidence,
а не самооценку модели. Numeric события остаются в append-only истории, но в новый
reuse не входят и не мигрируются.

Эскалация severity — ответственность **master**, не edge. Master re-валидирует
события и создаёт append-only escalation decisions с версией policy, используя
confidence/evidence, cross-project history, human labels, CVE/reachability и
deployment evidence. Решения не перезаписывают исходные verdict events. При
недоступном master edge сохраняет базовый severity (fail-deferred).

Стартовый Mode A реализован и прошёл controlled `rev4` E2E: 5 fresh reused,
2 TTL revisions и 3 legacy revisions; scheduler группирует batches по
(`mode`, `lane`) для prompt cache. Mode B
(`file_verified`/`reachability_verified`) отложен из-за prefill. Эскалация остаётся
выключенной до слепой человеческой калибровки на master. См.
`docs/adr/ADR-0018-evidence-based-confidence.md`.

Оба варианта совместимы: A — частный случай B с неявным confidence=high.

### ADR-0018 follow-ups (зарегистрировано 2026-11-06, по итогам adr18smoke)

- **done 2026-11-06 (commit e338f26): `quote_hash` вычисляет edge, не модель.**
  Поле удалено из `submit_verdicts`; модель отдаёт только `evidence_quote`,
  edge считает SHA-256. Baseline подтвердил дефект спецификации: 0 surviving
  high, 632 arithmetic `quote_mismatch`.
- **done 2026-11-06 (commit e338f26): арифметическая проверка заменена
  содержательной** — whitespace-normalized substring «quote appears in source».
  **Осталось open:** формальная политика redaction-vs-matching для секретов
  (raw до redaction, двойной hash или отдельная secrets-политика) — отдельный
  маленький ADR/addendum.
- **Правило для будущих серий (третий повтор паттерна):** перед запуском серии
  измерений smoke обязан проверять, что измеряемая величина вообще может быть
  измерена данным протоколом. ADR-0016 мерил cache-hit вместо prefill, ADR-0017
  — отсутствие reuse из-за cutoff, ADR-0018 spec-as-written — арифметику модели
  вместо calibration. Smoke ловит capability mismatch до baseline, а не после.
  Действует как класс задач: spec-writing checklist из AGENTS.md «Rule: model
  output is for judgment, not computation» обязателен для каждого нового поля
  в контракте модели (включая `submit_verdicts`).

Предусловия перед включением:

1. Ручная выборочная валидация TP-вердиктов на secret-эвристиках (vibetunnel
   drift 9/86, gitleaks generic даёт TP на плейсхолдерах) — иначе critical-шум.
2. Офлайн-пересчёт gate-решений корпуса 300 по готовым report.json (вердикты
   уже есть, миграция данных не нужна). **Инструмент готов 2026-11-07:**
   `make experiment-gate-escalation MAPPING='{...}' LABEL=<prefix>` →
   `artifacts/severity-escalation-impact.json` (монотонная дельта: эскалация
   только добавляет блоки). На существующих 1352 runs: mapping
   `secret→critical` эскалировал 289 TP, но **0 newly blocked** — все
   эскалированные TP уже на block-severity. Итоговый замер — после корпуса 300.
3. Оценка влияния на долю gate_block в корпусе.

## Ссылки на закрытые задачи

T1…T15, CI-1…CI-7, MS-1…MS-7 — `docs/history/phase-1-2-completed.md`.
