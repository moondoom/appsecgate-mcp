# Архитектура локального сканера AppSecGate MCP

> **Версия:** 1.0 (draft)
> **Статус:** Architecture Design
> **Дата:** 2026-10-09
> **Область:** локальный MCP-сервер (Фаза 1) и реализованные контуры CI/master (Фаза 2)

---

## 1. Ключевые архитектурные принципы

Архитектура строится на пяти принципах, которые определяют все решения:

| Принцип | Что означает на практике |
|---------|--------------------------|
| **Non-root by design** | MCP-сервер работает в контейнере от непривилегированного пользователя. Нет `docker.sock`. Нет capabilities. Read-only rootfs. |
| **Warn-only локально** | Локальный контур никогда не блокирует разработчика. Максимум — предупреждение. Блокировка — только в CI. |
| **Журнал показанного** | Каждая показанная находка логируется в `shown_findings.db`. Это данные для будущего CI-контура (`block_on_unresolved_local`). |
| **Офлайн-первый** | Всё работает без master-сервера. Сеть нужна только для обновления баз сканеров. |
| **Изоляция сканеров** | Каждый сканер — отдельный процесс через `subprocess`. Падение одного не роняет остальные. |

---

## 2. Компонентная диаграмма

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        МАШИНА РАЗРАБОТЧИКА (HOST)                        │
│                                                                          │
│  ┌────────────────┐                                                      │
│  │  AI-Агент      │  Claude Code / Cursor / Cline / Continue             │
│  │  (MCP Client)  │                                                      │
│  └───────┬────────┘                                                      │
│          │ MCP Protocol (stdio, HTTP)                                    │
│          │                                                               │
│  ┌───────▼──────────────────────────────────────────────────────────┐   │
│  │                     DOCKER CONTAINER: appsecgate-mcp                 │   │
│  │                     user: 1000:1000, read_only: true              │   │
│  │  ┌────────────────────────────────────────────────────────────┐  │   │
│  │  │                    MCP SERVER LAYER                        │  │   │
│  │  │  ┌──────────────┐  ┌──────────────┐  ┌─────────────────┐  │  │   │
│  │  │  │ Tool Router  │  │ Hook Handler │  │ Session Manager │  │  │   │
│  │  │  │  (FastMCP)   │  │ (PostToolUse)│  │ (config, state) │  │  │   │
│  │  │  └──────┬───────┘  └──────┬───────┘  └────────┬────────┘  │  │   │
│  │  └─────────┼─────────────────┼───────────────────┼───────────┘  │   │
│  │            │                 │                   │              │   │
│  │  ┌─────────▼──────────────────────────▼───────────────────┐  │   │
│  │  │                  ORCHESTRATION LAYER                    │  │   │
│  │  │  ┌──────────────────────┐  ┌──────────────┐            │  │   │
│  │  │  │ Scan Coordinator     │  │ Gate Engine  │            │  │   │
│  │  │  │ (parallel run, fix   │  │ (warn/block) │            │  │   │
│  │  │  │  verify)             │  │              │            │  │   │
│  │  │  └────────┬─────────────┘  └──────┬───────┘            │  │   │
│  │  └───────────┼───────────────────────┼────────────────────┘  │   │
│  │              │                       │                        │   │
│  │  ┌───────────▼───────────────────────▼────────────────────┐  │   │
│  │  │                  SCANNER ADAPTER LAYER                    │  │   │
│  │  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │  │   │
│  │  │  │ Semgrep  │ │ Gitleaks │ │TruffleHog│ │  Trivy fs    │  │  │   │
│  │  │  │ Adapter  │ │ Adapter  │ │ Adapter  │ │  Adapter     │  │  │   │
│  │  │  └────┬─────┘ └────┬─────┘ └────┬─────┘ └──────┬───────┘  │  │   │
│  │  └───────┼────────────┼────────────┼───────────────┼─────────┘  │   │
│  │          │            │            │               │             │   │
│  │  ┌───────▼────────────▼────────────▼───────────────▼─────────┐  │   │
│  │  │              NORMALIZATION LAYER                            │  │   │
│  │  │  Единый формат Finding + Fingerprint Generator             │  │   │
│  │  └──────────────────────┬─────────────────────────────────────┘  │   │
│  │                         │                                        │   │
│  │  ┌──────────────────────▼─────────────────────────────────────┐  │   │
│  │  │                  STORAGE LAYER (SQLite)                    │  │   │
│  │  │  shown_findings.db │ feedback.db │ scan_cache.db           │  │   │
│  │  └────────────────────────────────────────────────────────────┘  │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                                                          │
│  Bind-mount (ro):          Named volume (rw):                            │
│  • ./project → /workspace  • appsecgate-cache → ~/.cache                    │
│  • ./.appsecgate-mcp → /config                                              │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ HTTPS (опционально, Фаза 2)
                                    ▼
                        ┌───────────────────────┐
                        │   MASTER SERVER       │
                        │   (не в Фазе 1)       │
                        └───────────────────────┘
```

---

## 3. Слои архитектуры

### 3.1. MCP Server Layer

Отвечает за коммуникацию с AI-агентом по протоколу MCP.

| Компонент | Ответственность |
|-----------|-----------------|

| **Tool Router** | Регистрирует MCP-инструменты (`scan_file`, `scan_diff`, `scan_project`, `get_fix_context`, `get_fix_context_batch`, `verify_fix`, `verify_fix_batch`, `query_findings_db`, `export_snapshot`, `get_config`, `update_config`, `submit_feedback`, `get_scan_history`, `suppress_finding`, `check_gate`, `get_scan_findings`, `read_project_file`, `emit_scan_started`, `emit_scan_completed`, `get_project_counters`, `get_pattern_library`, `submit_triage_summary`, `submit_project_summary`, `submit_assessment` — всего 24). Канонический пользовательский список — `README.md` §«MCP tools (24)». Opt-in ADR-0027 multi-project adds `list_projects`, `register_project`, `update_project`, `detach_project` (28 total) and mandatory `project_id` routing. Валидирует входные параметры через Pydantic. |
| **Hook Handler** | Принимает события от AI-агента (`SessionStart`, `PreToolUse`, `PostToolUse`). Триггерит оркестрацию. |
| **Session Manager** | Хранит состояние сессии: активный проект, стек, конфигурацию, флаги (например, «идёт сканирование»). Живёт в памяти процесса. |

**Транспорт**: два режима.

- **stdio** — основной. AI-агент запускает контейнер и общается через stdin/stdout. Просто, безопасно, работает везде.
- **streamable-http (HTTP)** — опциональный. Нужен, если MCP-сервер запущен как долгоживущий демон и обслуживает несколько клиентов. Единая точка входа `POST/GET /mcp`.

**Multi-project HTTP (ADR-0027).** `--multi-project` enables a durable
allowed-root registry and four management tools. The broker maintains an
independent `SessionState`, coordinator, storage directory, and scan guard per
`project_id`; there is no implicit current project. A bounded semaphore limits
parallel project scans, with at most one active scan per project. Remote
register/update/detach is allowed for the trusted agent inside `allowed_root`;
operational isolation within the allowlist is the agent's responsibility, not
per-project server authorization. Non-loopback HTTP requires bearer auth and a
TLS reverse proxy. Single-project stdio/HTTP behavior remains unchanged.

> **Примечание.** Старый транспорт **SSE (`/sse` + `/messages/`)** объявлен устаревшим
> (MCP spec 2025-03-26). Он оставлен в CLI как deprecated-алиас и печатает
> `DeprecationWarning`; используйте `--transport streamable-http`.

```python
# Псевдокод регистрации инструментов
from fastmcp import FastMCP

mcp = FastMCP("appsecgate-mcp")

@mcp.tool()
async def scan_diff() -> ScanResult:
    """Сканирует staged + unstaged изменения."""
    files = await git_changed_files()
    return await coordinator.scan(files, mode="diff")

@mcp.tool()
async def scan_file(path: str) -> ScanResult:
    """Сканирует конкретный файл."""
    return await coordinator.scan([path], mode="file")

@mcp.tool()
async def submit_feedback(finding_id: str, type: str, reason: str) -> None:
    """Отправляет обратную связь по находке."""
    await feedback_store.save(finding_id, type, reason)

@mcp.tool()
async def suppress_finding(finding_id: str, reason: str, expires_at: str) -> None:
    """Создаёт локальный suppression."""
    await suppression_store.create(finding_id, reason, expires_at)
```

#### Внешние режимы запуска (фактическое состояние)

In addition to MCP `serve`, the package provides `sync`, `ci`, and `agent` modes.
`sync` is the only edge synchronization process; `ci` is the deterministic classic
hard-gate without an LLM. `appsecgate-mcp agent --mode=ro` is the autonomous
read-only triage agent (ADR-0015): it processes the complete current inventory
and is supervised by a deterministic controller for pending IDs, loops,
checkpoint restarts, and context compaction. The scan always completes before
the LLM starts. `--agent-mode=free` (default) lets the model drive file and
master-knowledge tools; `--agent-mode=guided` runs a deterministic batch loop
with pre-fetched contexts before a single `submit_verdicts` per finding.
Master-knowledge tools are removed from guided (GD-13: 0 master calls in 40
runs), and `read_project_file` in guided is gated behind
`APPSECGATE_MODE_B=1`.
The separate `appsecgate-agent` package still implements only the deterministic
report MVP without an LLM. Advisory `check_gate` does not replace enforced `ci`.

### 3.2. Orchestration Layer

Мозг системы. Управляет потоком «скан → нормализация → показ → логирование»;
фикс генерирует и применяет внешний AI-агент, а не MCP-сервер.

#### Scan Coordinator

Ключевая задача — **параллельный запуск сканеров** для соблюдения SLA `< 5 сек` на diff.

```python
class ScanCoordinator:
    async def scan(self, files: List[str], mode: str) -> ScanResult:
        # 1. Определяем, какие сканеры применимы к файлам
        tasks = self._plan_scans(files, mode)
        
        # 2. Параллельный запуск (asyncio.gather)
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # 3. Нормализация + fingerprinting
        findings = self.normalizer.normalize(raw_results)
        findings = [f.with_fingerprint() for f in findings]
        
        # 4. Дедупликация между сканерами
        findings = self.dedup.deduplicate(findings)
        
        # 5. Применяем локальные suppression
        findings = self.suppression.filter(findings)
        
        # 6. Сортируем по severity
        findings.sort(key=lambda f: SEVERITY_ORDER[f.severity], reverse=True)
        
        return ScanResult(findings=findings, meta=self._meta())
    
    def _plan_scans(self, files, mode):
        """Решает, какие сканеры запускать на какие файлы."""
        plan = []
        by_lang = group_by_language(files)
        
        if "python" in by_lang or "javascript" in by_lang:
            plan.append(self.semgrep.scan(by_lang, mode))
        if mode == "diff" or any(is_secret_candidate(f) for f in files):
            plan.append(self.gitleaks.scan(files, mode))
        if lock_files_present(files):
            plan.append(self.trivy.scan_fs(lock_files(files)))
        return plan
```

**Почему параллельно, а не последовательно**: Semgrep, Gitleaks и Trivy независимы друг от друга и работают с разными типами файлов. При последовательном запуске время суммируется; при параллельном — определяется самым медленным сканером.

#### Gate Engine

Разделяет логику для локального и CI-контура.

```python
class GateEngine:
    def evaluate(self, finding: Finding, context: ScanContext) -> GateDecision:
        config = context.config
        
        if context.mode == "local":
            # Локально — только warn
            if finding.severity in config.gates.local.warn_on:
                return GateDecision(action="warn", reason="local_warn")
            return GateDecision(action="info")
        
        if context.mode == "ci":
            # CI — блокировка по severity
            if finding.severity in config.gates.ci.block_on:
                return GateDecision(action="block", reason="ci_severity")
            
            # Killer-feature: было показано локально и не исправлено
            if config.gates.ci.block_on_unresolved_local:
                if self.shown_store.was_shown(finding.fingerprint):
                    return GateDecision(action="block", reason="unresolved_local")
            
            return GateDecision(action="warn", reason="ci_new")
```

**Ключевая деталь**: `shown_store.was_shown(fingerprint)` — это и есть реализация «ты знал и решил не чинить». Работает только если fingerprint стабилен.

### 3.3. Scanner Adapter Layer

Каждый сканер — изолированный адаптер с единым интерфейсом.

```python
class BaseScanner(ABC):
    name: str
    supported_languages: List[str]
    
    @abstractmethod
    async def scan(self, files: List[str], mode: str) -> List[RawFinding]:
        ...
    
    @abstractmethod
    def is_available(self) -> bool:
        ...
```

| Адаптер | Бинарник | Команда | Особенности |
|---------|----------|---------|-------------|
| **SemgrepAdapter** | `semgrep` | `semgrep --json --config <rulesets> <files>` | Требует скачивания rulesets (кэшируется). Поддерживает `--baseline` для diff-режима. |
| **GitleaksAdapter** | `gitleaks` | `gitleaks detect --no-git --report-format json --source <dir>` | Лучше работает на директории, чем на отдельных файлах. |
| **TruffleHogAdapter** | `trufflehog` | `trufflehog filesystem --json <path>` | Дополняет Gitleaks (разные эвристики). Запускать только если Gitleaks не нашёл — экономия времени. |
| **TrivyAdapter** | `trivy` | `trivy fs --format json --scanners vuln,misconfig,license <path>` | Работает с lock-файлами и IaC. Без `docker.sock`. |

#### SemgrepAdapter — важные детали

Semgrep поддерживает **baseline-режим**, который идеально подходит для diff-сканирования:

```bash
semgrep --json --baseline <commit> --config /opt/appsecgate/rules/opengrep-community .
```

Это позволяет Semgrep самому отфильтровать находки, которые уже были в baseline, и вернуть только новые. Альтернатива — фильтрация на нашей стороне через fingerprint.

#### TrivyAdapter — важные детали

```python
class TrivyAdapter(BaseScanner):
    def __init__(self):
        self.cache_dir = os.environ.get("TRIVY_CACHE_DIR", "/home/appsecgate/.cache/trivy")
    
    async def scan(self, files, mode):
        # Сканируем только релевантные файлы: lock-файлы, *.tf, k8s/*.yaml, Dockerfile
        targets = self._filter_targets(files)
        if not targets:
            return []
        
        cmd = [
            "trivy", "fs",
            "--format", "json",
            "--quiet",
            "--cache-dir", self.cache_dir,
            "--skip-db-update",       # База обновляется отдельно
            "--skip-java-db-update",
            "--scanners", "vuln,misconfig,license",
            "--severity", "CRITICAL,HIGH,MEDIUM",
            *targets,
        ]
        result = await run_subprocess(cmd, timeout=120)
        return self._parse(result.stdout)
```

`--skip-db-update` критичен: без него Trivy будет пытаться обновить базу при каждом скане, что замедлит работу и создаст сетевые вызовы.

### 3.4. Normalization Layer

Приводит вывод всех сканеров к единому формату `Finding`.

```python
@dataclass
class Finding:
    fingerprint: str          # Детерминированный ID
    rule_id: str              # ID правила сканера
    severity: Severity        # CRITICAL | HIGH | MEDIUM | LOW | INFO
    file_path: str            # Относительный путь
    line_start: int
    line_end: int
    message: str
    scanner: str              # semgrep | gitleaks | trufflehog | trivy
    category: str             # sast | secret | sca | iac | license
    metadata: dict            # Специфичное для сканера
    remediation: Optional[str]
```

#### Fingerprint Generator

Самая нетривиальная часть. Fingerprint должен быть **стабилен при сдвигах строк** и **уникален для разных проблем**.

```python
class FingerprintGenerator:
    @staticmethod
    def generate(finding: Finding) -> str:
        # Нормализуем сниппет кода:
        # 1. Убираем пробелы в начале/конце
        # 2. Убираем комментарии
        # 3. Схлопываем множественные пробелы
        normalized = normalize_snippet(finding.snippet)
        
        # Хэш от rule_id + file_path + нормализованный сниппет
        # НЕ включаем номер строки — он может сдвинуться
        key = f"{finding.rule_id}:{finding.file_path}:{normalized}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]
```

**Компромисс**: fingerprint может «схлопнуть» две разные находки одного правила в одном файле, если у них идентичный нормализованный сниппет. Это приемлемо — такие случаи редки, и лучше «схлопнуть», чем «раздвоить» при сдвиге строк.

> **Дедупликация и fingerprint**: см. [ADR-0001](adr/ADR-0001-fingerprint-and-semantic-dedup.md).

### 3.5. Storage Layer

Три SQLite-базы. Все — в `~/.appsecgate-mcp/` (внутри контейнера это named volume).

#### `shown_findings.db`

Главная база. Журнал всех находок, показанных разработчику.

```sql
CREATE TABLE shown_findings (
    fingerprint TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    severity TEXT NOT NULL,
    scanner TEXT NOT NULL,
    first_shown_at TIMESTAMP NOT NULL,
    last_shown_at TIMESTAMP NOT NULL,
    show_count INTEGER DEFAULT 1,
    status TEXT NOT NULL,  -- SHOWN | FIXED | SUPPRESSED | IGNORED
    fixed_at TIMESTAMP,
    suppressed_at TIMESTAMP,
    suppress_reason TEXT
);

CREATE INDEX idx_shown_file ON shown_findings(file_path);
CREATE INDEX idx_shown_status ON shown_findings(status);
```

**Зачем нужна**: без неё невозможен `block_on_unresolved_local` в CI. Это данные, которые переживают сессию и синхронизируются с master-сервером в Фазе 2.

#### Scan run observability (ADR-0011)

В той же `shown_findings.db` живут `scan_runs` (first-class прогоны:
branch/commit, версии сканеров/агента/MCP, пассивные счётчики, детерминированный
`verdict ∈ {clean, issues, blocked, unknown}` из GateEngine) и advisory-таблицы
`triage_summaries` / `project_summaries` / `assessment_summaries` (LLM-выходы,
помечены `advisory: true`, на verdict не влияют). `shown_findings` несёт
`first_seen_scan_id` / `last_seen_scan_id`. Sync экспортирует события
`scan_started` / `scan_completed` / `*_summary` на master (материализация в
`scan_runs` + API `/v1/repo-status`, `/v1/scans`, `/v1/projects/{p}/trends`) и
скачивает кэш pattern library (`~/.cache/appsecgate/patterns.json`).

В MS-5 добавлена отдельная таблица `remote_suppressions`
(`project_id`, `fingerprint`, `scope`, `expires_at`): edge-запись заменяет её
атомарно после pull, а скан применяет local + remote фильтры. Она не смешивается
с пользовательской `suppressions` и не экспортируется обратно на master.

Центральная policy хранится вне проекта в
`~/.appsecgate-mcp/master-policies/<project_id>.json`. Приоритет конфигурации:
`default < project < master < env`. MCP только читает этот файл при старте
сессии; HTTP выполняет исключительно edge-процесс на хосте.

#### `feedback.db`

Обратная связь от разработчика. Нужна для офлайн-режима.

```sql
CREATE TABLE feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    feedback_type TEXT NOT NULL,  -- FALSE_POSITIVE | CONFIRMED | WONT_FIX
    reason TEXT,
    created_at TIMESTAMP NOT NULL,
    synced_at TIMESTAMP  -- NULL = ещё не синхронизировано с master
);
```

#### `scan_cache.db`

Кэш результатов сканирования. Позволяет не пересканировать неизменённые файлы.

```sql
CREATE TABLE scan_cache (
    file_hash TEXT NOT NULL,      -- sha256 содержимого файла
    scanner TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    ruleset_hash TEXT NOT NULL,   -- хэш правил сканера
    result_json TEXT NOT NULL,
    cached_at TIMESTAMP NOT NULL,
    PRIMARY KEY (file_hash, scanner, scanner_version, ruleset_hash)
);
```

**Инвалидация**: кэш валиден, пока не изменился файл, версия сканера или набор правил. Любое изменение — промах, файл пересканируется.

### 3.6. Configuration Layer

Конфигурация читается из `.appsecgate-mcp/config.yaml` (bind-mount `:ro`).

**Приоритет**: 
1. Значения из `config.yaml` в проекте
2. Значения по умолчанию из образа (`/etc/appsecgate/default.yaml`)
3. Переменные окружения (перекрывают всё)

```python
class ConfigLoader:
    def load(self, project_path: str) -> Config:
        default = yaml.safe_load(open("/etc/appsecgate/default.yaml"))
        project = yaml.safe_load(open(f"{project_path}/.appsecgate-mcp/config.yaml"))
        merged = deep_merge(default, project)
        return Config.model_validate(merged)
```

**`update_config` в каноническом деплое (T11):** проект смонтирован `:ro`,
сервер НЕ пишет в него (инвариант №1). `update_config` сначала проверяет
доступность записи (`os.access(project_path, W_OK)`) и на `:ro`-проекте
возвращает **не-ошибку** `status: readonly` с рекомендацией агенту: изменение
не применено; настройки может изменить пользователь (править
`.appsecgate-mcp/config.yaml` в host-проекте, смонтировать проект `rw` для
локального dev или задать `APPSECGATE_*` env). На rw-проекте поведение
прежнее: валидация схемы → атомарная запись → переинициализация сессии.

**Проектная идентичность (T9):** `project_id`/`project_alias` определяются с
приоритетом: явный `project_id`/alias (`APPSECGATE_PROJECT_ID` /
`APPSECGATE_PROJECT_ALIAS`, `--project-id` / `--project-alias`) → имя
git-репозитория (`.git/config`, `origin` URL; ищется вверх по дереву —
работает для bind-mount `.:/workspace:ro`) → фолбэк
`sha256(realpath(project_path))[:16]`. Это даёт стабильный идентификатор
проекта в Docker независимо от контейнерного пути. Явный
`--project-id`/`APPSECGATE_PROJECT_ID` валидируется централизованно и должен
быть каноническим 16-символьным lowercase-hex (`[0-9a-f]{16}`) — как
вычисляемые значения; неканонический ввод отклоняется.

---

## 4. Потоки данных

### 4.1. Поток `scan_diff` — основной сценарий

```
AI-агент          MCP Server       Coordinator      Scanners       Storage
   │                   │                │               │              │
   │── scan_diff() ───▶│                │               │              │
   │                   │── plan() ─────▶│               │              │
   │                   │                │── git diff ──▶│              │
   │                   │                │◀── files ─────│              │
   │                   │                │               │              │
   │                   │                │─ semgrep ────▶│              │
   │                   │                │─ gitleaks ───▶│ (параллельно)│
   │                   │                │─ trivy fs ───▶│              │
   │                   │                │◀─ raw ────────│              │
   │                   │                │               │              │
   │                   │                │─ normalize ──▶│              │
   │                   │                │─ fingerprint ─│              │
   │                   │                │─ dedup ──────▶│              │
   │                   │                │─ suppression ─│              │
   │                   │                │               │              │
   │                   │                │── save shown ▶│─────────────▶│
   │                   │◀─ findings ────│               │              │
   │◀─ result ─────────│                │               │              │
```

**Бюджет времени** (цель — < 5 сек):

| Этап | Время |
|------|-------|
| git diff | ~50 мс |
| Semgrep (diff, cached rules) | ~2–3 сек |
| Gitleaks (diff) | ~1 сек |
| Trivy fs (lock-файлы, cached db) | ~1–2 сек |
| Нормализация + fingerprint | ~100 мс |
| Запись в shown_findings.db | ~50 мс |
| **Итого (параллельно)** | **~3–4 сек** |

### 4.2. Поток `PostToolUse`

```
AI-агент           Hook Handler         Gate Engine
   │                    │                     │
   │── Edit file ──────▶│                     │
   │                    │── scan_file() ──────│
   │                    │                     │
   │                    │◀─ findings ─────────│
   │                    │                     │
   │                    │── log shown_findings│
   │                    │                     │
   │◀─ показать всё ────│                     │
```

**Логика**: 
1. Агент изменил файл → `PostToolUse` сработал.
2. Сканируем только этот файл (быстро).
3. Все находки показываем разработчику и логируем в `shown_findings.db`.
4. Фикс генерирует AI-агент своей LLM через `get_fix_context` + `verify_fix`.

---

## 5. Модель безопасности контейнера

```yaml
services:
  appsecgate-mcp:
    image: appsecgate/mcp:0.2.0
    user: "1000:1000"
    read_only: true
    tmpfs:
      - /tmp:size=100M,mode=1777
    volumes:
      - ${PROJECT_PATH}:/workspace:ro
      - appsecgate-config:/.appsecgate-mcp:ro
      - appsecgate-cache:/home/appsecgate/.cache:rw
    environment:
      - HOME=/home/appsecgate
      - TRIVY_CACHE_DIR=/home/appsecgate/.cache/trivy

    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - DAC_OVERRIDE  # только если нужно читать файлы с ограниченными правами
    network_mode: "none"  # Фаза 1: полностью офлайн
    # network_mode: "bridge"  # если нужно обновлять базы сканеров
```

| Мера | Что защищает |
|------|--------------|
| `user: 1000:1000` | Контейнер не может escalate до root даже при RCE |
| `read_only: true` | Злоумышленник не может записать бэкдор в rootfs |
| `cap_drop: ALL` | Нет `chown`, `setuid`, `net_raw` и прочих capabilities |
| `no-new-privileges` | Бинарники с setuid не могут повысить права |
| Bind-mount `:ro` | Контейнер не может изменить код проекта или конфиг |
| `network_mode: none` | Нет сетевого доступа — нет утечек данных |
| Named volume для кэша | Единственное место для записи, изолировано от хоста |

### Что мы **не** делаем

- ❌ Не монтируем `docker.sock`
- ❌ Не используем `privileged: true`
- ❌ Не даём `--cap-add=SYS_ADMIN`
- ❌ Не работаем от root внутри контейнера
- ❌ Не даём доступ к `/proc`, `/sys` хоста

---

## 6. Обработка ошибок и деградация

Система должна работать, даже если часть сканеров недоступна.

| Ситуация | Поведение |
|----------|-----------|
| Один сканер упал | Остальные продолжают. В результат добавляется `scan_error` с именем сканера. |
| База Trivy устарела (> 7 дней) | Возвращаем предупреждение в `meta.warnings`. Скан продолжается. |
| База Trivy отсутствует | Trivy пропускается. Возвращаем `sca_skipped: true`. |
| Сканер не установлен | Адаптер исключается из плана. Предупреждение в `meta`. |
| Таймаут сканера (120 сек) | Сканер убивается, результат помечается как неполный. |
| Нет прав на чтение файла | Файл пропускается, предупреждение в `meta`. |
| SQLite заблокирована | Retry с exponential backoff (3 попытки). |

**Принцип**: частичный результат лучше, чем ошибка. Разработчик должен получить ответ даже при проблемах с одним из сканеров.

---

## 7. Целевые характеристики

| Характеристика | Значение |
|----------------|----------|
| **Время старта контейнера** | < 1 сек |
| **Скан diff (5 файлов)** | < 5 сек |
| **Скан одного файла** | < 2 сек |
| **Размер образа** | < 500 МБ (multi-stage build) |
| **Потребление RAM (idle)** | < 100 МБ |
| **Потребление RAM (скан)** | < 500 МБ |
| **Размер named volume (кэш)** | до 1 ГБ |

---

## 8. Что входит в Фазу 1, а что нет

### Входит

- ✅ MCP-сервер в Docker с non-root
- ✅ Semgrep, Gitleaks, TruffleHog, Trivy fs
- ✅ Параллельный запуск сканеров
- ✅ Нормализация + fingerprint
- ✅ Три SQLite-базы
- ❌ Auto-fix (не реализовано — фикс генерирует AI-агент своей LLM; сервер не вызывает LLM, инвариант №3)
- ✅ Хуки `SessionStart`, `PreToolUse`, `PostToolUse`
- ✅ Офлайн-режим
- ✅ Конфигурация через `config.yaml`

### Не входит (Фаза 2+)

- ⏳ Master-сервер и синхронизация — **этап 2 Фазы 2**, проектируется по
  [ADR-0004](adr/ADR-0004-master-server-sync.md),
  модель жизненного цикла — [ADR-0006](adr/ADR-0006-unified-finding-lifecycle-model.md);
  **MS-2 выполнен** (2026-10-31): пакет `appsecgate-master/` — события,
  агрегат, аудит, unit-тесты (см. `docs/open-tasks.md`).
  **MS-3 выполнен** (2026-10-31): edge `appsecgate-mcp sync` — экспорт
  локальных БД в события, outbox `~/.appsecgate/sync/outbox.ndjson`,
  идемпотентный push (urllib); MCP-сервер сети не получает (инвариант №2).
  **MS-4 выполнен** (2026-10-31): FastAPI master API — идемпотентный приём,
  проектная Bearer-аутентификация, findings/suppressions/config/audit и healthz.
  **MS-5 выполнен** (2026-10-31): sync также скачивает CI/global suppressions
  и master policy в data-dir; MCP применяет их локально без сети.
  **MS-6 выполнен** (2026-10-31): `appsecgate ci` всегда тянет «показанное»
  с master (`GET /v1/findings`), snapshot-канал удалён, fail-closed exit 2.
  **MS-7 выполнен** (2026-10-31): Docker Compose master + edge, Dockerfile
  master, документация развёртывания (`docs/deploy-master.md`).
  **MS-8 выполнен** (2026-11-28): закрыт через
  [ADR-0024](adr/ADR-0024-edge-sarif-export.md) — SARIF 2.1.0 экспорт с edge
  (`appsecgate-mcp export` + `ci --sarif-output`), без master-эндпоинта;
  live-синхронизации с ASOC нет, SARIF-артефакт и есть deliverable.
- ✅ CI-контур и двойные gates — реализован по
  [ADR-0003](adr/ADR-0003-ci-unresolved-local-delivery.md) (CI-1…CI-7)
- ❌ Сканирование образов (container image scanning)
- ✅ RBAC на master (Фаза 3) — реализован по
  [ADR-0025](adr/ADR-0025-master-rbac-and-approval-workflows.md)
  (RBAC-1…RBAC-7, см. §8.2)
- ✅ BI (Фаза 4) — реализован по
  [ADR-0026](adr/ADR-0026-bi-dataset-grafana-and-mcp-skills.md)
  (BI-1…BI-5, см. §8.2); собственный Web UI не строится
- ✅ Экспорт в ASOC (MS-8) — SARIF-артефакт по ADR-0024

## 8.2. Фактическое состояние master-контура (2026-11-29)

Реализовано сверх исходного плана Фазы 1–2:

- **Master**: FastAPI REST (события/находки/suppressions/config/audit/approvals)
  + read-only MCP ([ADR-0013](adr/ADR-0013-master-mcp-interface.md):
  `describe_schema`, `query_findings_db` — SELECT-only по whitelist-видам;
  whitelist/валидация SQL ещё дорабатываются). Хранилище: SQLite WAL
  (default) или PostgreSQL 16 с RLS и API-key auth
  ([ADR-0012](adr/ADR-0012-master-database-and-auth.md), DB-1…DB-9);
  parity SQLite↔PostgreSQL обеспечена application-layer enforcement
  (`AuthStore.can_access`) на SQLite.
- **RBAC и approvals** ([ADR-0025](adr/ADR-0025-master-rbac-and-approval-workflows.md)):
  ролевая модель с deny-by-default на REST и read-only MCP, user-bound ключи и
  membership, двухшаговая suppression-цепочка, first-class `RISK_ACCEPTED`
  (только из APPROVED risk_accept-запроса). Edge-гейт для `RISK_ACCEPTED`
  (mcp-server) задокументирован; edge-изменение отложено владельцем.
- **Agent-режимы**: единый CLI `serve`/`sync`/`ci`/`agent`
  ([ADR-0014](adr/ADR-0014-multi-mode-mcp-image.md)); autonomous RO-agent с
  полным inventory и controller loop ([ADR-0015](adr/ADR-0015-autonomous-triage-and-master-knowledge.md));
  отдельный пакет `appsecgate-agent` — детерминированный server-agent report
  MVP без LLM (AG-5/AG-9).
- **Scan run observability** ([ADR-0011](adr/ADR-0011-scan-run-observability.md)):
  first-class `scan_runs` на edge и master, пассивные счётчики,
  advisory-сводки, pattern library.
- **SARIF**: импорт внешних отчётов (`appsecgate-mcp import --format sarif`,
  [ADR-0021](adr/ADR-0021-sarif-import.md)) и экспорт состояния/CI-результата
  (`appsecgate-mcp export --format sarif`, `ci --sarif-output`,
  [ADR-0024](adr/ADR-0024-edge-sarif-export.md)).
- **BI** ([ADR-0026](adr/ADR-0026-bi-dataset-grafana-and-mcp-skills.md)):
  версионируемый read-only SQL dataset (`bi.*` виды, PostgreSQL-only, роль
  `appsecgate_bi_reader`), два Grafana dashboard-as-code (AppSec Overview и
  Projects Overview), семь master-MCP skills. SQL-валидация на реальных данных
  corpus-100 (pg1) выполнена 2026-11-29; Grafana UI screenshots — waived
  владельцем для 0.2.0 (2026-11-29), post-0.2.0 follow-up; заявляется только
  SQL-level валидация.
- **Приоритет конфигурации**: `default < project < master < env`
  (центральная policy — `~/.appsecgate-mcp/master-policies/<project_id>.json`,
  см. §3.5).

---

## 8.1. Лицензионная модель

Проект распространяется под MIT, но используемые сканеры и правила имеют разные лицензии. Изоляция и выбор правил определяют, что можно поставлять в образе.

### Компоненты и лицензии

| Компонент | Лицензия | Как используется |
|-----------|----------|------------------|
| AppSecGate MCP (код) | MIT | Собственный код, Python-пакет |
| Semgrep (движок) | LGPL-2.1 | Вызывается как отдельный процесс через `subprocess` |
| Правила `opengrep-community` | MIT / LGPL-3.0 | Вендорятся в `rules/` вместе с текстами лицензий |
| Правила `jetbrains/**` | Commons Clause | **Исключены** из bundle |
| Gitleaks | MIT | Отдельный бинарник, конфиг `rules/gitleaks/` |
| TruffleHog | AGPL-3.0 | Только внешний бинарник, исходники не вендорятся |
| Trivy | Apache-2.0 | Отдельный бинарник; Trivy DB засеивается при сборке |

### Правила изоляции

1. **Процессная изоляция.** Все сканеры запускаются через `subprocess` без shell. Код AppSecGate не линкуется с AGPL-компонентами и не импортирует их, поэтому copyleft не распространяется на MIT-код. Юридическая оценка изоляции — открытый вопрос (см. §8.1 ниже).
2. **Без вендоринга AGPL-кода.** TruffleHog ставится из официального релиза; в репозиторий и образ попадает только бинарник и конфиг `detectors.yaml`.
3. **Правила — атомарный bundle.** Каждый набор правил сопровождается файлом лицензии и записью в `rules/manifest.yaml` (`license`, `redistribution`, `source`).
4. **Режим распространения** задаётся `rules.distribution_mode`:
   - `mit` — бандлы с `redistribution: restricted` блокируются `LicenseGuard`; сборка предупреждает или падает;
   - `commercial` — допускаются все бандлы, при этом соблюдаются условия их лицензий.
5. **Атрибуция.** Сводка лицензий — `rules/THIRD_PARTY_NOTICES.md`. При изменении состава bundle файл обновляется вместе с `manifest.yaml`.
6. **Отпечаток правил.** `ruleset_hash` учитывает `distribution_mode` и лицензии активных бандлов, поэтому смена режима инвалидирует кэш результатов.
7. **Пользовательская загрузка.** Host-only `appsecgate-mcp rules` скачивает pinned внешние наборы в user overlay после `--accept-licenses`. Внешние правила не входят в репозиторий и образ. Профиль языков фильтрует файлы один раз при установке; revisions, archive hashes и дубликаты сохраняются в `rules/.external-rules.json`. Для restricted-бандлов пользователь явно задаёт `distribution_mode=commercial` и отвечает за условия лицензий. MCP serve/scan остаётся offline.

### Данные Trivy

Trivy DB не входит в git-репозиторий. Она скачивается на этапе сборки образа (`trivy --download-db-only`) и сохраняется как проверенный по SHA-256 сжатый архив в `/opt/appsecgate/trivy-db-seed` вместо распакованного seed-слоя. При первом запуске entrypoint под `flock` распаковывает архив во временный каталог на том же filesystem и атомарно публикует DB в `TRIVY_CACHE_DIR`; warm start использует marker версии архива и не распаковывает её повторно. Повреждённый архив даёт fail-soft warning без публикации partial cache; runtime-сеть не используется. Java DB включается build-arg `WITH_JAVA_DB=true` и входит в тот же архив. Это снимает вопрос лицензирования данных с кода проекта.

---

## 9. Открытые вопросы для проработки

1. ~~**Fingerprint**: нужен отдельный спайк. Текущий подход (нормализованный сниппет) может давать ложные схлопывания. Нужно протестировать на реальных данных.~~ Решено в [ADR-0001](adr/ADR-0001-fingerprint-and-semantic-dedup.md).
2. **TruffleHog vs Gitleaks**: запускать оба или каскадом? Оба — медленнее, но полнее. Каскад (TruffleHog только если Gitleaks не нашёл) — быстрее, но может пропустить. ~~Решение: оба, но TruffleHog только на diff, не на весь проект.~~ **Факт (Фаза 1):** по умолчанию для secrets включён только gitleaks (`config/default.yaml`, `scanners.secrets.tool`), TruffleHog — доступный, но не включённый в реестр по умолчанию адаптер; выбор инструмента задаётся конфигом, а не каскадом.
3. **Semgrep baseline**: использовать `--baseline` или собственную фильтрацию? ~~Baseline проще, но требует доступ к git history. Собственная фильтрация — универсальнее.~~ **Решение (Фаза 1):** собственная фильтрация через fingerprint ([ADR-0001](adr/ADR-0001-fingerprint-and-semantic-dedup.md)) — `scan_diff` передаёт сканерам только изменённые файлы, сопоставление между сканами идёт по `logical_id`, baseline не используется.
5. ~~**Синхронизация `shown_findings.db` с master**: как разрешать конфликты,
   если один и тот же fingerprint показан на разных машинах?~~ Решено
   в [ADR-0006](adr/ADR-0006-unified-finding-lifecycle-model.md) §3.4
   (единый fold: матрица §2.1 + правила 1–6), реализовано в пакете
   `appsecgate-master/` (этап MS-2, `docs/open-tasks.md`).

---

## 10. Итог

Архитектура локального MCP-сервера AppSecGate — это **пять слоёв** (MCP → Orchestration → Scanner Adapters → Normalization → Storage), работающих в **непривилегированном Docker-контейнере** с **read-only bind-mount** проекта. Ключевые инженерные решения:

1. **Параллельный запуск сканеров** — для соблюдения SLA `< 5 сек`.
2. **Fingerprint** — для сопоставления находок между локальным и CI-сканом.
3. **`shown_findings.db`** — журнал показанного, основа для `block_on_unresolved_local`.
4. **Отказ от `docker.sock` и сканирования образов** — ради безопасности и простоты.
5. **Офлайн-первый** — работает без master-сервера, что важно для Фазы 1.

Эта архитектура даёт **безопасный, быстрый и автономный** инструмент, который решает главную задачу Фазы 1: доказать ценность локального скана на своём проекте.

---

> Документ будет обновляться по мере прототипирования. Ключевые открытые вопросы (fingerprint, TruffleHog, LLM) требуют отдельных спайков до начала реализации.