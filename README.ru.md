# AppSecGate MCP

[![Release](https://img.shields.io/github/v/release/moondoom/appsecgate-mcp?label=release)](https://github.com/moondoom/appsecgate-mcp/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/moondoom/appsecgate-mcp)](https://hub.docker.com/r/moondoom/appsecgate-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Локальный security-сканер для AI-агентов.**

AI-агенты поставляют код быстрее, чем security успевает его проверить. AppSecGate —
MCP-сервер, который сканирует файлы, diff и целые проекты **прямо внутри Claude
Code, Cursor, Cline или Continue** — офлайн, без отправки вашего кода куда-либо.
Находки нормализуются, дедуплицируются по fingerprint, отслеживаются между
сканами и возвращаются агенту как контекст для исправления.

> Security не должно тормозить разработку. Оно должно быть незаметным для
> разработчика и прозрачным для специалиста по безопасности.

**Читайте:** [«Вызываем паранойю у ИИ-агентов: заменит ли MCP AppSec?» (Хабр)](https://habr.com/ru/articles/1099840/)

## Когда использовать / Когда НЕ использовать

**Используйте, если:**

- вы разрабатываете с AI-агентом и хотите сканировать каждый diff до его принятия;
- вам нужно отслеживание находок между сканами с дедупликацией по fingerprint, а не гора отчётов;
- важна работа офлайн: никаких сетевых вызовов, код не покидает машину, а сам сервер не вызывает LLM;
- агент должен получать контекст для исправления находки (`get_fix_context`) и позже проверять исправление (`verify_fix`).

**НЕ используйте, если:**

- вам нужен масштабный GUI-триаж с собственным Web UI — его нет; на стороне
  master есть REST API, read-only MCP, RBAC с approval-воркфлоу и
  Grafana-дашборды поверх документированного SQL-датасета;
- вам нужна live-синхронизация с ASOC — интеграция с ASOC это SARIF 2.1.0
  файловый артефакт (экспорт из CI или one-shot локально); live-синхронизации нет.

**Статус:** релиз 0.2.0 **не опубликован**. B9 (размер scanner-образа) и B10
(multi-project autonomous agent, ADR-0027) прошли финальную валидацию
2026-11-30; открыт только B8 (registry digest + publish). Список —
[docs/open-tasks.md](docs/open-tasks.md) («Release blockers 0.2.0»). Предыдущий
RC-scope пройден на чисто пересобранном образе
(`moondoom/appsecgate-mcp:0.2.0`, ID `610ce5ccd352…`, master `ca657646cfdb`):
1001 тест зелёный, Agent Pack 84 зелёные, 2× doctor 15/15, gate smoke
T-01/T-04/T-07 PASS. Agent Pack (ADR-0022) прошёл live-конформанс на Linux:
Kimi CLI 2.8.1 и **Pi >=1.0.0,<2.0.0** (evidence:
[docs/reports/release-0.2.0-rc-2026-11-29.md](docs/reports/release-0.2.0-rc-2026-11-29.md)).
Конформанс на второй ОС, Grafana UI acceptance и blind review 59 model-FP
**пропущены владельцем для 0.2.0 (2026-11-29)** — не пройдены: поддержка
остаётся Linux-only, валидация Grafana — только SQL-level, model recall не
измерен (follow-ups post-0.2.0). DAST (ADR-0023) — только roadmap-драфт.
Multi-project режим автономного агента
([ADR-0027](docs/adr/ADR-0027-multi-project-autonomous-agent.md)) реализован
и проверен по реальному streamable HTTP, включая agent container без Docker.
Что вошло и что отменено:
[docs/history/CHANGELOG.md](docs/history/CHANGELOG.md).

## Demo

<!-- Demo GIF (установка + сканирование Juice Shop): docs/assets/demo.gif — ещё не записан. -->

## Быстрая установка

Сервер работает в Docker-контейнере. Проект монтируется **только для чтения**
(`:ro`), у контейнера **нет сетевого доступа** (`--network=none`), а сканирование
никогда не пишет в дерево исходников.

```bash
docker pull moondoom/appsecgate-mcp:0.2.0
```

### Kimi Code и Pi: управляемая установка Agent Pack

Установите переносимые skills (выберите своего агента):

```bash
npx skills add https://github.com/moondoom/appsecgate-mcp \
  --skill appsecgate --skill appsecgate-setup --agent kimi-code-cli --yes
# Для Pi используйте: --agent pi
```

Затем напишите агенту: **«Установи AppSecGate для текущего проекта»**. Setup-skill
даёт точный URL релиза Agent Pack 0.2.0-rc2, после подтверждения устанавливает его в
пользовательский кэш, проверяет SHA-256 и запускает подтверждённые setup и doctor.
Для Pi он также предоставляет шаг нативной установки `pi install`. Сами skills не
устанавливают ни MCP server, ни Pi extension. Подробнее —
в [руководстве Agent Pack](integrations/agent-pack/README.md#skills-first-guided-installation).

### Claude Code

Добавьте в `<project>/.mcp.json`:

```json
{
  "mcpServers": {
    "appsecgate": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", ".:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ]
    }
  }
}
```

Или зарегистрируйте напрямую:

```bash
claude mcp add appsecgate -- docker run --rm -i --network=none --read-only \
  --tmpfs=/tmp:size=100M,mode=1777 --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -v .:/workspace:ro \
  -v appsecgate-cache:/home/appsecgate/.cache \
  -v appsecgate-data:/home/appsecgate/.appsecgate-mcp \
  moondoom/appsecgate-mcp:0.2.0 --transport stdio --project /workspace
```

### Cursor

Добавьте в `<project>/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "appsecgate": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", ".:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ]
    }
  }
}
```

### Cline

Cline (v4.x) читает MCP-серверы из общего файла настроек
`~/.cline/data/settings/cline_mcp_settings.json`. Добавьте сервер `appsecgate`:

```json
{
  "mcpServers": {
    "appsecgate": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", "/absolute/path/to/your/project:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ],
      "cwd": "/absolute/path/to/your/project",
      "env": {},
      "disabled": false,
      "timeout": 600
    }
  }
}
```

Для общей пользовательской конфигурации укажите **абсолютный** путь к проекту
в `-v` и `cwd`; относительный путь `.:/workspace:ro` работает только в
проектном `.mcp.json`.

### Continue

Добавьте в `<project>/.continue/mcpServers/appsecgate.yaml`:

```yaml
name: appsecgate
version: 0.2.0
schema: v1
mcpServers:
  - name: appsecgate
    type: stdio
    command: docker
    args:
      - run
      - --rm
      - -i
      - --network=none
      - --read-only
      - --tmpfs=/tmp:size=100M,mode=1777
      - --cap-drop=ALL
      - --security-opt=no-new-privileges:true
      - -v
      - .:/workspace:ro
      - -v
      - appsecgate-cache:/home/appsecgate/.cache
      - -v
      - appsecgate-data:/home/appsecgate/.appsecgate-mcp
      - moondoom/appsecgate-mcp:0.2.0
      - --transport
      - stdio
      - --project
      - /workspace
    connectionTimeout: 600000
    requestOptions:
      timeout: 600000
```

**Проверка установки:** перезапустите клиент и выполните `scan_file` для любого
файла; инструменты появятся с префиксом `mcp__appsecgate__`. Полная инструкция,
краевые случаи и диагностика: [docs/deploy-agents.md](docs/deploy-agents.md).

## Режим агента

В исходном дереве уже есть read-only agent runner. Он выполняет полный цикл
триажа: `scan_project`/`scan_diff` → сбор контекста для исправления → вердикты,
объяснения и предложения патчей от LLM → `check_gate` → отчёт → опциональная
синхронизация с master. Он не изменяет проект и не применяет патчи.

LLM работает вне MCP-сервера и настраивается через OpenAI-compatible endpoint;
инвариант «ноль LLM-вызовов на сервере» сохраняется.

```bash
appsecgate-mcp agent \
  --mode=ro --scan=full --policy=warn --output-format=markdown \
  --project . \
  --llm-url http://<llm-host>/v1 --llm-model <model>
```

Бенчмарки моделей и агрегированные результаты на 100 репозиториях:
[отчёт TP-0001](experiments/tp-0001/REPORT.md).

## Multi-project HTTP режим (ADR-0027)

Для автономного агента без доступа к Docker оператор может опубликовать один
streamable-HTTP MCP для набора разрешённых каталогов:

```bash
APPSECGATE_MCP_AUTH_TOKEN=<token> appsecgate-mcp serve \
  --transport streamable-http --host 127.0.0.1 --port 8000 \
  --multi-project --project-registry /state/projects.json \
  --allowed-root /srv/projects \
  --project app-a=/srv/projects/app-a --project app-b=/srv/projects/app-b
```

Агент вызывает `list_projects` и передаёт точный `project_id` в каждый
project-bound вызов. Он может явно вызывать `register_project`,
`update_project` и `detach_project` внутри allowed roots. Операционная
изоляция внутри allowlist — ответственность доверенного агента, а не
per-project авторизация сервера. Для взаимно недоверенных агентов нужны
отдельные single-project endpoints. Non-loopback listener требует bearer auth
и TLS reverse proxy.

DNS rebinding protection (проверка Host-заголовка в MCP SDK) остаётся включённой
на HTTP-транспортах. По умолчанию принимаются только loopback-значения Host,
поэтому listener, доступный через hostname Docker-сети или reverse proxy,
отвечает `421 Misdirected Request`. Внешний hostname нужно разрешить явно —
loopback-значения по умолчанию всегда сохраняются, защита не отключается:

```bash
APPSECGATE_MCP_AUTH_TOKEN=<token> appsecgate-mcp serve \
  --transport streamable-http --host 0.0.0.0 --port 8000 \
  --multi-project --project-registry /state/projects.json \
  --allowed-root /srv/projects \
  --project app-a=/srv/projects/app-a \
  --allowed-host appsecgate-mcp:8000
```

`--allowed-host` повторяемый, принимает `host:port` или `host:*`; эквивалент —
переменная окружения `APPSECGATE_ALLOWED_HOSTS` со списком через запятую.

Single-project поведение и 24 базовых инструмента не изменились. Multi-project
режим добавляет 4 management tools (всего 28): `list_projects`,
`register_project`, `update_project`, `detach_project`.

## MCP-инструменты (24)

| Инструмент | Что делает |
|------------|------------|
| `scan_file` | Сканирует один файл и возвращает нормализованные находки. |
| `scan_diff` | Сканирует staged + unstaged + untracked изменения в текущем git-репозитории. |
| `scan_project` | Сканирует весь проект — отчёт сверки: counts + TOP-10 + requires_confirmation. Без аргументов в single-project; точный `project_id` обязателен в multi-project. |
| `get_scan_findings` | Возвращает детерминированную страницу находок последнего скана, включая хэш полного inventory. |
| `read_project_file` | Читает ограниченный, отредактированный диапазон строк файла внутри проекта. |
| `check_gate` | Оценивает последнее сканирование по advisory policy и возвращает GateSummary с рекомендуемым действием. |
| `get_fix_context` | Возвращает ContextPack для находки: находка + фрагмент кода + документация правила. |
| `get_fix_context_batch` | Возвращает ContextPack для нескольких находок, до 20. |
| `verify_fix` | Проверяет одну находку: повторно сканирует файл и сопоставляет по logical_id. |
| `verify_fix_batch` | Проверяет до 20 находок; каждый файл сканируется один раз. |
| `query_findings_db` | Выполняет только SELECT по публичным представлениям v_findings, v_summary, v_projects. |
| `export_snapshot` | Экспортирует снимок находок в ndjson (parquet — Фаза 2). |
| `get_config` | Возвращает активную объединённую конфигурацию сессии. |
| `update_config` | Выполняет deep-merge изменений в `.appsecgate-mcp/config.yaml` и перезагружает сессию. |
| `submit_feedback` | Отправляет обратную связь по находке: FALSE_POSITIVE / CONFIRMED / WONT_FIX. |
| `get_scan_history` | Возвращает журнал показанных находок (shown_findings.db) с попытками верификации. |
| `emit_scan_started` | Начинает scan run и возвращает его id (ADR-0011); branch и commit определяются на сервере. |
| `emit_scan_completed` | Завершает scan run с детерминированным вердиктом репозитория из gate-матрицы; вердикт от агента игнорируется с предупреждением. |
| `get_project_counters` | Возвращает детерминированные пассивные счётчики проекта (языки, оценка LOC, lock-файлы, CI и security-конфиги). |
| `get_pattern_library` | Возвращает локальный кэш библиотеки security-паттернов после последней синхронизации с master. |
| `submit_triage_summary` | Сохраняет advisory LLM-сводку триажа для scan run; не влияет на детерминированный вердикт. |
| `submit_project_summary` | Сохраняет advisory LLM-описание проекта для scan run (побеждает последняя запись). |
| `submit_assessment` | Сохраняет advisory-оценки security-паттернов для scan run, по одной на паттерн. |
| `suppress_finding` | Создаёт или удаляет локальное подавление (`action: suppress\|unsuppress`; не влияет на CI gate в Фазе 1). |

## Сканеры (Фаза 1)

| Категория | Сканеры | Примечания |
|-----------|---------|------------|
| SAST | Semgrep | Встроенные офлайн-правила (Rules Bundle), доступ к реестру не нужен |
| Секреты | Gitleaks, TruffleHog | Значения редактируются до сохранения |
| SCA | Trivy | База уязвимостей добавляется при сборке образа |

Каждый сканер запускается отдельным subprocess без shell. В следующих фазах:
Bandit, ESLint (SAST); OSV-Scanner, Dependency-Track (SCA); Checkov, KICS (IaC);
OWASP ZAP (DAST).

## Модель безопасности

- **Проект только для чтения.** Проект монтируется `:ro`; сервер никогда не пишет в исходники.
- **Офлайн по умолчанию.** `network_mode: none` — никаких исходящих сетевых вызовов.
- **Ноль LLM-вызовов.** Исправление генерирует модель вашего агента; сервер передаёт только контекстные данные, не промпты.
- **Редакция секретов до сохранения.** При записи, а не при чтении.
- **Усиленный контейнер.** Non-root UID 1000, read-only rootfs, `cap-drop=ALL`, `no-new-privileges`.

## Конфигурация

Настройки проекта хранятся в `.appsecgate-mcp/config.yaml` и объединяются
(deep-merge) поверх defaults из образа (`/etc/appsecgate/default.yaml`):

```yaml
version: 1
stack:
  languages: [python, typescript]
  frameworks: [fastapi, react]

scanners:
  sast:
    enabled: true
    tool: semgrep
    rulesets: []          # правила Semgrep берутся из локального Rules Bundle
  secrets:
    enabled: true
    tool: gitleaks
  sca:
    enabled: true
    tool: trivy
    severity_threshold: HIGH

gates:
  local:
    warn_on: [CRITICAL, HIGH, MEDIUM]
    block_on: []            # локально никогда не блокируем
  ci:
    block_on: [CRITICAL, HIGH]
    warn_on: [MEDIUM]
    block_on_unresolved_local: true   # «увидели и не исправили» (Фаза 2)
    diff_base_ref: origin/main        # база для `appsecgate ci`
```

### Опционально: пользовательская загрузка правил Semgrep

В образ входят только правила, которые AppSecGate вправе распространять.
Дополнительные правила пользователь скачивает сам в data-dir — не в проект,
образ или встроенный bundle:

```bash
appsecgate-mcp rules list
appsecgate-mcp rules install \
  --source semgrep --source trailofbits --profile agent300 --accept-licenses
```

Вместо профиля можно явно указать `--languages python,javascript,go`.
Профиль `agent300` оставляет Python, JavaScript, TypeScript, Go, Java, Ruby,
PHP и конфигурационные/IaC-правила, исключая остальные языки и тестовые
фикстуры. Сеть использует только эта host-команда; MCP остаётся офлайн.
Пересборка образа не нужна.

Установите `APPSECGATE_RULES_DISTRIBUTION_MODE=commercial` для MCP-контейнера
и смонтируйте `~/.appsecgate-mcp` хоста в `/home/appsecgate/.appsecgate-mcp`.
Для named volume `appsecgate-data` выполните install в отдельном контейнере
с сетью и тем же volume. Режим `commercial` означает ответственность
пользователя за выбранные лицензии, а не коммерческую лицензию AppSecGate.
Официальные правила Semgrep разрешены для внутреннего использования и не
должны распространяться.

Ревизии, хэши, состав и дубликаты записаны в `rules/.external-rules.json`.
Удаление: `appsecgate-mcp rules remove --source semgrep`. Смена набора меняет
результаты сканирования и `ruleset_hash`.

### Опционально: экспорт находок в SARIF (DefectDojo / ASOC)

Текущее состояние находок можно экспортировать в артефакт **SARIF 2.1.0**
(ADR-0024) для любой платформы, принимающей SARIF, — DefectDojo,
коммерческих ASOC или собственных внутренних систем. Экспорт работает
только на stdlib, офлайн и никогда не пишет в проект: артефакт должен
лежать **вне** дерева проекта.

В CI добавьте `--sarif-output` к существующей команде `ci` — артефакт
пишется после скана на обоих исходах gate (pass и block); если артефакт
невозможно записать, CI падает fail-closed с exit 2:

```bash
appsecgate-mcp ci --project . --sarif-output artifacts/appsecgate.sarif
```

Локально one-shot команда экспортирует уже известное состояние из локальных
БД **без сканирования** (без scanner-процессов, сети и LLM):

```bash
appsecgate-mcp export --format sarif --project . --output appsecgate.sarif
```

Docker-вариант (проект остаётся `:ro`, артефакт — на отдельном writable
маунте):

```bash
docker run --rm --network none \
  -v /path/to/project:/workspace:ro \
  -v appsecgate-data:/data \
  -v /path/to/output:/out \
  moondoom/appsecgate-mcp:0.2.0 \
  export --format sarif --project /workspace --output /out/appsecgate.sarif
```

Открытые находки (`SHOWN`, `REOPENED`, `POTENTIALLY_FIXED`) и suppression
со scope `local` экспортируются по умолчанию; `FIXED`, `WONT_FIX` и
активные suppression `ci`/`global` зеркалируют CI-гейт и исключаются, если
не передан `--include=suppressed,fixed,wont_fix` (тогда они выгружаются с
`level: none` для аудиторских потребителей). Загрузка артефакта в ASOC —
задача вашего CI-шага: AppSecGate не ходит в сеть.

### Опционально: централизованный CI и синхронизация с master

Локальное MCP-сканирование остаётся офлайн и warn-only. Для общих находок,
синхронизации policy и блокирующих проверок в CI используется отдельная схема
master + edge, описанная в [docs/deploy-master.md](docs/deploy-master.md).

## Сборка из исходников

```bash
make setup          # создание uv-окружения
make check          # линтер (ruff) + тесты (pytest)
make docker-build   # сборка moondoom/appsecgate-mcp:0.2.0
```

## Документация

- [Развёртывание для AI-агентов](docs/deploy-agents.md) — все четыре клиента, проверка, диагностика
- [Развёртывание master + edge](docs/deploy-master.md) — master-сервер, синхронизация, CI gate
- [Архитектура](docs/architecture.md)
- [План E2E-тестирования](docs/e2e-test-plan.md)
- [E2E-отчёт](docs/reports/e2e-report-2026-10-30.md)
- [План Stage 2 TP-0001](docs/test-plans/TP-0001-ci-agent-local-llm.md)
- [Отчёт Stage 2 TP-0001](experiments/tp-0001/REPORT.md) — бенчмарки моделей и агрегированные находки
- [Синтез R100-05](experiments/tp-0001/R100-05-synthesis.md) — закрытие исследовательской дуги corpus-100 (corpus-300 отменён владельцем)
- [Программа тестирования 0.2.0](docs/test-plans/release-0.2.0.md)
- [Changelog](docs/history/CHANGELOG.md)
- [Видение продукта](docs/product-vision.md)
- [Открытые задачи](docs/open-tasks.md)
- [Статья на Хабре](https://habr.com/ru/articles/1099840/) — «Вызываем паранойю у ИИ-агентов: заменит ли MCP AppSec?»

## Лицензия

MIT — см. [LICENSE](LICENSE). Встроенные правила сканеров принадлежат третьим
сторонам (см. [third-party notices](mcp-server/rules/THIRD_PARTY_NOTICES.md)).

Английская версия: [README.md](README.md).
