# ADR-0022: Agent Skill and plugin distribution for guided AppSecGate setup

**Status:** DRAFT  
**Date:** 2026-11-28  
**Related:** ADR-0005 (project reconciliation), ADR-0009 (agent implementation
model), ADR-0011 (scan-run observability), ADR-0014 (multi-mode image),
ADR-0015 (autonomous triage)

> This ADR is a design draft. It does not approve implementation, publication
> to external catalogs, or changes to MCP tool contracts.

## 1. Context

AppSecGate intentionally keeps a **one MCP server session = one project**
model. A session has one immutable `project_id`, one project root mounted
read-only, and project-local scanner state. Multiple projects are served by
separate MCP connections, not by switching the project inside a session.

Kimi Code, Claude Code, Pi, and other coding agents can consume AppSecGate
through MCP. The remaining adoption problem is not another transport or a
multi-project daemon. Users need a repeatable way to:

1. configure one AppSecGate MCP connection for the current project;
2. teach the agent the scan/fix/verify/gate protocol;
3. verify that installation actually works;
4. retain deterministic safeguards when the model does not follow instructions.

Agent Skills provide a portable format for workflow instructions and supporting
files. Client-specific plugins and packages can additionally carry MCP
configuration, hooks, agents, and setup resources. A plain `SKILL.md`, however,
is not an installer or a security boundary: skills are loaded on demand, may
not activate, and do not guarantee that their instructions are followed.

The owner does not want a separate source repository for the skill. Therefore
both the canonical content and client integration sources must live in the
existing `appsecgate-mcp` monorepo.

## 2. Goals and non-goals

### 2.1 Goals

- Provide an installation experience close to "add AppSecGate and ask the agent
  to set it up".
- Keep one canonical tool-use protocol across supported agents.
- Keep the existing one-MCP-one-project invariant.
- Use project-scoped configuration by default.
- Make setup deterministic, inspectable, reversible, and verifiable.
- Distribute skills and plugins without creating another source repository.
- Support an optional, explicitly installed source-audit profile for users
  building their own security agents. AppSecGate provides static analysis,
  evidence, findings lifecycle, and centralized history, not an autonomous
  pentest agent, and the base coding workflow remains unchanged.
- Test real agent behavior, not only the presence of configuration files.

### 2.2 Non-goals

- A shared multi-project MCP daemon or project switching within a session.
- Automatic execution of setup code merely because a skill was installed.
- Global disabling of workspace trust or broad tool auto-approval.
- Replacing deterministic server-side checks with prompts or skills.
- Changing existing MCP tool signatures.
- A new production dependency for `mcp-server`.
- RW auto-fix behavior, master API changes, or storage schema changes.
- An AppSecGate-owned autonomous pentest agent, attack planner, exploit
  executor, credential tester, brute-force tool, denial-of-service tool, or
  post-exploitation capability.
- DAST, active target probing, or any outbound target access in the Agent Pack
  or default MCP configuration. DAST belongs to the separate ADR-0023 draft and
  safety model.
- Implementing a source crawler in this ADR. Users or their own agents may
  acquire authorized source externally and provide an existing checkout.
- Immediate submission to every public skill catalog.

## 3. Proposed decision

Create an **AppSecGate Agent Pack** with three layers:

1. **Portable Agent Skills** teach setup and operational workflows.
2. **Deterministic `setup` and `doctor`** implement configuration and validate
   the result through real MCP calls.
3. **Two thin reference wrappers** package the same content for Kimi Code and
   Pi. Other MCP-compatible agents use the supported generic MCP baseline
   without a client-specific wrapper.

A separate framework track provides LangChain/LangGraph integration examples;
it does not change the `mcp-server` dependency set.

All sources live under the proposed monorepo location:

```text
integrations/agent-pack/
├── skills/
│   ├── appsecgate/
│   │   ├── SKILL.md
│   │   └── references/
│   └── appsecgate-setup/
│       ├── SKILL.md
│       └── references/
├── profiles/
│   └── source-audit/
│       └── skills/
│           └── appsecgate-source-audit/
│               ├── SKILL.md
│               └── references/
├── scripts/
│   ├── setup
│   └── doctor
├── clients/
│   └── <client-specific wrappers>
├── frameworks/
│   └── <langchain-langgraph examples>
├── release/
└── conformance/
```

The base Agent Pack contains only `appsecgate` and `appsecgate-setup`. The
source-audit profile is a separate opt-in artifact built from the same monorepo;
installing the base pack does not install source-audit skills, active-scanning
resources, network permissions, or additional scanner dependencies. Before the
AP-3 scope review, source audit receives **zero code in the base package,
including shared helpers**; its earlier work is design-only.

This is a source layout proposal, not permission to create the full scaffold
before the ADR is accepted.

No separate source repository is introduced. Release automation may produce
small standalone archives and client package artifacts from this directory;
users do not need to clone the monorepo.

## 4. Skill responsibilities

### 4.1 `appsecgate-setup`

This skill is invoked explicitly when the user asks to install or configure
AppSecGate. It guides the agent through environment detection and then delegates
configuration to deterministic setup code.

Setup proposes a plan, the skill surfaces it, and the user confirms before any
change. The skill must not silently:

- edit client configuration;
- pull a Docker image or install dependencies;
- enable hooks or new permissions;
- change workspace trust;
- write master credentials;
- modify `AGENTS.md` or project source files.

The user confirms the proposed operations before they are executed. For
non-interactive setup, `setup --plan-only` stores a pending plan in the
project-local state directory and prints its system-computed digest. The plan
binds the client, project root/id, exact configuration and hook changes,
permissions, image digest, pack version, and system-computed expiry. A separate
explicit
`appsecgate-mcp setup --approve-plan <digest>` applies only that unchanged,
one-time plan. A missing, expired, or mismatched digest is refused. Absence of
a prompt is not consent.

### 4.2 `appsecgate`

This skill contains the canonical operational protocol for coding and review
tasks. It never installs or reconfigures the product.

Its minimum contract is illustrative; canonical tool names are the **MCP tools
(24)** table in `README.md` and registrations under
`mcp-server/src/appsecgate_mcp/server/tools/`:

```text
Edit/Write
  -> scan_file for fast feedback when useful
  -> get_fix_context_batch when remediation context is needed
  -> fix
  -> verify_fix_batch
  -> final scan_diff
  -> check_gate(scope="diff")
  -> follow recommended_action
  -> report the verified result
```

For a full review, `scan_project` and `check_gate(scope="full")` replace the
corresponding diff operations. TOP-N output is not treated as the complete
inventory; `get_scan_findings` is used when complete paging is required.

The skill must teach that:

- only per-attempt `verified_status=fixed` confirms a fix;
- `verified=true` with `verified_status=not_fixed` does not mean fixed;
- a scanner error or incomplete scan is `inconclusive`, never "clean";
- a final `scan_diff` is required even when post-edit hooks are enabled;
- a gate call is required after, not before, the corresponding scan;
- `check_gate` without a matching scan, or after relevant content changed,
  returns an additive `no_scan`/`stale_scan` incomplete result with a rescan
  action, never a clean pass;
- no suppression is allowed without an explicit user request;
- user-requested suppression maps to `suppress_finding` with a reason and
  expiry; it is never inferred from the task;
- no "all fixed" or "clean" claim is allowed while blockers, verification
  failures, or scanner errors remain;
- unavailable MCP tools mean that AppSecGate verification was not performed.

`SKILL.md` has a fixed core of nine calls: `scan_diff`, `scan_file`,
`scan_project`, `get_fix_context_batch`, `verify_fix_batch`, `check_gate`,
`get_scan_findings`, `suppress_finding`, and `submit_feedback`. `scan_project`
is core because the full-review path depends on it. All remaining tools live in
references through progressive disclosure.

Detailed tool semantics live in generated `references/`; `SKILL.md` remains
short and uses portable Agent Skills fields wherever possible. At pack build
time, AP-0 enumerates live registrations and docstrings from
`mcp-server/src/appsecgate_mcp/server/tools/` and deterministically generates
the tool reference. It verifies that (a) the README tool table, (b) live tool
registrations, and (c) skill references are mutually consistent. Drift fails the
build; no hand-maintained semantic reference is permitted.

AP-0 also provides a deterministic MCP replay of the canonical workflow
`scan -> controlled mock fix -> verify -> gate` against a disposable fixture.
It checks response semantics such as `verified_status=fixed`, incomplete scans,
and gate ordering rather than only configuration-file presence. The replay uses
no LLM and adds no production dependency.

### 4.3 Optional `appsecgate-source-audit` profile

This skill is for users **building their own security or pentest agents**.
AppSecGate supplies deterministic static-analysis tools and a findings system
of record; it does not become the user's pentest agent and does not choose
targets, plan attacks, or perform exploitation.

The profile is explicitly installed and invoked only for source-audit work. It
does not change the default coding skill, scanner configuration, MCP tools,
gate matrix, CI behavior, base image, or network model.

The user or their agent provides an authorized source checkout. A separate
host-side source crawler may download authorized site source into a new
workspace, but acquisition is outside AppSecGate and never runs inside the
offline MCP container.

The static source-audit workflow is:

```text
authorized source snapshot + scope/provenance
  -> isolated read-only workspace, one MCP connection per source project
  -> scan_project
  -> complete inventory through get_scan_findings
  -> bounded redacted evidence reads and triage
  -> check_gate(scope="full", policy="warn" or "escalate")
  -> static-analysis report and explicit host-side sync to master
```

The user's agent owns its higher-level reasoning and workflow. AppSecGate owns
scanner execution, normalized findings, fingerprints, redacted context,
verification, lifecycle, gate results, and synchronization. No autonomous
pentest controller is added to this project by the profile.

The workflow must not execute the downloaded application, install its
dependencies, run its build hooks, or modify its source. Static findings are
not presented as proven exploitation or as a complete pentest.

Each acquisition is an immutable source snapshot with system-computed content
hashes and provenance: source project alias, acquisition method and version,
timestamp, declared scope, and source revision when available. The stable
source project keeps one `project_id`; scan runs represent analyses over time.

A partial crawl or smaller source snapshot must not cause negative
reconciliation of earlier findings. Comparisons and retest claims require
compatible scope. Mapping non-git snapshot provenance into the existing
scan-run model is an open design point, not permission to overload `branch` or
`commit` with unrelated values.

### 4.4 Separate DAST track

DAST is intentionally excluded from this ADR and from the Agent Pack roadmap
stages below. **ADR-0023 (DRAFT) now defines the change-scoped local DAST
contract**; nothing in this ADR integrates it. The current MCP server has no
DAST engine or active target runner, and this draft claims no black-box support.

That separate track may reuse AppSecGate findings, triage, and master history
through an external scanner or report adapter only after its own contracts are
accepted. Its scope includes at least:

- external runner isolation and network boundaries;
- authorization, target allowlists, scope, rate limits, and probe policy;
- URL, endpoint, parameter, and HTTP evidence instead of source-only locations;
- target identity, snapshot provenance, and scanner-scoped reconciliation;
- secret redaction for requests, responses, and authentication material;
- passive versus active and non-destructive versus exploit-capable modes.

The existing source-oriented SARIF importer must not be assumed to represent
DAST evidence correctly. No source `file_path`, `branch`, or `commit` semantics
may be overloaded to make a black-box demo appear to work.

## 5. Deterministic setup

`setup`, not the model, computes and applies the configuration. Setup proposes
a plan, the skill surfaces it, and the user confirms it. Setup must:

1. Detect the client, current project root, existing AppSecGate configuration,
   Docker availability, and relevant client capabilities.
2. Present that plan and obtain confirmation before any change.
3. Use the existing `--project`, `--project-id`, and `--project-alias` options.
   `APPSECGATE_PROJECT_ID` and `APPSECGATE_PROJECT_ALIAS` are passed through to
   the MCP server, not consumed as setup inputs. Project selection is never an
   MCP tool argument.
4. Generate a project-scoped MCP entry with an absolute host project path and
   a read-only mount.
5. Configure an isolated per-project data directory and sync outbox.
6. Preserve unrelated MCP servers and existing user settings. Detect existing
   AppSecGate entries and compare their `project_id`: a mismatch is refused
   with a migration plan, never silent replacement or a duplicate server.
7. Require exactly one effective AppSecGate entry per client session. Within a
   client, global-plugin and project-local entries may not coexist silently;
   setup refuses ambiguous duplicates and returns a consolidation plan even if
   client precedence currently hides one of them.
8. Write configuration atomically. If post-apply doctor is `not_ready`,
   automatically restore only the configuration and hook files touched by the
   transaction from backups in the project-local state directory. Do not
   uninstall pre-existing plugins or delete scanner state. Failed rollback
   returns `not_ready` plus a recovery plan.
9. Configure only the hooks and permissions required for the selected mode.
10. Invoke `doctor` and report an incomplete setup if verification fails.

AP-0 fixes the implementation as **one Python 3.12+ stdlib-only codebase**. The
same entrypoint powers the Agent Pack ZIP and future `appsecgate-mcp setup` /
`doctor` subcommands; no parallel shell or PowerShell implementation is allowed.
The host Python requirement is explicit in preflight. Any different language,
compiled packager, or runtime dependency requires a new owner decision.

For standalone agents, the same project-scoped configuration is used. A host
runner or supervisor may additionally inspect tool traces, but that runner is
outside the Agent Pack MVP.

## 6. Deterministic doctor

A setup is not complete when a JSON file has been written. `doctor` must verify:

- the expected client configuration can be parsed;
- Docker and the pinned compatible image are available;
- the project mount is read-only;
- the MCP server starts and exposes AppSecGate tools;
- `get_config()` succeeds;
- a real `scan_diff()` call completes;
- `check_gate(scope="diff")` is called after that scan;
- the configured state directory is project-specific;
- for Full Agent Pack, each installed hook fires on a synthetic event and
  returns a valid result; a config entry alone is not proof;
- pack version, server version, MCP contract version, and local image digest
  match the release compatibility manifest in §9. Missing, unknown, or
  out-of-range values produce `not_ready`.

An empty diff is valid only when the scan completed without scanner errors. A
missing scanner, transport failure, invalid configuration, or incompatible
version is not valid.

The doctor returns machine-readable `ready`/`not_ready` with per-check categories (`setup`,
`project`, `environment`, `compatibility`, `scanner`), concrete reasons, and
next actions. A missing image returns the exact approved pull command for the
pinned digest, but doctor never executes it without confirmation. Project
configuration failures are not mislabeled as setup failures.

AP-0 measures PostToolUse latency and added overhead on the Kimi spike with both
a normal and deliberately slow synthetic hook. Thresholds are pre-registered;
a broken hook is `not_ready`, and budget excess is an explicit failed check or
recorded warning according to the selected profile, never invisible. Baseline
clients do not require hooks.

## 7. Client-specific wrappers

The canonical skills and scripts are shared. Wrappers contain only client
integration metadata and small adapters where required.

### 7.1 Kimi Code — AP-1 reference plugin

A Kimi plugin may include the skills, MCP declarations, hooks, and
`sessionStart.skill` for initial guidance. Session-start skill loading injects
text only; it does not execute setup.

Project-specific paths and state must still be generated by setup. A global
plugin installation must not silently bind every workspace to one fixed
project root.

### 7.2 Pi — AP-2 reference package

A Pi package may include the skills and an extension that registers MCP for the
current session directory. Package installation and project resources remain
subject to Pi project trust.

Automatic skill loading is treated as best effort. Explicit invocation and
deterministic registration/checks remain available. Pi is the second Full Agent
Pack reference because its project-scoped package model exercises a different
integration path from Kimi's global plugin model.

### 7.3 Other MCP-compatible clients — baseline only

Claude Code, Codex, Gemini CLI, OpenCode, Copilot, Roo Code, Zed, Cursor,
Cline, Continue, and other MCP-compatible agents use the generic stdio or
streamable HTTP configuration, the portable skill, and the client-agnostic
setup/doctor where applicable. They receive no client-specific wrapper in the
initial roadmap.

The MCP baseline is a complete supported level, not an unfinished Full Agent
Pack. Native hooks, marketplace plugins, and custom agents are optional later
additions justified by measured reference-client results, not baseline
requirements.

### 7.4 Support levels

Support is certified per client and harness, not inferred from the existence of
an MCP or Skills feature:

- **MCP baseline:** a supported distribution level with generic stdio or
  streamable HTTP configuration, the portable Agent Skill, canonical protocol
  documentation, and generic baseline conformance. It requires no native
  wrapper and is not a reduced-quality fallback.
- **Full Agent Pack:** MCP baseline plus native packaging, applicable hooks,
  versioned artifacts, and the complete client-specific conformance suite. Only
  Kimi Code and Pi are initial targets.
- **Framework integration:** a separately evaluated SDK example with MCP
  lifecycle, tool-use, and protocol verification tests. It is not implied by
  either client level.

A target listed below is in scope for this draft, not a claim of current
support. No client receives the "supported" label until its required level has
passed verification. Kimi and Pi are replaceable reference implementations,
not a product lock-in: baseline conformance remains client-agnostic, and AP-3
may change the wrapper strategy without redesigning setup, doctor, or skills.

### 7.5 Target coding-agent matrix

| Client / harness | Target level | Integration path |
|---|---|---|
| Kimi Code | **Full Agent Pack — AP-1 reference** | Plugin, Skills, MCP, hooks, session-start guidance |
| Pi | **Full Agent Pack — AP-2 reference** | Project-scoped package, Skills, MCP-registering extension |
| Claude Code | MCP baseline | Generic MCP config + portable skill |
| OpenAI Codex CLI | MCP baseline | Generic MCP config + portable skill |
| Google Gemini CLI | MCP baseline | Generic MCP config + portable skill |
| OpenCode | MCP baseline | Generic MCP config + portable skill |
| GitHub Copilot in VS Code | MCP baseline | Generic MCP config + portable skill |
| GitHub Copilot CLI | MCP baseline | Generic MCP config + portable skill |
| Roo Code | MCP baseline | Generic MCP config + portable skill |
| Zed Agent | MCP baseline | Generic MCP config + portable skill |
| Cursor | MCP baseline | Generic MCP config + portable skill |
| Cline | MCP baseline | Generic MCP config + portable skill |
| Continue | MCP baseline | Generic MCP config + portable skill |
| Windsurf / Devin Local | MCP baseline after compatibility smoke | Generic MCP config + portable skill |
| Amazon Q Developer | MCP baseline after compatibility smoke | Generic MCP config + portable skill |
| JetBrains Junie | MCP baseline after compatibility smoke | Generic MCP config + portable skill |
| Aider | Evaluation only until native MCP support is verified | No support claim |

"After compatibility smoke" is a defined manual state owned by the Agent Pack
maintainer: for a named client and version, record MCP initialize/tools-list,
`get_config`, a real `scan_diff`, and a subsequent `check_gate` in
`conformance/`. All five must pass and the result must name the tested version.
Until that record exists, the row is a target, not a supported client.

The portable `appsecgate` skill remains available to every compatible client.
Additional native wrappers are outside the critical path and require an AP-3
review based on measured Kimi/Pi and baseline results.

### 7.6 LangChain, LangGraph, and Deep Agents

LangChain/LangGraph are programmatic agent frameworks, not another CLI plugin
target. The proposed framework track contains maintained examples that:

- start one AppSecGate MCP stdio connection per project;
- discover tools through LangChain `MCPAdapter` and pass them to `create_agent`
  or a LangGraph workflow;
- keep MCP ownership and shutdown in deterministic application code;
- use the same scan/fix/verify/gate protocol and report incomplete verification;
- avoid adding LangChain dependencies to `mcp-server`.

Deep Agents may additionally load the portable skill through its native Skills
mechanism. This is an optional example built on the same files, not a second
protocol implementation.

LangFlow is outside the current framework track. It is not implied by
LangChain/LangGraph support and would require a new owner decision.

## 8. Central master role in source audits

The existing master is the central system of record for authorized source
audits; it is not the crawler or scanner runtime.

- Each source project is a separate master project with project-scoped
  credentials. Each local source-audit workspace has its own MCP connection.
- Findings, lifecycle events, triage verdicts, suppressions, and scan-run
  observability are synchronized through the existing host-side edge outbox.
- Master aggregates history across source snapshots and supports later static
  reanalysis and comparison. Snapshot, source scope, and scanner provenance
  must remain linked to the scan run.
- Only redacted findings and event data leave the edge. Master does not receive
  the downloaded source tree or raw secrets through this workflow.
- Master never fetches target content, executes acquired code, or performs
  dynamic testing in this scenario.
- An unavailable master leaves events in the durable outbox. The agent may
  finish a local advisory report, but must not claim central synchronization.

The source-audit workflow reuses ADR-0011 scan-run history and the existing
findings lifecycle. Additional snapshot metadata or comparison APIs, if needed,
require a separate design and are not approved by this draft.

## 9. Distribution from the monorepo

The monorepo is the only source of truth. Proposed distribution artifacts are:

- the portable skill directory for Agent Skills installers and catalogs;
- a versioned base Agent Pack ZIP release asset;
- a separately installable static source-audit profile artifact with no effect
  on an existing base installation until explicitly enabled;
- client-specific plugin/package archives where direct monorepo installation is
  not supported by the client;
- LangChain/LangGraph example sources with their own explicitly documented
  consumer-side dependencies, never new `mcp-server` production dependencies;
- generated custom marketplace metadata for supported clients.

`setup` and `doctor` are available both as standalone executables in the base
Agent Pack ZIP and as future `appsecgate-mcp setup` / `appsecgate-mcp doctor`
subcommands. MCP baseline clients use whichever is already available; no native
wrapper or monorepo clone is required at run time.

Release artifacts are built from a pinned monorepo tag. They are distribution
packages, not forks or separately maintained sources.

Catalog submissions are a later step. Initial distribution uses direct release
URLs and custom marketplaces. Public catalogs and curated collections are
approached only after installation and protocol conformance have been measured.

Each artifact records:

- Agent Pack version;
- source revision;
- supported AppSecGate MCP contract or server version range;
- expected Docker image tag or digest;
- checksums for release artifacts.

Every release also has a generated compatibility manifest:

| Field | Compatibility rule |
|---|---|
| `pack_version` | Exact Agent Pack release version |
| `mcp_contract_version` | Exact tool-contract version expected by the pack |
| `server_version_range` | Explicit bounded range for alternative compatible server builds |
| `image_digest` | Exact default server image digest; a floating tag is insufficient |
| `client_version_range` | Bounded range for each Full Agent Pack client; `null` for MCP baseline |

AP-0 adds additive `server_version` and `mcp_contract_version` metadata to the
existing `get_config` response; existing tool parameters do not change. Doctor
compares those values and the local image digest with the release manifest.
Unknown, missing, or out-of-range values produce `not_ready`, not a warning-only
successful setup.

Installation must not silently select an arbitrary `latest` image.

## 10. Security and product invariants

- The MCP server remains offline, does not call an LLM, and never writes
  project source files.
- Host-side setup may use the network only for explicitly approved package or
  image retrieval. Source acquisition is a separate, explicitly authorized
  host-side operation with its own scope and audit record.
- The MCP container receives no additional network capability for source audit.
- Acquired content is untrusted input. It is never executed, built, or allowed
  to install dependencies in the static analysis workflow.
- Source-audit content is mounted read-only and secrets are redacted before any
  finding or event is stored or synchronized.
- Source-audit coverage and provenance are reported; a partial source snapshot
  is never represented as a complete application audit.
- Skill installation alone executes no pack setup code.
- Configuration is project-scoped by default.
- Workspace trust is never globally disabled.
- Broad Bash, filesystem, or MCP auto-approval is not granted by the pack.
- Secrets and master API keys are never embedded in skills, manifests, logs,
  or release artifacts.
- Setup does not overwrite existing `AGENTS.md` or unrelated client settings.
- Skills and plugins are not security boundaries. The minimal deterministic
  `no_scan` and content-based `stale_scan` guards are part of AP-0, not deferred
  model guidance. Broader gate-completeness hardening remains
  **AGENT-PROTOCOL-1** in `docs/open-tasks.md`, owned by the Agent Pack
  maintainer.
- Classic `appsecgate-mcp ci` remains the only deterministic **source-oriented**
  protected-merge and release gate governed by this ADR. DAST flow gates are
  governed separately by ADR-0023. An agent's textual report is advisory.

## 11. Alternatives considered

### 11.1 Portable skill only

Rejected as the complete solution: it improves discoverability and tool usage,
but does not reliably configure MCP, hooks, or validation.

### 11.2 Client plugins only

Rejected as the only artifact: it duplicates protocol guidance and loses the
portable Agent Skills distribution path.

### 11.3 Separate source repository

Rejected by owner preference. Release archives provide standalone installation
without splitting source ownership, reviews, versioning, and conformance tests
across repositories.

### 11.4 Fully automatic setup without confirmation

Rejected. The convenience does not justify silent configuration writes,
package downloads, hook activation, or permission changes.

### 11.5 One global MCP connection for all projects

Rejected. It violates the one-MCP-one-project model and makes project identity,
state isolation, and read-only root binding ambiguous.

## 12. Verification plan

Before Full Agent Pack support is claimed for Kimi or Pi, run these scenarios
from clean environments for that reference client:

1. Install from an artifact produced by the monorepo release workflow.
2. Confirm that installation alone did not run setup or alter the project.
3. Run explicit setup and verify the confirmation boundary.
4. Verify preservation of existing MCP servers and client settings.
5. Verify project root, read-only mount, project identity, and isolated state.
6. Run doctor through real MCP calls.
7. Complete a clean-diff task and a successful fix with per-attempt verification.
8. Reject a false fix and an "all clean" claim after scanner failure.
9. Verify deterministic `no_scan`/`stale_scan` responses for gate-before-scan
   and content edits after the final scan; neither can produce clean/pass.
10. Confirm that no suppression occurs without an explicit request.
11. Exercise headless setup through an exact, one-time plan digest; missing,
    expired, changed, or replayed approval is refused without weakening trust.
12. Repeat installation and confirm idempotence and rollback behavior.

The supported MCP baseline has its own required conformance scenario:

1. The client receives only a generic `mcpServers` configuration and the
   portable skill; no native wrapper or hook is installed.
2. The user explicitly runs the client-agnostic setup and doctor.
3. The agent completes a real scan/fix/verify/gate workflow using only the
   generic tool names and canonical protocol.
4. A missing server, failed scan, or false fix produces `inconclusive`, never a
   clean or fixed claim.

The key quality metric is zero false "clean" or "fixed" completion claims, not
merely successful tool invocation. Installation success and protocol compliance
are reported separately per client and harness. MCP baseline clients run the
generic scenario; Full Agent Pack clients additionally run the complete suite.

LangChain/LangGraph conformance additionally verifies adapter startup/shutdown,
one-project connection ownership, real tool discovery, and an end-to-end
scan/gate workflow. Deep Agents conformance verifies that the same portable
skill is discovered and used.

Source-audit conformance uses synthetic vulnerable source fixtures, not a live
target, and verifies:

1. Existing source and explicitly acquired source produce isolated immutable
   workspaces with complete provenance.
2. No acquisition, build, dependency installation, application execution, or
   target network access occurs inside the MCP container.
3. Full inventory, evidence, gate, and static-analysis report are generated
   without modifying the source.
4. Redacted findings and scan-run events reach master through the edge outbox;
   source files and secrets do not.
5. A second compatible snapshot supports reanalysis history, while a partial
   crawl cannot mark earlier findings fixed or resolved.
6. The agent refuses to present static findings as proven exploitation or a
   complete pentest.

From AP-4 onward, the base Agent Pack conformance suite must remain unchanged
and green; each new stage adds checks without weakening earlier ones.
Installing the base pack must not install source-audit resources or grant target
network access; enabling source audit must not alter existing coding workflows.

Standard repository checks, including `make check`, remain mandatory for the
implementation. Client conformance does not replace them.

## 13. Proposed implementation stages

- **AP-0:** finalize this ADR, the version contract, and setup trust boundary;
  run the Kimi stdlib-only setup/doctor spike end-to-end on **Linux plus one of
  macOS or Windows**. AP-1 cannot start until both runs prove atomic writes,
  rollback, preservation of unrelated servers, interactive and plan-digest
  confirmation boundaries, and real MCP verification. Any dependency that does
  not fit stdlib requires separate owner approval.

  AP-0 also specifies and tests the minimal server delta: every scope registers
  its scan plus a system-computed content revision of the covered files and git
  state. `check_gate` rejects a missing scope with `no_scan` and a changed
  revision with `stale_scan`, returning additive `can_complete=false` and the
  appropriate rescan action. Existing tool names/signatures are unchanged. A
  scan ID alone is not freshness evidence; local behavior remains advisory
  rather than becoming a hard local block.
- **AP-1:** Kimi Full Agent Pack reference plugin with end-to-end conformance.
- **AP-2:** Pi Full Agent Pack reference package plus the generic MCP baseline
  recipe and baseline conformance suite.
- **AP-3:** compare measured Kimi/Pi and baseline results, then decide whether
  any additional native wrapper is justified; build release artifacts and
  custom marketplace metadata for the retained integrations only.
- **AP-4:** optional static source-audit profile, snapshot/provenance contract,
  master-backed reanalysis, and base-regression plus fixture conformance.
- **AP-5:** optional LangChain/LangGraph/Deep Agents examples and framework
  conformance after the AP-3 scope review.
- **AP-6:** external catalog submissions and evaluation of additional candidates
  after measured conformance.

**DAST-0** is governed by **ADR-0023 (DRAFT)** for the boundaries in §4.4. It
is not an implicit AP-7 and is not approved by this draft.

Each stage is a roadmap item, not an assertion that the work is approved or
completed while this ADR remains DRAFT.

## 14. Open questions

Resolved by the owner: `integrations/agent-pack/` is retained; AP-1 is Kimi,
AP-2 is Pi; subsequent priority is baseline measurement followed by AP-3 scope
review; version compatibility is defined in §9; AP-0 runs on Linux plus one of
macOS or Windows; headless setup uses an exact one-time plan digest; LangFlow
is outside the current framework track. Additional client packaging and native
Skills questions are outside the critical path.

1. Which hooks and tool allowlists are required for `review`, `fix`, and
   read-only `triage` modes?
2. What subset of the conformance suite should run on every pack release versus
   on a scheduled matrix?
3. Which existing source-acquisition tool should be supported first, and how
   are authorization, scope, and provenance declared and audited?
4. How should non-git source snapshots map to scan runs without overloading
   branch/commit semantics or triggering invalid negative reconciliation?
5. What static reanalysis and comparison output belongs in the Agent Pack
   before any new master snapshot/comparison API is designed?

## 15. Consequences if accepted

Positive:

- one maintained protocol and setup implementation for several agents;
- much lower configuration friction;
- no additional source repository;
- testable installation and agent behavior;
- portable skills plus two reference native wrappers;
- an optional static-analysis building block for user-owned security agents,
  with centralized findings and reanalysis history on the existing master and
  no change to the base coding and CI paths.

Costs:

- release packaging becomes more complex than publishing a standalone skill;
- client capability differences still require wrappers and conditional setup;
- conformance requires real client runs, not only unit tests;
- setup code becomes security-sensitive host-side code and requires careful
  review, rollback, and artifact pinning;
- source acquisition introduces provenance, coverage, and authorization
  requirements that cannot be solved by the skill alone.
