# ADR-0023: Change-scoped grey-box DAST and flow lifecycle

**Status:** DRAFT
**Date:** 2026-11-28
**Track:** DAST-0
**Related:** ADR-0004 (master and host-side delivery), ADR-0005 (reconciliation),
ADR-0006 (finding lifecycle), ADR-0011 (scan-run observability),
ADR-0021 (source-oriented SARIF import), ADR-0022 §4.4 (separate DAST track)

> This design draft does not approve implementation, new dependencies, image
> publication, MCP contract changes, or testing against real targets. It
> replaces the earlier ZAP-first, separate-assessment-control-plane candidate.

## 1. Context

The primary user is a developer verifying a **change**, not an operator running
a pentest engagement. The useful question is: "did this diff create a reachable,
observable vulnerability in the application I am editing, and will the CI gate
have the evidence it needs?" A URL-first scanner and a broad application crawl
do not answer that question by themselves.

The main workflow is therefore:

```text
local stack + source diff
  -> change-to-endpoint correlation
  -> targeted Nuclei checks and deterministic marker exercise
  -> debugger-assisted grey-box flow evidence
  -> local preflight and a complete local rehearsal
  -> host-side CI gate over local and CI flow state
```

The coding MCP keeps one immutable project, a read-only source mount, no
network, and no LLM calls. DAST adds optional tools to that existing MCP path,
but target traffic and debugging are performed by a deterministic host-owned
orchestrator and isolated workers. There is no target URL in the main API and
no default remote-target, assessment, or pentest control plane.

ADR-0022 starts this separate DAST track. AppSecGate supplies change
correlation, controlled checks, flow evidence, lifecycle, and gate decisions.
It is not an autonomous pentest agent and does not select targets, plan
attacks, generate exploit chains, brute-force credentials, perform denial of
service, or conduct post-exploitation.

The existing source `Finding`, `shown_findings.db`, and ADR-0021 SARIF importer
cannot faithfully represent endpoint requests, responses, sink observations,
or flow coverage. Nuclei's SARIF output does not change that limitation. DAST
requires native JSONL normalization and a separate `shown_flows.db`; master
synchronization requires a later additive DAST event contract.

## 2. Goals and non-goals

### 2.1 Goals

- Verify changed behavior in a developer-owned local stack, then rehearse the
  CI gate over a complete known endpoint inventory.
- Make targeted Nuclei checks and deterministic marker evidence useful without
  default discovery or broad active scanning.
- Keep debugger access host-owned and invisible to the agent except through
  sanitized orchestrator results.
- Preserve first-class `FlowHit` evidence alongside scanner `Finding` records.
- Distinguish confirmed, transformed, not-found, and inconclusive outcomes;
  never turn missing evidence into a clean result.
- Give CI the same shown-flow state while applying environment- and
  origin-specific gate rules.
- Preserve base coding behavior and use only synthetic/local fixtures in tests.

### 2.2 Non-goals

- An engagement-oriented `target_url`, `start_run`, `validate_run`, or
  `cancel_run` API in the main coding workflow.
- A default supervisor, egress gateway, remote targeted sweep, production
  scanner, assessment service, or pentest MCP integration.
- Default crawling, attack-surface discovery, subdomain enumeration, port
  scanning, or arbitrary active/fuzz/exploit execution.
- Full taint propagation, an IAST track, or treating a sink hit as a confirmed
  vulnerability.
- A second source repository, a multi-project MCP session, a shadow delivery
  format, or DAST rows disguised as source findings.
- Automatic DAST/master synchronization before an additive endpoint event
  contract exists.
- Broad tool auto-approval, global trust changes, source writes, container
  socket mounts, or LLM calls from the server.

## 3. Recommended candidate

Integrate an **optional local DAST facade with the existing coding MCP**. A
thin offline adapter delegates to a deterministic host-owned local
orchestrator through local IPC. The orchestrator starts or attaches to a
pre-approved local stack, derives the application origin from that stack, runs
one isolated Nuclei worker per task, and is the only component allowed to
connect to the application's debug interface.

The default engine is **Nuclei for single-shot and targeted checks**. ZAP is
not part of the default architecture. There is no default crawler. If a later
coverage measurement justifies one, Katana or another crawler is a separate
optional acquisition capability that produces an **endpoint inventory**, not a
source tree and not DAST findings by itself.

Local execution is primary and needs no supervisor or egress gateway for
localhost. A per-run internal network/namespace restricts workers to the local
application HTTP listener and gives only the orchestrator a route to the debug
listener. CI is a host-side runner that reads the same `shown_flows.db` and the
existing `shown_findings.db`, with different rules for source findings and
flows.

`dev` and `prod` are **profiles**, not execution modes. A `dev` profile may
enable debugger-rich instrumentation in a local stack; a `prod` profile may be
read-only and production-like in CI. Neither profile names a remote
environment or grants production target access.

This remains a recommended candidate while the ADR is DRAFT.

## 4. Main API and change workflow

The candidate names below describe a new optional contract; they do not rename
or alter existing MCP tools.

### 4.1 `verify_change(paths)`

1. Validate project-relative paths against the session's source diff.
2. Resolve a host-owned change-to-endpoint mapping and endpoint inventory
   snapshot. Do not crawl to discover new endpoints.
3. Run explicitly selected, reviewed Nuclei templates against only affected
   endpoint IDs, plus marker exercises where a compatible flow profile exists.
4. Return correlated `Finding` and `FlowHit` results, coverage, and any
   inconclusive items.
5. Include `full_scan_age` and `new_endpoints_since_full_scan` as advisory
   signals. Neither blocks the developer locally.
6. Record local-diff shown flow state with `origin=local_diff` and
   `environment=local`.

An unmapped changed path is reported as uncovered, not silently treated as
having no dynamic risk. A local preflight result may be called
`local_preflight_passed` only when required local evidence is complete. It
**must not** be presented as `ci_will_pass`: environment, inventory, runtime
configuration, instrumentation, templates, and evidence freshness may differ.

### 4.2 `start_app_debug(profile)`

Start or attach to the pre-approved local stack using a host-owned profile.
Return an opaque application run ID, health/coverage status, and supported
instrumentation capabilities. Do not return a debug host, port, token, protocol
endpoint, command line, or arbitrary debugger operation.

The source checkout remains read-only. The orchestrator uses a prebuilt image,
generated runtime copy, or user-approved stack configuration outside the source
mount. It never accepts an agent-provided build hook, startup command, debugger
expression, breakpoint location, or sink pattern.

### 4.3 `exercise_endpoint(...)`

Select an endpoint ID, a reviewed request/template profile, and a marker
profile. The orchestrator derives scheme, service, port, and base path from the
local stack. The agent cannot provide an authority, arbitrary URL, raw template,
payload file, or new sink definition.

The operation returns a flow ID and sanitized execution state. Marker values,
request correlation, timestamps, and evidence IDs are system-computed.

### 4.4 `run_full_local_scan(profile)`

Run the same reviewed checks over every endpoint in a frozen local inventory,
within a hard deadline and request budget. This is the local rehearsal of the
CI gate, not a broader discovery scan. Write SHOWN flow records to
`shown_flows.db` with `origin=local_full` and `environment=local`.

The response reports covered, uncovered, confirmed, transformed, not-found,
and inconclusive counts. Deadline, crash, instrumentation loss, or budget
exhaustion makes affected endpoints partial/inconclusive. Zero findings in a
partial run is not clean.

### 4.5 `get_flow_result(...)` and import

`get_flow_result(...)` returns a `FlowHit`, its linked scanner findings,
redacted evidence references, origin, environment, and coverage status.

A host-side import command may ingest a supported Nuclei JSONL report after
validating that every endpoint belongs to the same local inventory and run
provenance. It does not use ADR-0021 and cannot manufacture local marker
evidence. Imported-only evidence is identified separately and cannot confirm a
debugger-observed flow.

## 5. Proposed monorepo layout

```text
appsecgate-dast/
├── src/appsecgate_dast/
│   ├── contracts/             # endpoint, Finding, FlowHit, run, CI schemas
│   ├── mcp_bridge/            # optional offline facade for coding MCP
│   ├── orchestrator/          # host-owned local stack and debug access
│   ├── inventory/             # endpoint snapshots and change correlation
│   ├── nuclei/                # fixed argv generation and JSONL adapter
│   ├── markers/               # markers, transforms, sink observations
│   ├── evidence/              # bounded parsing and redaction
│   ├── storage/               # shown_flows.db and run coverage
│   └── ci/                    # host-side CI reader and flow gate
├── images/
│   ├── nuclei-worker/
│   └── nuclei-template-validator/
├── tests/
└── conformance/
```

This is a proposed source home, not permission to create scaffolding. All
sources remain in this monorepo; worker images, template bundles, and
conformance archives may be separate release artifacts built from one pinned
revision.

The default `mcp-server` dependency set, source tools, storage schema, and
image remain unchanged when local DAST is not enabled. Any implementation must
preserve that opt-in boundary and obtain explicit approval for new production
dependencies.

## 6. Local process and network topology

```text
AI agent
  | MCP
  v
existing coding MCP (offline, no LLM, source read-only)
  | optional local IPC, opaque IDs only
  v
host-owned local orchestrator
  |                         \
  | app HTTP                 \ debug protocol, orchestrator only
  v                           v
local application in per-run network/namespace
  ^
  | HTTP listener only
isolated Nuclei worker

host CI runner -> shown_findings.db + shown_flows.db (read-only)
```

There is no gateway in this local design. The per-run network has no external
route and is not connected to master, the coding MCP, other projects, or other
runs. Network/namespace policy allows the worker to reach only the derived app
HTTP listener. The debug listener is on a separate interface or policy domain
reachable only by the orchestrator. Neither listener is published to the host,
agent, browser, or MCP client.

No container receives `docker.sock` or an equivalent control API. The host
orchestrator is an explicitly installed/run component with narrowly defined
local-stack operations. Workers run non-root with read-only root filesystems,
dropped capabilities, `no-new-privileges`, seccomp, resource limits, temporary
run storage, and hard deadlines. Templates are read-only and each scanner is a
separate process/container.

## 7. Scope, network, and execution policy

### 7.1 Derived local scope

A host-owned binding contains `project_id`, local stack identity, allowed
service/listener pairs, endpoint inventory version, approved request/template
profiles, marker/sink registry version, and budget policy. The orchestrator
checks this binding on every operation. The main API cannot express a remote
origin, CIDR, wildcard domain, alternate stack, or arbitrary port.

Defense in depth is:

1. project/session and host binding validation;
2. endpoint-ID and changed-path membership checks;
3. generated Nuclei arguments and offline template validation;
4. a per-run network with no external route and listener-level policy;
5. fixed request limits, hard deadlines, and complete coverage accounting.

Prompt instructions are not a security boundary. A discovered link, template,
OpenAPI operation, response, or source comment cannot expand scope.

### 7.2 Redirect, DNS, and IP handling

Nuclei redirects are disabled with `-dr` in the initial profiles. A future
same-application redirect capability must revalidate every hop against the
derived service, listener, and route and must not forward credentials or marker
material across listeners.

Only per-run service aliases and the orchestrator's local resolver are used.
No public resolver, system-resolver fallback, `scan-all-ips`, arbitrary IP
literal, or template-selected authority is allowed. The orchestrator records
the expected local container address/listener, and network policy prevents the
worker from reaching other addresses. Local private addressing is expected;
this is not permission to reach host, metadata, master, or other project
networks. Ambiguous DNS/IP changes fail the exercise as inconclusive.

The optional remote assessment contour, if ever proposed, must separately
design public/private IP allowlists, DNS rebinding defenses, connected-peer
checks, redirects, and an egress gateway. Those concerns are not silently
mapped onto the local API.

### 7.3 Fixed Nuclei limits and forbidden expansion

Every Nuclei invocation in every profile:

- forbids `-as` / `-automatic-scan`;
- includes `-ni` / `-no-interactsh`;
- uses fixed conservative `-rl 5`, `-c 2`, and `-timeout 5` safety ceilings;
- uses `-duc`, `-dr`, `-pt http`, and an explicit reviewed template ID list;
- disables cloud/upload/AI/update features and does not enable code, headless,
  file, JavaScript, workflow, arbitrary fuzz/DAST-server, local-file,
  environment-variable, or self-contained capabilities.

The values above are initial candidate ceilings to validate in DAST-1, not
tunable agent arguments. The orchestrator also enforces a wall-clock deadline
and total request/response limits because CLI flags do not bound the whole
run. Templates and profiles cannot raise the fixed ceilings.

`dev` and `prod` select inventory, instrumentation, evidence, and application
configuration; they do not select a different target-authorization mode.

### 7.4 Capability classes

| Capability | Behavior | Default |
|---|---|---|
| Import/passive | Parse local traffic or Nuclei JSONL; no new requests | Allowed offline |
| Single-shot targeted | One reviewed HTTP template against derived local endpoints | Primary |
| Marker flow | Deterministic request plus debug observation for a specific flow | Primary after DAST-1 |
| Full local rehearsal | The same reviewed checks over frozen known inventory | DAST-2.5 |
| Exploit-capable/intrusive | Brute force, DoS, arbitrary fuzz, exploit chains, post-exploitation | Unsupported |

An active template's tag or signature does not prove non-destructiveness.
Unknown or unclassified templates fail closed. State-changing methods and
forms require an explicit reviewed local-fixture profile.

## 8. Nuclei selection, validation, and licensing

### 8.1 Why Nuclei is the default

The [Nuclei running documentation](https://docs.projectdiscovery.io/opensource/nuclei/running)
provides explicit template selection, JSONL, redirect controls, fixed
rate/concurrency/timeout flags, unsigned-template rejection, and switches for
higher-risk capabilities. That fits deterministic single-shot regression checks
without requiring a crawler or stateful scanning service.

Nuclei is not a proof engine by itself. A template match becomes a scanner
`Finding`; reachability and value propagation require separate marker evidence.
A missing template match is not a fix and does not reconcile a `FlowHit`.

The adapter consumes native JSONL with bounded parsing and schema/version
checks. Unsupported or malformed records are counted as incomplete. Raw
requests/responses are redacted before persistent storage.

### 8.2 Offline template validator

`images/nuclei-template-validator/` validates a pinned bundle before a worker
can use it. It checks:

- exact template IDs and content digests against an approved allowlist;
- signature verification status and `-dut` enforcement;
- HTTP-only protocol and approved methods/requests;
- absence of workflows, remote template URLs, absolute alternative authorities,
  interactsh/OAST, code/headless/file/JavaScript, local-file/environment access,
  and unapproved helper references;
- hashes of all referenced payload/helper files, not only the signed template;
- reviewed capability classification and synthetic-fixture results.

[Template signing](https://docs.projectdiscovery.io/templates/reference/template-signing)
is optional for protocols other than `code`, and payload file references are
not included in the template digest. Signing establishes origin/integrity, not
safety or scope. Therefore signature checks supplement, but never replace,
content review and helper hashing.

The worker rejects any argv or config containing `-as` and verifies that `-ni`
is actually present. Generated configuration cannot be overridden by user-level
Nuclei config discovery.

### 8.3 Candidate pins and verified license facts

The reference pins for DAST-1 design and fixture review are:

| Component | Candidate tag | License verified at that tag |
|---|---|---|
| Nuclei | [`v3.11.1`](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1) | [MIT](https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.11.1/LICENSE.md) |
| nuclei-templates | [`v10.5.3`](https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.5.3) | [MIT](https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/v10.5.3/LICENSE.md) |
| Katana, optional acquisition evaluation only | [`v1.8.0`](https://github.com/projectdiscovery/katana/releases/tag/v1.8.0) | [MIT](https://raw.githubusercontent.com/projectdiscovery/katana/v1.8.0/LICENSE.md) |

This closes the top-level license question for these candidate pins: all three
`LICENSE.md` files are MIT, not AGPL. It is not a claim about transitive
dependencies or future tags.

Every release must preserve the relevant copyright and permission notices,
ship third-party notices and an SBOM for worker/validator images, record
scanner/template/helper provenance, and rerun license review on every version
or template-bundle change. Katana notices are required only if that optional
component is released. No upstream source is imported into AppSecGate Python
code; scanner execution remains process/container isolated.

## 9. Debugger-assisted grey-box evidence

Debugging is **RCE by design**. A JVM debug interface or equivalent must be
treated as code execution authority over the application. It is enabled only
in a disposable local run and is never published to the agent/MCP. Only the
deterministic host orchestrator connects to it inside the per-run network.
The agent receives sanitized orchestrator results, not a debug client.

Sink patterns, breakpoint configuration, allowed classes/methods, value capture
rules, and propagators are versioned host-owned allowlists. Expanding them
requires explicit human approval and a new registry digest. The agent cannot
submit expressions, breakpoints, methods, scripts, or capture rules.

This is not called IAST and does not create a separate IAST track. The design
observes selected points and values for specific requests; it does not provide
full taint propagation. A sink reached without the expected marker is not a
confirmed vulnerability, and an uninstrumented sink is invisible.

Instrumentation failure, an unsupported runtime, debugger disconnect, timeout,
or excessive overhead produces inconclusive evidence for affected flows. It
never degrades to black-box "clean".

## 10. Marker confirmation and `FlowHit`

### 10.1 Deterministic markers

For each exercise the system creates a unique marker and binds it to the
project, change, endpoint, request, run, and marker profile. The marker is
inserted only at the profile's approved input location. The debugger captures
the value at approved observation points.

- Exact marker presence at the expected sink confirms that specific flow.
- A documented, registered transform confirms the flow only when the observed
  value equals the transform's deterministic output for that marker.
- Generic string similarity, sink reachability alone, or heuristic taint is not
  confirmation.
- Unknown transforms require reviewed propagators; they are inconclusive until
  then.

Markers prove a particular request/flow under a particular runtime profile.
They do not prove exploitability of every payload or coverage of unknown sinks.

### 10.2 First-class record

`FlowHit` is stored alongside, not inside, a scanner `Finding`. Minimum fields
are:

- `flow_id`, `endpoint_id`, change/run correlation, and linked finding IDs;
- `sink_location` as a project-relative code location when known;
- `stack_trace_hash` computed from normalized captured frames;
- `origin = local_full | local_diff | ci`;
- `environment = local | ci`;
- `status = confirmed | transformed | not_found | inconclusive`;
- marker/transform/sink registry versions, redacted evidence references,
  instrumentation health, and coverage/completion metadata.

`origin` and `environment` are mandatory. The system computes all IDs, hashes,
and timestamps. Raw stacks, values, credentials, and application data are not
returned merely because a stack hash is available.

Status semantics are:

| Status | Required evidence |
|---|---|
| `confirmed` | Exact expected marker observed at the approved sink for this request |
| `transformed` | Observed value matches a registered deterministic marker transform |
| `not_found` | Valid completed re-exercise, healthy instrumentation and controls, expected observation coverage, and negative marker result |
| `inconclusive` | Partial/unknown evidence, including sink reached without marker, unknown transform, lost debug, timeout, or incomplete exercise |

A sink reached without the marker is always `inconclusive`, never clean. A new
`not_found` with no prior positive is an absence observation, not a fix.
`FIXED` requires a prior confirmed/transformed flow followed by a valid
`not_found` re-exercise of the same compatible identity and coverage.

## 11. Endpoint identity, evidence, and reconciliation

An endpoint inventory entry contains a stable endpoint ID, method, route
template, parameter schema, source mapping, local service/listener binding,
and inventory version. Query values, marker values, response status, and stack
text are excluded from endpoint identity. Numeric/UUID segments are not
automatically assumed dynamic. Unknown routes remain literal and restrict
reconciliation.

Scanner finding identity includes scanner namespace, template ID/digest,
endpoint identity, and parameter locator. Flow identity additionally includes
sink/marker semantics and runtime compatibility. Nuclei and marker evidence
may link through correlation IDs but do not collapse into one record.

Evidence includes redacted request/response metadata, template and inventory
versions, local stack/profile digests, instrumentation health, timestamps, and
coverage. Secret redaction occurs before `shown_flows.db`, logs, MCP responses,
or any future outbox write. URL credentials, cookies, auth headers, sensitive
query/form/JSON fields, client certificates, raw application values, and
secret-bearing stack data are redacted. Hashes of raw low-entropy secrets are
not stored.

Reconciliation is scanner- and coverage-scoped:

- a different template, marker registry, local stack, environment, or endpoint
  inventory cannot silently resolve prior evidence;
- absence of a Nuclei match cannot fix a marker-confirmed flow;
- a full scan can reconcile only endpoints for which all required checks and
  observation coverage completed;
- partial, unauthenticated, timed-out, instrumentation-lost, or budget-limited
  coverage performs positive merges only;
- a fixed transition requires the valid re-exercise defined in §10.2.

## 12. Separate shown-flow state and lifecycle

`shown_findings.db` remains the source-finding journal. DAST never writes fake
file findings into it. `shown_flows.db` is a separate store for `FlowHit`,
linked endpoint evidence, full-scan coverage, retests, and shown events because
flow lifecycle depends on environment, instrumentation, and valid re-exercise.

`verify_change` records local-diff shown evidence. `run_full_local_scan`
records local-full SHOWN evidence and its inventory/coverage snapshot. The CI
runner reads both stores but does not apply source-file reconciliation rules
to flows.

For DAST-2.5, a co-located host CI runner may read the same `shown_flows.db`
read-only. This preserves the existing concept that locally shown unresolved
state reaches CI without inventing a parallel JSON shadow channel. Distributed
CI cannot claim access to local-full evidence until the additive DAST delivery
contract in DAST-5 exists. DAST data is not smuggled through existing source
snapshots or master events.

Local flow reporting remains advisory. CI may block according to the matrix
below. Every gate decision records the store snapshot, origins, environments,
coverage, and policy version used.

## 13. CI gate matrix and environment mismatch

The gate folds compatible evidence by flow identity, preferring a newer valid
re-exercise over an older positive only when identity and coverage match.
`transformed` is confirmed-class for gating. Ambiguous, stale, conflicting, or
unversioned evidence fails closed according to `block_on_inconclusive`; it is
never silently passed.

| Evidence origin/status | CI behavior |
|---|---|
| `local_full confirmed` or `transformed`, still confirmed in CI | **Block**, `block_on_unresolved_local` |
| Prior local-full positive followed by valid `not_found` re-exercise | **Fixed/pass** for that flow |
| `local_diff confirmed` or `transformed` unresolved at CI | **Block**, `block_on_unresolved_local` |
| `ci confirmed` or `transformed` with no local evidence | **Warn** with explicit new-in-CI record |
| Valid CI `not_found` after a compatible prior positive | **Fixed/pass** for that flow |
| Any `inconclusive` | `block_on_inconclusive` or an explicit recorded warn; never silent pass |
| Missing/ambiguous origin, environment, or coverage | Treat as inconclusive and fail closed |

A local-full positive remains unresolved until valid re-exercise, even if a
later scan merely omits it. A CI positive can block through unresolved local
evidence, while CI-only positives warn by default so environment differences
are visible rather than mislabeled as developer-shown state.

`full_scan_age` and `new_endpoints_since_full_scan` are advisory in local
responses and do not locally block. CI may adopt a separately approved
freshness policy; without one, stale or incomplete evidence is reported rather
than presented as a guaranteed CI preview.

A `prod` profile is not proof that local and CI behavior match. Differences in
configuration, dependencies, routes, auth, instrumentation, and templates are
first-class output. `local_preflight_passed` never implies `ci_will_pass`.

## 14. Full-scan coverage and profiles

A full run freezes endpoint inventory, template bundle, marker/sink registry,
application profile, and deadline before starting. Each endpoint receives a
coverage outcome. An endpoint not reached before the deadline is inconclusive
for uncovered checks and cannot be negative-reconciled.

A valid full-local pass means all required local checks completed with no
unresolved positive under local policy. It does not mean every unknown sink or
undiscovered route is safe. New endpoints since the last full inventory are
explicitly counted.

The hypothesis that debug-rich `dev-local` can provide more useful evidence
than read-only `prod` CI is not asserted as fact. DAST experiments must compare
coverage, true/false outcomes, overhead, and gate compatibility. If richer
local evidence creates systematic false confidence, profiles must share a
smaller verified capability set rather than hiding the mismatch.

## 15. Secrets and application safety

Local profiles reference host-owned authentication aliases, never credential
values. Only the required worker or local application receives short-lived
test credentials through a restricted temporary channel. Secrets never enter
MCP arguments, source/config files, image layers, command lines, logs,
`shown_flows.db`, CI annotations, or master.

Authentication health is part of coverage. Lost authentication invalidates
negative results for affected endpoints. Local fixtures use disposable test
accounts. Redirects and template variables cannot forward credentials to
another listener.

Marker profiles and templates are initially limited to non-destructive local
fixture requests. No automatic form filling, credential testing, arbitrary
state-changing requests, or production data access is enabled.

## 16. Master boundary and optional future contours

There is no automatic DAST/master synchronization in DAST-1 through DAST-3.
Source `Finding`, `shown_findings`, public views, and ADR-0021 cannot carry the
required endpoint/flow evidence. DAST-5 first requires an additive versioned
DAST event and query contract, then host-side redacted outbox delivery.
`shown_flows.db` remains separate even after that contract exists.

Master never receives target access, debug access, application credentials,
raw reports, or the ability to start local/remote runs. It may become a
findings/history system only after the additive contract is accepted.

A CI/production `targeted_sweep` or an assessment/pentest control plane is
outside this API and rollout. It needs a separate ADR for target URLs,
authorization attestation, remote allowlists, DNS/IP/redirect enforcement,
supervision, egress mediation, and exploit-capable policy. The names
`start_run`, `validate_run`, and `cancel_run` belong there, not here.

Existing pentest MCP servers are not integrated as the control plane. Their
Nuclei invocation or report formats may be used as references only. The product
value here is change correlation, marker evidence, lifecycle, and gate behavior.

## 17. Rollout

- **DAST-0:** review this design, fixture threat model, endpoint/FlowHit
  contracts, candidate pins, and experiment protocols. No implementation.
- **DAST-1:** Nuclei single-shot JSONL adapter and template validator; JVM
  marker/reference fixture; marker false-negative and debug-overhead
  measurements. No MCP integration or real target.
- **DAST-2:** `verify_change`, local stack orchestrator, debug isolation,
  `exercise_endpoint`, `get_flow_result`, endpoint correlation, and local-diff
  `shown_flows.db` lifecycle.
- **DAST-2.5:** `run_full_local_scan`, hard-deadline coverage, local-full SHOWN
  state, and a co-located host CI gate reading `origin=local_full`. No
  supervisor, gateway, or master contract is required.
- **DAST-3:** hardened CI runner, `dev`/`prod` profiles, environment mismatch
  reporting, gate-policy calibration, secret/evidence hardening, and full
  synthetic CI conformance.
- **DAST-4:** optional endpoint-inventory acquisition evaluation, additional
  runtimes/propagators, and measured release/operational hardening. A crawler
  produces inventory only and does not replace DAST.
- **DAST-5:** design and accept additive DAST event/query schemas before any
  host-side master synchronization. A remote targeted-sweep or assessment
  contour, if desired, is a separate optional ADR after this boundary.
- **DAST-6:** pinned image/template releases, notices/SBOM, upgrade and rollback
  checks, security review, and complete conformance before support claims.

Every stage requires separate roadmap approval and a green base regression
suite. No stage enables autonomous exploitation.

## 18. Owner hypotheses and experiments

These are hypotheses to test, not established product claims.

| Hypothesis | Required experiment and measurement |
|---|---|
| Marker confirmation is reliable on a JVM reference fixture | Seeded exact, transformed, unsafe-unknown, safe, and sink-without-marker flows; measure marker false negatives/positives, invisible sinks, and propagator coverage |
| Debug overhead is acceptable for local change verification | Same fixture and traffic with debug/instrumentation on and off; measure latency, throughput, memory, startup, disconnects, and per-flow cost |
| Full local scan is useful and previews CI risk | Compare local-full and CI outcomes on matched fixtures; measure new findings, missed endpoints, stale evidence, inconclusive rate, and environment mismatches |
| The origin/status gate matrix has acceptable false block/warn behavior | Human-labeled synthetic origin/status sequences; count false blocks, false warns, false passes, and all ambiguity handling |
| UI distinguishes inconclusive from clean | Contract/output tests and developer review for partial scans, sink-without-marker, stale full scans, and CI-only findings; prohibit ambiguous "clean" wording |
| Richer dev-local than prod-readonly is policy-compatible | Compare confirmed evidence and gate outcomes across both profiles; measure added true evidence and any local-only false confidence |

Experiment thresholds are pre-registered before implementation baselines. A
100% downgrade/inconclusive outcome in smoke indicates a contract or fixture
bug to investigate, not a result to scale.

## 19. Conformance plan

All dynamic tests use disposable synthetic/local applications and decoys.
Required scenarios are:

1. Base coding tools, source store, dependencies, offline/no-LLM behavior, and
   read-only source behavior remain unchanged when DAST is absent or enabled.
2. The main API has no `target_url`; arbitrary authorities, services, ports,
   native templates, sink patterns, debug expressions, and scope expansion are
   rejected.
3. Debug ports are never published or returned; agent/MCP/worker connections to
   debug fail, while the orchestrator can observe only allowlisted points.
4. Every generated Nuclei invocation forbids `-as`, includes `-ni`, preserves
   fixed `-rl 5`, `-c 2`, `-timeout 5`, disables redirects/updates/cloud, and
   uses only validated template/helper digests.
5. Template validator rejects unsigned/unapproved, non-HTTP, workflow, OAST,
   code/headless/file/JavaScript, alternative-authority, and tampered helper
   cases; release fixtures verify tag-specific MIT notices and SBOM presence.
6. Exact and documented transformed markers confirm only their own request;
   sink reached without marker is inconclusive; sink hit alone is not a Finding
   confirmation; unknown sinks and transforms are reported as limits.
7. Gate-before-evidence, missing origin/environment, stale snapshots, and
   ambiguous identity fail closed; no result can claim `ci_will_pass` from
   `local_preflight_passed`.
8. A valid fixed re-exercise requires prior positive evidence, healthy controls,
   compatible identity/coverage, and negative marker result; simple absence in
   a later Nuclei report does not fix anything.
9. Partial full scans mark uncovered endpoints inconclusive and do not negative
   reconcile them; hard deadline and instrumentation loss are visible.
10. Local-full/local-diff positives block as specified, CI-only positives warn,
    valid not-found passes, and inconclusive follows explicit recorded policy.
11. Local-versus-CI mismatch is shown with environment and profile provenance;
    dev/prod profiles cannot change scanner safety ceilings or target scope.
12. `shown_flows.db` and `shown_findings.db` remain separate; source tools never
    read/write flow rows, and DAST never fabricates source file findings.
13. Redirects, alternative DNS/IP, external callbacks, interactsh, metadata,
    master, and other-project network access fail; no container has a socket.
14. Secret canaries in requests, responses, debug values, stacks, reports, and
    logs are redacted before store/MCP/CI output; auth loss is inconclusive.
15. Malformed/oversized JSONL, scanner crashes, worker compromise, and timeout
    cannot affect source, master, debug, other runs, or gate integrity.
16. Optional crawler fixtures, if evaluated, produce versioned endpoint
    inventory only, never a source tree or automatic finding/fixed transition.
17. Before DAST-5, no DAST event reaches master through source snapshots,
    ADR-0021, or a parallel shadow delivery channel.

`make check` plus container/network conformance is mandatory for any future
implementation. Unit tests alone do not prove debug or network isolation.

## 20. Alternatives considered

### 20.1 ZAP-first local scanner

Rejected for the default change-verification path. ZAP offers integrated
spider, passive, active, context, and session capabilities, but those broaden
the runtime and acquisition problem before targeted Nuclei checks and marker
evidence require them. The official [ZAP Docker](https://www.zaproxy.org/docs/docker/about/)
and [activeScan](https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/)
documentation also makes the API and active-scan risk explicit. ZAP may be
reconsidered as a separate adapter after a measured gap; it is not a default
engine or crawler.

### 20.2 Katana-first discovery

Rejected as default. [Katana](https://docs.projectdiscovery.io/opensource/katana/overview)
is a capable standard/headless crawler with JSONL and scope controls, but
crawling is not the unit of change verification and broadens coverage beyond a
diff. Its [scope/form/headless controls](https://docs.projectdiscovery.io/opensource/katana/running)
would require separate containment. It remains an optional acquisition tool
whose output is endpoint inventory only.

### 20.3 Separate DAST MCP with supervisor and egress gateway

Rejected for localhost. It moves the developer away from the coding workflow
and adds assessment infrastructure before local evidence justifies it. The
optional remote assessment ADR may revisit that topology for remote targets.

### 20.4 Existing pentest MCP as control plane

Rejected. It optimizes for engagement operations rather than source diff,
marker observation, shown-flow state, and CI gate semantics. Only Nuclei
invocation/report conventions are candidates for reuse.

### 20.5 Generic taint/IAST or sink-only detection

Rejected. Full taint propagation is a different, larger system, while sink-only
alerts are not confirmed flows. Bounded marker observation has explicit blind
spots but a testable evidence contract.

### 20.6 Reuse source SARIF import or `shown_findings.db`

Rejected. URL/HTTP/debug/coverage evidence would be lost or misrepresented,
and source negative-merge semantics would create false fixed transitions.

## 21. Open questions

1. What local IPC mechanism lets the optional coding-MCP facade reach the host
   orchestrator without network access or a container socket?
2. Which endpoint inventory/route-mapping formats cover the initial frameworks
   without default crawling or false change correlation?
3. Which JVM sinks, controls, and propagators are in the first host-owned
   registry, and what approval process accepts additions?
4. What exact valid-re-exercise controls are needed for each flow class so
   `not_found` is meaningful without treating sink-without-marker as clean?
5. What marker false-negative and debug-overhead thresholds are acceptable for
   DAST-2 and full-local rehearsal?
6. How should compatible local/CI identities be folded when inventory, template,
   runtime, or sink registry versions differ?
7. What co-located CI packaging gives the runner read-only access to the same
   flow store without creating a new delivery channel before DAST-5?
8. Which `prod`-profile differences are acceptable, and when must local and CI
   use the same reduced capability set?
9. What evidence retention is needed locally for stacks, requests, and markers
   after redaction, and who can inspect it?
10. What additive DAST event/query schema should DAST-5 standardize for master
    without merging source and flow stores?

The top-level license question for the three candidate tags is resolved in
§8.3; version bumps reopen review rather than inheriting this conclusion.

## 22. Consequences if accepted

Positive:

- developers receive change-correlated dynamic evidence inside the coding
  workflow rather than a separate engagement scanner;
- targeted Nuclei checks avoid mandatory discovery and broad active scanning;
- marker plus debug observation provides stronger, explicitly bounded evidence
  than a sink alert or scanner match alone;
- separate flow state and origin-aware CI rules preserve local shown evidence
  without corrupting source-finding semantics;
- local networking avoids a default supervisor/gateway and keeps debug RCE away
  from agent/MCP access;
- base coding, master target isolation, and monorepo ownership remain intact.

Costs and limitations:

- the host orchestrator and debug boundary are security-critical;
- unknown sinks are invisible and complex transforms need propagators;
- marker false negatives and instrumentation overhead may limit usefulness;
- full local coverage can be expensive and is still not proof of unknown routes;
- local/CI profile differences can produce false confidence if not surfaced;
- CI flow state and master history need separate endpoint-aware contracts;
- endpoint inventory, runtime support, and sink registries require ongoing
  framework-specific maintenance.

## 23. Official references

- Nuclei execution, flags, JSONL, rate limits, and updates:
  https://docs.projectdiscovery.io/opensource/nuclei/running
- Nuclei template signing and helper digest limitations:
  https://docs.projectdiscovery.io/templates/reference/template-signing
- Nuclei `v3.11.1` release and tag-specific MIT license:
  https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1
  https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.11.1/LICENSE.md
- nuclei-templates `v10.5.3` release and tag-specific MIT license:
  https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.5.3
  https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/v10.5.3/LICENSE.md
- Katana overview/scope controls, `v1.8.0`, and tag-specific MIT license:
  https://docs.projectdiscovery.io/opensource/katana/overview
  https://docs.projectdiscovery.io/opensource/katana/running
  https://github.com/projectdiscovery/katana/releases/tag/v1.8.0
  https://raw.githubusercontent.com/projectdiscovery/katana/v1.8.0/LICENSE.md
- ZAP Docker and active-scan alternatives:
  https://www.zaproxy.org/docs/docker/about/
  https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/
