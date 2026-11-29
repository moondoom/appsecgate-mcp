# ADR-0023: Change-scoped grey-box DAST with separate flow lifecycle

**Status:** DRAFT
**Date:** 2026-11-29
**Track:** DAST-0
**Related:** ADR-0004 (master and host-side delivery), ADR-0005 (reconciliation),
ADR-0006 (finding lifecycle), ADR-0011 (scan-run observability),
ADR-0021 (source-oriented SARIF import), ADR-0022 §4.2 (evidence relay) and
§4.4 (separate DAST track), ADR-0024 (existing local/CI SARIF export)

> This design draft does not approve implementation, Config fields, new
> dependencies, image publication, MCP contract changes, or real-target tests.
> It replaces the earlier ZAP-first, separate-assessment-control-plane draft.

## 1. Context

The primary user is a developer verifying a **change**, not an operator running
a pentest engagement. The useful question is whether this diff creates a
reachable, observable vulnerability in the local application and whether CI has
sufficient evidence to evaluate it. A URL-first scanner or broad crawl does not
answer that question alone.

The main workflow is:

```text
local stack + source diff
  -> change-to-endpoint correlation
  -> targeted Nuclei checks and deterministic marker exercise
  -> debugger-assisted grey-box flow evidence
  -> complete local preflight
  -> independent source and flow gates in host-side CI
```

The coding MCP keeps one immutable project, a read-only source mount, no
network, and no LLM calls. New optional `dast.*` tools live in that existing
MCP server, explicitly enabled at process startup by a proposed DAST Config
option. Existing tool names/signatures and default image/dependency behavior
remain unchanged. There is no separate default DAST MCP, no `target_url` in the
main API, and no default remote-target or pentest control plane. The new Config
field and any implementation dependency require acceptance before coding.

AppSecGate supplies change correlation, controlled checks, flow evidence,
lifecycle, and gates. It is not an autonomous pentest agent and does not select
targets, plan attacks, generate exploit chains, brute-force credentials, perform
denial of service, or conduct post-exploitation.

The existing source `Finding` and `shown_findings.db` cannot faithfully carry
endpoint, HTTP, debugger, sink, or coverage evidence. DAST uses native Nuclei
JSONL normalization and a separate `shown_flows.db` as its system of record.

The ADR-0021 importer currently accepts project-relative source paths and
rejects out-of-root artifacts. URI-addressable DAST artifacts therefore require
an explicit additive mapping extension, not silent reuse of that source-only
rule. The existing host-side import and ADR-0024 local/CI export scenarios are
retained; no parallel DAST CLI or vendor-specific channel is introduced. Master
synchronization requires a later additive DAST event contract.

## 2. Goals and non-goals

### 2.1 Goals

- Verify changed behavior in a developer-owned local stack and rehearse the CI
  gate over a complete frozen endpoint inventory.
- Use targeted Nuclei checks and deterministic markers without default
  discovery or broad active scanning.
- Keep debugger access orchestrator-only and host sink definitions immutable
  to the agent.
- Preserve first-class `FlowHit` evidence alongside scanner `Finding` records.
- Distinguish observation from vulnerability confirmation and detected from
  shown from acknowledged state.
- Make limitations visible and mandatory to relay; never turn missing evidence
  into clean or local success into a CI guarantee.
- Give co-located CI the same shown-flow state while keeping source and flow
  lifecycle independent.
- Reuse the product's existing host-side SARIF import, one-shot local export,
  and CI artifact scenarios for DAST interoperability without a second CLI.
- Preserve base coding behavior and use only synthetic/local fixtures.

### 2.2 Non-goals

- Engagement-oriented `target_url`, `start_run`, `validate_run`, or `cancel_run`
  APIs in the main coding workflow.
- A default supervisor, egress gateway, remote targeted sweep, production
  scanner, assessment service, or pentest MCP integration.
- Default crawling, attack-surface discovery, port scanning, or arbitrary
  active/fuzz/exploit execution.
- Full taint propagation, an IAST track, or treating a sink hit as a confirmed
  vulnerability.
- A second source repository, multi-project MCP session, shadow delivery format,
  or DAST rows disguised as source findings.
- Automatic DAST/master synchronization before an additive event contract.
- Broad auto-approval, global trust changes, source writes, `docker.sock`
  mounts, loopback HTTP IPC, or server LLM calls.

## 3. Recommended candidate

Add explicitly enabled **`dast.*` tools to the existing `mcp-server`** as a thin
offline facade over a deterministic host-owned local orchestrator. One MCP
session remains bound to one immutable `project_id`. With the proposed
`dast.enabled` option absent/false, no DAST tools are registered and existing
behavior, dependencies, and the default image are unchanged.

The orchestrator starts or attaches to a pre-approved local stack, derives the
application origin from that stack, runs one isolated Nuclei worker per task,
and is the only component allowed to connect to the application debugger.
Nuclei is the only default scanner engine. ZAP is not in the architecture.
There is no default crawler; an optional later acquisition capability produces
only a versioned **endpoint inventory**, never a source tree or DAST result.

Local execution needs no supervisor or egress gateway for localhost. A per-run
internal network/namespace restricts workers to the local application HTTP
listener and gives only the orchestrator a route to debug. CI is a host-side
runner reading `shown_findings.db` and `shown_flows.db` with independent rules.
The DAST worker image and CI-DAST gate are separately enabled opt-in artifacts.
The source CI gate never depends on DAST state; source and DAST tracks do not
mix by default.

`dev` and `prod` are profiles, not modes. `dev` may enable debugger-rich local
instrumentation; `prod` may be read-only and production-like in CI. Neither
names a remote environment or grants production target access.

## 4. Optional MCP facade and main workflow

### 4.1 `dast.verify_change(paths)`

1. Validate project-relative paths against the session diff.
2. Resolve a host-owned change-to-endpoint mapping and frozen endpoint inventory
   without crawling.
3. Run reviewed Nuclei template IDs against affected endpoint IDs and compatible
   marker flow profiles.
4. Return correlated `Finding`/`FlowHit` records, coverage, limitations, and
   detected/shown state.
5. Include advisory `full_scan_age` and `new_endpoints_since_full_scan`.
6. For each flow ID included in the constructed MCP response, mark SHOWN at
   response construction with `origin=local_diff` and `environment=local`.

An unmapped changed path is uncovered, not dynamically clean. If no prior full
scan exists, `full_scan_age=null`, `new_endpoints_since_full_scan` equals the
entire current inventory count, and the response recommends a full scan. The
`dev` profile recommends a full scan for every new endpoint; `prod` uses a
configurable age threshold. Neither signal blocks locally.

A complete local preflight requires all applicable reviewed templates, all
compatible flow profiles, and every endpoint in the frozen inventory to finish
under the exact selected `dev`/`prod` local policy. `local_preflight_passed`
additionally requires no unresolved blocking-class flow and no `must_report`
limitation. It never implies `ci_will_pass`.

### 4.1a Inventory extraction and provenance (DAST-1a exit criterion)

Deterministic extractors read only source artifacts: OpenAPI/Swagger, framework
route declarations (including the FastAPI auto-OpenAPI reference), and
declarative `.appsecgate-mcp/endpoints.yaml`. Existing MCP static source scans
remain unchanged; inventory extraction sends no traffic and never dynamically
scans or exercises the app. Any runtime introspection belongs only to the
orchestrator against the live stack.

`framework_static` and `spec-derived` entries are full inventory members.
`provenance=manual` entries are candidate-only with `verified=false`: they give
no coverage/clean claim and produce a limitation. Agent-authored URLs never
enter frozen inventory at runtime. Code-versus-spec differences always produce
`spec_code_mismatch`, never clean. Artifacts may expand endpoint IDs but never
authority/scope; the host binding and session diff remain authoritative.
`dast.exercise_endpoint` therefore remains endpoint-ID-only.

### 4.2 `dast.start_app_debug(profile)`

Start or attach to the pre-approved local stack and return an opaque application
run ID, health/coverage, and instrumentation capabilities. Never return a debug
host, port, token, endpoint, command line, or arbitrary debugger operation.

The source remains read-only. The orchestrator uses a prebuilt image, generated
runtime copy, or user-approved stack configuration outside the source mount.
It accepts no agent-provided build hook, startup command, debugger expression,
breakpoint, sink pattern, or guard.

Local stack data must be disposable: use ephemeral databases/fixtures or obtain
an explicit user data-safety attestation for the local data. A shared staging or
production database is always forbidden; attestation does not override that.

### 4.3 `dast.exercise_endpoint(...)`

Select an endpoint ID, reviewed request/template profile, and marker profile.
The orchestrator derives scheme, service, port, and base path from the local
stack. The agent cannot provide an authority, URL, raw template, payload file,
new sink, or guard. It receives a flow ID and sanitized state. Marker values,
correlation, timestamps, and evidence IDs are system-computed.

### 4.4 `dast.run_full_local_scan(profile)`

Run the complete preflight set over the frozen inventory within a hard deadline
and request budget. This rehearses CI, not discovery. The response reports
covered/uncovered endpoints and observed/confirmed/transformed/not-found/
inconclusive flows with limitations. The non-streaming MCP response is atomic:
only IDs in a valid delivered response are SHOWN, marked at response
construction with `origin=local_full`, `environment=local`. Construction failure
or invalid/truncated delivery marks none of the intended IDs; never guess a
delivered prefix.

Deadline, crash, lost instrumentation, or budget exhaustion makes affected
endpoints partial/inconclusive. Zero findings in a partial run is not clean.
Detected records omitted from a bounded response are not SHOWN; a subsequent
valid response must carry their coverage limitation.

### 4.5 Results and existing SARIF import/export surfaces

`dast.get_flow_result(...)` returns a `FlowHit`, display-only finding links,
redacted evidence references, origin, environment, coverage, and limitations.
Returning a flow ID also constitutes SHOWN; user-facing summarization is a
separate agent obligation.

Native Nuclei JSONL is accepted only when all endpoint IDs match the current
frozen inventory and run metadata matches recognized provenance. Any mismatch
is rejected, never silently accepted. Native and SARIF readers reject unknown or
newer schema/registry versions rather than approximating them.

External DAST SARIF uses the existing explicit host-side command:

```text
appsecgate-mcp import --format sarif --scanner <name> <report>
```

This is the ADR-0021 scenario, including deterministic per-run accounting and
scanner provenance. Its current source-only location validation is additively
extended to recognize URI-addressable endpoint artifacts; source-file behavior
does not change. There is no DAST-specific import CLI and no MCP import tool.

Imported evidence gets `origin=import` and the recognized source run's
`environment=local|ci`. Unknown source environment produces
`environment=unknown`, `status=inconclusive`, and a `must_report` limitation.
Every import carries a `must_report` limitation that no live instrumentation
was present. It cannot confirm a debugger-observed flow or manufacture a marker
`FlowHit`.

Export reuses both ADR-0024 scenarios:

```text
appsecgate-mcp export --format sarif --project . --output <path>
appsecgate-mcp ci ... --sarif-output <path>
```

One-shot export reads current state without scanning; CI writes the artifact
after its scan/gate. The existing single AppSecGate run is extended with
URI-addressable DAST results, not replaced with a parallel document or service.
The existing empty-state check considers both stores. Existing lifecycle filters
remain: unresolved flows are exported, FIXED flows are omitted unless explicitly
included, and native flow status remains a separate property. Export performs no
network call, upload, source write, or source re-read. As in ADR-0024,
re-importing AppSecGate's own export as a reconciliation channel is out of scope.

### 4.6 SARIF mapping and fidelity

The mapping reuses the product's existing result fields and deterministic
ordering:

- `ruleId`, redacted `message.text`, severity/`level`, and rule metadata follow
  the existing ADR-0021/0024 conventions;
- `physicalLocation.artifactLocation.uri` identifies the URI-addressable
  endpoint, not a fabricated source path or line;
- standard SARIF web request/response structures may carry bounded redacted HTTP
  evidence when present;
- `partialFingerprints` contains only the system-computed AppSecGate correlation
  key under the existing versioned key convention, never a raw content or secret
  hash;
- existing `properties.appsecgate_*` conventions carry scanner/fingerprint and
  lifecycle state, plus DAST evidence kind, flow status, origin, environment,
  sink class/location quality, coverage, and limitations needed by the consumer.

Export is a deterministic, derived interoperability artifact from already
redacted native state. It follows ADR-0024's no-enrichment rule and never reads
application source or raw HTTP traffic to improve the artifact. Native DAST
state remains authoritative for identity, coverage, limitations, and gates.

SARIF consumers may discard custom properties or unsupported web evidence. Such
loss is reported as a limitation of interoperability; byte/schema validity is
not evidence that all native semantics survived. A SARIF import never upgrades
itself into live debugger evidence. The mapping uses stdlib JSON and adds no new
production dependency to the existing SARIF paths.

## 5. Agent-facing limitations and evidence relay

Every **new** DAST response carrying a `Finding`, `FlowHit`, or coverage includes
a system-populated `limitations` array. This does not retroactively change
existing source MCP response contracts. Each item is:

```text
Limitation = {
  kind, severity, must_report, affected_flow_ids, hint
}
```

Examples include stale sourcemap, unverified/unknown sink, partial coverage,
unknown transform, lost instrumentation, no full scan, response truncation, and
import without live instrumentation. The system computes affected IDs and never
asks the model to enumerate them.

`local_preflight_passed` cannot be true while any `must_report` limitation
exists. Failure by the agent to relay a `must_report` limitation in its final
response is a protocol violation, including when the agent omits a finding or
human-facing summary after receiving it. The conformance harness compares the
final report with the MCP trace and all `must_report` items.

ADR-0022 §4.2's rule against "clean" claims despite inconclusive evidence is the
shared evidence-relay principle. That obligation explicitly extends to flow
findings, `FlowHit.status`, coverage, sink quality, and every `must_report`
limitation. Agent suppression of a summary does not erase SHOWN or the relay
obligation. Relay failure affects local awareness only: SHOWN and CI decisions
are server-side in `shown_flows.db`, independent of agent relay; this does not
weaken the `must_report` protocol-violation requirement.

## 6. Proposed monorepo layout

```text
mcp-server/src/appsecgate_mcp/server/tools/dast/  # future optional dast.* facade
appsecgate-dast/
├── src/appsecgate_dast/
│   ├── contracts/             # endpoint, Finding, FlowHit, limitation, CI
│   ├── ipc/                   # per-project strict local IPC protocol
│   ├── orchestrator/          # host-owned local stack and debug access
│   ├── inventory/             # endpoint snapshots and change correlation
│   ├── nuclei/                # fixed argv generation and JSONL adapter
│   ├── sarif/                 # DAST mapping used by existing import/export CLI
│   ├── runtimes/              # Python, Node, later runtime adapters
│   ├── markers/               # markers, transforms, sink guards/observations
│   ├── evidence/              # bounded parsing and redaction
│   ├── storage/               # shown_flows.db and run coverage
│   └── ci/                    # host-side source/flow gate reader
├── images/
│   ├── nuclei-worker/
│   └── nuclei-template-validator/
├── tests/
└── conformance/
```

This is a source-home proposal, not permission to scaffold. All sources remain
in this monorepo; worker images, template bundles, and conformance archives may
be separate release artifacts from one pinned revision.

## 7. IPC choice and threat model

### 7.1 Preferred transport

Linux/macOS use a dedicated **per-project Unix domain socket** mounted outside
the source tree. By owner decision, Windows named pipes are **not part of
DAST-2**: Windows remains unsupported until a separate threat-model prototype
is evaluated after the Unix path. There is no loopback HTTP and the coding MCP
keeps `network_mode=none`.

The socket is not `docker.sock` and exposes no container control. It uses
filesystem ownership/permissions, peer identity where available, opaque
project/run IDs, strict versioned schemas, bounded message sizes, deadlines,
and explicit request types. It accepts no arbitrary debug operation, native
scanner config, path to source data, or host command.

### 7.2 Trust boundaries

- The **agent** sees only MCP arguments and sanitized MCP results. It has no
  socket protocol or debug authority merely because it can call `dast.*`.
- The **MCP facade** validates tool input and sees only validated DAST requests
  and opaque IDs. It cannot supply host bindings or arbitrary sink/debug data.
- The **orchestrator** sees those validated requests plus the host-owned binding,
  endpoint inventory, credentials broker aliases, and sink registry. The socket
  request cannot override any of them.
- The **worker/application** outputs are untrusted, size-bounded, redacted input,
  not instructions to the orchestrator.

The orchestrator is in the trusted computing base, but all its external inputs
remain untrusted. Malformed, oversized, or adversarial HTTP responses, JSONL,
debug traffic, and stack frames degrade to inconclusive plus limitation without
crash, hang, redirect, or state corruption. On crash or exit, fail-safe disposal
closes debug listeners, destroys per-run networks/namespaces, and tears down
ephemeral DBs without residue.

DAST-2 remains blocked until the IPC and this threat model are prototyped for
each supported OS, including socket/pipe permissions, peer identity behavior,
project confused-deputy attempts, replay, oversized messages, disconnects, and
deadline enforcement. Windows cannot be claimed from the Unix design alone.

## 8. Local process, network, and scanner policy

```text
AI agent
  | MCP: optional dast.* only
  v
existing coding MCP (offline, no LLM, source read-only)
  | per-project Unix socket (or separately validated Windows pipe)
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

The per-run network has no external route and is not connected to master, the
coding MCP, other projects, or other runs. Network/namespace policy lets the
worker reach only the derived app HTTP listener. The debug listener is reachable
only by the orchestrator. Neither listener is published to host, agent, browser,
or MCP client.

No container receives `docker.sock` or an equivalent API. Workers run non-root
with read-only root filesystems, dropped capabilities, `no-new-privileges`,
seccomp, resource limits, temporary storage, and hard deadlines. Templates are
read-only and each scanner is isolated by process/container.

### 8.1 Derived scope and network handling

A host-owned binding contains `project_id`, stack identity, allowed
service/listener pairs, endpoint inventory version, request/template profiles,
marker/sink registry version, and budgets. The main API cannot express a remote
origin, CIDR, wildcard domain, alternate stack, or arbitrary port.

Defense in depth is project/session binding, endpoint/change membership,
generated Nuclei arguments, offline template validation, per-run listener
network policy, fixed limits, deadlines, and coverage accounting. Prompts,
source comments, links, OpenAPI operations, and template content cannot expand
scope.

Nuclei redirects are disabled with `-dr`. Only per-run service aliases and the
orchestrator's local resolver are used. Public resolvers, system-resolver
fallback, `scan-all-ips`, arbitrary IP literals, and template-selected
authorities are forbidden. The orchestrator records the expected local
address/listener and network policy blocks other destinations. Local private
addressing does not permit host, metadata, master, or other project access.
Ambiguous DNS/IP changes are inconclusive.

The optional **remote assessment contour**, if proposed separately, must design
remote authorization, IP/DNS/redirect enforcement, supervision, and egress
mediation. That term applies only to the separated remote path.

### 8.2 Immutable Nuclei execution policy

Every Nuclei invocation in every profile:

- forbids `-as` / `-automatic-scan`;
- includes `-ni` / `-no-interactsh`;
- uses fixed `-rl 5`, `-c 2`, and `-timeout 5` safety ceilings;
- uses `-duc`, `-dr`, `-pt http`, and explicit reviewed template IDs;
- disables cloud/upload/AI/update features and does not enable code, headless,
  file, JavaScript, workflow, arbitrary fuzz/DAST-server, local-file,
  environment-variable, or self-contained capabilities.

`dev` and `prod` cannot enable `-as`, disable `-ni`, enable redirects, or change
these ceilings. The orchestrator also enforces wall-clock and total
request/response limits. Unknown/unclassified templates fail closed.

| Capability | Behavior | Default |
|---|---|---|
| Import/passive | Parse recognized local evidence; no new requests | Allowed offline |
| Single-shot targeted | Reviewed HTTP template against derived local endpoints | Primary |
| Marker flow | Deterministic request plus debug observation | After DAST-1b |
| Full local rehearsal | Complete reviewed set over frozen inventory | DAST-2.5 |
| Exploit-capable/intrusive | Brute force, DoS, arbitrary fuzz/chains/post-exploitation | Unsupported |

## 9. Nuclei validation and licensing

The [Nuclei running documentation](https://docs.projectdiscovery.io/opensource/nuclei/running)
provides explicit templates, JSONL, redirect controls, rate/concurrency/timeout
flags, unsigned-template rejection, and high-risk capability switches. A
template match is a scanner `Finding`, not proof of a vulnerability flow. A
missing match fixes neither a `Finding` nor a `FlowHit`.

`images/nuclei-template-validator/` checks exact IDs/digests, `-dut` signature
enforcement, HTTP-only methods/requests, absence of alternative authorities,
workflows, OAST, code/headless/file/JavaScript and unapproved helpers, hashes of
all payload/helper files, reviewed capability class, and fixture results.
"Reviewed" means shipped in the pinned owner-produced template bundle.
Project/agent-adapted templates are unreviewed by definition and fail closed
unless explicitly promoted through the owner matrix process; no broader template
review program is created.
[Signing](https://docs.projectdiscovery.io/templates/reference/template-signing)
proves origin/integrity, not safety; payload references are not included in the
signed template digest. Worker argv/config rejects `-as`, requires `-ni`, and
cannot inherit user-level Nuclei overrides.

Candidate reference pins remain:

| Component | Candidate tag | License verified at that tag |
|---|---|---|
| Nuclei | [`v3.11.1`](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1) | [MIT](https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.11.1/LICENSE.md) |
| nuclei-templates | [`v10.5.3`](https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.5.3) | [MIT](https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/v10.5.3/LICENSE.md) |
| Katana, optional acquisition evaluation only | [`v1.8.0`](https://github.com/projectdiscovery/katana/releases/tag/v1.8.0) | [MIT](https://raw.githubusercontent.com/projectdiscovery/katana/v1.8.0/LICENSE.md) |

These tag-specific top-level MIT facts do not cover transitive dependencies or
future tags. Before DAST-1a, redistribution terms of the actual shipped template
bundle must be verified separately from the engine. Releases preserve
copyright/permission notices, ship third-party notices and SBOMs, record
scanner/template/helper provenance, and repeat license review on every
version/bundle change. No upstream source is imported into AppSecGate Python
code.

## 10. Debugger boundary and runtime priority

Debugging is **RCE by design**. It is enabled only in a disposable local run,
never published to agent/MCP, and accessed only by the deterministic host
orchestrator inside the per-run network. Sink patterns, breakpoints, capture
rules, discriminators, and propagators are versioned host-owned allowlists;
additions require explicit human approval and a new registry digest.

This is not IAST and creates no IAST track. It observes selected points/values
for specific requests without full taint propagation. An uninstrumented sink is
invisible and sink reachability alone is not vulnerability confirmation.

Runtime priority is **Python -> JS/TS -> Go -> Rust -> Java**:

1. Python uses debugpy/DAP.
2. JavaScript and TypeScript share the Node Inspector stage.
3. Go/Delve, Rust LLDB/GDB MI, and Java/JDWP are later runtime-specific
   increments, each with its own registry, contracts, guards, and fixtures.

DAST-1b begins with a synthetic Python FastAPI or Flask fixture. It then uses
Node with OWASP Juice Shop **solely as a public workload fixture, not a security
assessment of that project**. Dynamic typing experiments cover dict/list
nesting, object traversal, interning, value equality versus identity, and
runtime optimizations. Reliability is a hypothesis to measure, not a claim.

Instrumentation failure, unsupported runtime, debugger disconnect, timeout, or
excess overhead produces inconclusive evidence and a `must_report` limitation.

## 11. Sink registry, marker evidence, and `FlowHit`

### 11.1 Registry classes and discriminating guards

Every registry entry has a `sink_class = vulnerability_sink | observation_sink`,
runtime/location matcher, value selector, host-owned discriminating guard or
context, allowed transforms, and evidence requirements.

- A `vulnerability_sink` is a reviewed operation/context where marker arrival
  has vulnerability meaning under the registry contract.
- An `observation_sink` is a tracing point useful for coverage/correlation but
  without that vulnerability meaning.
- Unknown or ambiguous class/guard/context makes the result inconclusive and
  emits an unverified/unknown-sink `must_report` limitation.

A method name alone is insufficient. For example, a later Java entry for
`Statement.execute` requires a host-owned guard/context that discriminates
parameterized from concatenated invocation. If runtime evidence cannot make
that distinction, the flow is inconclusive. Feasibility of such guards remains
an experiment, not an asserted capability.

### 11.2 Status semantics

The system creates a unique marker bound to project, change, endpoint, request,
run, and marker profile, inserts it only at an approved input, and compares
captured values by deterministic equality/transform rules rather than object
identity or heuristic taint.

| Status | Required evidence | Blocking meaning |
|---|---|---|
| `confirmed` | Exact marker at a discriminated `vulnerability_sink` | Eligible to block when SHOWN and policy matches |
| `transformed` | Documented transform output at a discriminated `vulnerability_sink` | Same confirmed-class eligibility |
| `observed` | Exact or transformed marker at an `observation_sink` | Never blocks by itself |
| `not_found` | Valid completed compatible re-exercise, healthy controls/coverage, negative marker | May fix a prior positive flow only |
| `inconclusive` | Unknown/ambiguous sink, unknown transform, sink without marker, lost debug, partial/timeout | Never clean; explicit policy |

Only `confirmed`/`transformed` vulnerability-sink flows block. `observed` cannot
be promoted without separate vulnerability-sink evidence. A sink reached without
the expected marker is inconclusive. Unknown transforms need reviewed
propagators. Unknown sinks remain invisible and must be described as a coverage
limit.

### 11.3 Flow fields and source-location quality

`FlowHit` is stored alongside, not inside, scanner `Finding`. Minimum fields:

- `flow_id`, `endpoint_id`, change/run correlation, display-only finding links;
- `sink_class`, `sink_id`, registry/guard/transform versions;
- `sink_location`, `sink_location_quality=verified|unverified|unresolved`, and
  normalized `stack_trace_hash`;
- `origin=local_full|local_diff|ci|import`;
- `environment=local|ci|unknown`, where `unknown` is import-only and forces
  inconclusive;
- `status=confirmed|transformed|observed|not_found|inconclusive`;
- detected/shown/acknowledged metadata, redacted evidence references,
  instrumentation health, and coverage/completion.

`origin` and `environment` are mandatory. IDs, hashes, and timestamps are
system-computed. Raw stacks, values, credentials, and application data are not
returned merely because a hash exists.

TypeScript uses the same Node Inspector stage, but `sink_location` must resolve
to original `.ts` through a sourcemap whose digest matches the current build
output. DAST-1b includes `tsc`, at least one bundler such as esbuild, and a
stale-map case. Direct current Python/JS locations can be verified without
sourcemaps. Unverified/unresolved quality emits a `must_report` limitation and
is inconclusive for code-location-dependent gating. Never report a generated
`.js` or stale `.ts` candidate as the verified sink location; retain any raw
runtime location only as clearly labeled diagnostic metadata.

Location population rules are:

- `confirmed`/`transformed`: populate the reached sink; code-location gating
  requires `verified` quality.
- `not_found`: populate only the registry-known expected location, if any.
- `inconclusive`: populate only if a sink was reached and its location is
  verified; otherwise `sink_location=null`.
- `observed`: populate the observation point, but this does not establish a
  vulnerability-sink location.

## 12. Detected, shown, and acknowledged

These states are distinct:

- **Detected:** evidence was produced and persisted. A DB write alone is not
  SHOWN and does not activate `block_on_unresolved_local`.
- **Shown:** the flow ID was returned to the agent in a valid MCP response. This
  is protocol-level delivery, not proof of model or human attention. The
  non-streaming response is atomic: `mark_shown` runs at response construction,
  but construction failure or invalid/truncated delivery marks none of the
  intended IDs. Never infer a delivered prefix.
- **Acknowledged:** explicit user confirmation, if supported. It is not required
  for blocking. Headless acknowledgement is valid only when pre-authorized by
  the user/policy; absence of interaction is not acknowledgement.

Agent omission or suppression of a human-facing summary does not erase SHOWN.
Conversely, detected-but-omitted records remain detected and require a coverage
limitation. `block_on_unresolved_local` uses SHOWN vulnerability-sink positives,
not every detected observation. The conformance suite covers agent-called,
agent-suppressed, headless pre-authorized, failed-response, and omitted-ID cases.

## 13. Independent lifecycle and reconciliation

`shown_findings.db` remains the source-finding journal. `shown_flows.db` stores
`FlowHit`, endpoint evidence, coverage, retests, and detected/shown/
acknowledged events. DAST never writes fake source rows. Correlation links are
display-only:

- a `not_found` flow never fixes a source `Finding`;
- a fixed source `Finding` never fixes a flow;
- a Nuclei absence cannot fix marker evidence;
- source and flow suppressions, verdicts, and gates do not alter each other.

Flow identity includes endpoint, vulnerability/observation sink and guard,
marker semantics, and runtime compatibility. Scanner finding identity includes
scanner namespace, template ID/digest, endpoint, and parameter. Query values,
markers, response status, and stack text are excluded from endpoint identity.
Numeric/UUID path segments are not automatically dynamic.

Reconciliation is scanner-, registry-, environment-, and coverage-scoped.
Different inventories/templates/registries/profiles cannot silently resolve
prior evidence. Readers refuse unknown/newer schema or registry versions as
inconclusive with limitation, never approximate; imports reject the same
mismatch. Partial, unauthenticated, timed-out, instrumentation-lost, or
budget-limited coverage performs positive merges only. `FIXED` requires a prior
confirmed/transformed flow followed by valid compatible debug-capable
`not_found` re-exercise, not report absence.

Evidence is redacted before `shown_flows.db`, logs, MCP, CI, or future outbox
writes. Secrets in URLs, headers, cookies, bodies, debug values, stacks, and
certificates are covered; raw low-entropy secret hashes are not stored.

## 14. CI gate matrix and distributed limits

The flow gate folds compatible evidence by identity. A newer valid compatible
re-exercise can supersede a prior positive. Ambiguous/stale/conflicting or
unversioned evidence is inconclusive and follows `block_on_inconclusive` or an
explicit recorded warn, never silent pass.

| Evidence | CI behavior |
|---|---|
| SHOWN `local_full`/`local_diff` confirmed or transformed, still confirmed in compatible CI | Block `block_on_unresolved_local` |
| Prior positive followed by valid compatible debug-capable `not_found` | Fixed/pass for that flow only |
| SHOWN local confirmed/transformed unresolved in co-located CI | Block `block_on_unresolved_local` |
| `ci` confirmed/transformed with no local evidence | Warn with explicit new-in-CI record |
| `observed` without vulnerability-sink positive | Never blocks by itself |
| Code-location-dependent gate with unverified/unresolved location | Inconclusive policy, not a verified-location block |
| Any inconclusive or missing/ambiguous origin/environment/coverage | `block_on_inconclusive` or explicit recorded warn |

Detected-only local positives do not activate `block_on_unresolved_local`.
Acknowledgement is unnecessary for a block. CI-only positives warn by default
so environment differences remain visible.

**Co-located CI** means the same host or a read-only shared store volume. It can
read local SHOWN state directly. Distributed CI before DAST-5 lacks local-full
evidence: `block_on_unresolved_local` is inactive and only `ci` origins are
available. No parallel shadow delivery channel is allowed.

DAST-5 is only a delivery/schema contract. It does **not** give distributed CI a
debugger or compatible runtime. A fixed transition requires compatible
debug-capable re-exercise wherever CI runs. Without that CI evidence, a
distributed run reports inconclusive rather than fixed/clean, even if DAST-5
delivered earlier local evidence.

Local reporting remains advisory. `full_scan_age` and new-endpoint signals never
block locally. `local_preflight_passed` never implies `ci_will_pass`.

### 14.1 Co-located SQLite preconditions for DAST-2.5

- Both stores use WAL and explicit `busy_timeout` for writers/readers.
  `shown_flows.db` has one orchestrator-owned serialized writer per project;
  existing independent source writers retain their current multi-agent WAL
  policy. CI never writes either store.
- CI opens read-only with `SQLITE_OPEN_READONLY`; never takes an exclusive lock
  or performs checkpoint, vacuum, or migration. Each pass uses one short read
  transaction, or a SQLite backup API copy for a long pass, never a long live
  read.
- Snapshot `shown_findings.db` and `shown_flows.db` in the same pass/copy; never
  mix a live store with a stale counterpart. Unknown/mismatched `schema_version`
  refuses with inconclusive limitation.
- Retention/pruning and growth bounds are set before DAST-2.5. Periodic
  `integrity_check` corruption produces inconclusive plus `must_report`.
- Only supported local mount types are allowed; NFS/SMB are unsupported and
  fail loudly.

The existing `Database` already enables WAL, `busy_timeout=10000`, and
`schema_version`; those facts do not prove this new two-store policy before
DAST-2.5 conformance.

## 15. Full-scan and profile policy

A full run freezes inventory, templates, marker/sink registry, application
profile, data-safety choice, and deadline. Every endpoint gets a coverage
outcome. Uncovered endpoints are inconclusive and cannot negative-reconcile.
A complete preflight requires all applicable templates and compatible flow
profiles on all frozen endpoints under the exact selected policy; a pass also
requires no unresolved blocking positive or `must_report` limitation.

The **H6 hypothesis** is that debug-rich `dev-local` may provide richer evidence
than read-only `prod` CI without incompatible policy. It is not a fact. DAST-2
and DAST-2.5 must validate or reject H6 through matched coverage, outcome,
overhead, and gate experiments before any local preview is trusted. If rejected,
profiles share a smaller verified capability set and local output cannot claim
a CI preview.

## 16. Secrets, master, and future contours

Local runs use only ephemeral/seeded dev credentials, fixtures, and test
accounts consistent with disposable-data attestation. Real-user credentials,
browser-profile cookies, and credentials bound to any non-local environment are
forbidden; requesting them fails with a limitation.

Credentials-broker aliases are a host-created protected mapping outside the
project/source, pointing only to an approved local ephemeral account. Agent/MCP
receive neither mapping values nor secrets and cannot submit aliases, except to
select a host-exposed profile already allowed by the binding. Secrets never
enter MCP, source/config, images, command lines, logs, stores, CI annotations,
or master. Lost authentication invalidates negative coverage. No shared staging
or production DB is permitted.

There is no automatic DAST/master synchronization in DAST-1a through DAST-3.
DAST-5 first defines additive versioned endpoint/flow event and query contracts,
then optional host-side redacted outbox delivery. `shown_flows.db` remains
separate. SARIF import/export is file interoperability, not master sync or a
shown-state delivery channel. Master never receives target/debug access,
credentials, raw reports,
or run-start capability.

A remote `targeted_sweep` or assessment/pentest control plane requires a separate
remote assessment contour ADR. Existing pentest MCP documentation may reference
Nuclei invocation/report formats, but ships no executable integration: no
runtime dependency, subprocess delegation, MCP-to-MCP bridge, or control plane.

## 17. Rollout

- **DAST-0:** review contracts, fixture threat model, candidate pins, and
  pre-registered experiments. No DAST implementation begins before AP-2
  stabilizes.
- **DAST-1a:** Nuclei JSONL/validator; inventory schema, deterministic
  extraction/correlation, and FastAPI auto-OpenAPI reference meeting §4.1a;
  DAST URI mapping and golden fixtures for existing SARIF import, one-shot
  export, and CI artifact commands; no new CLI or real targets. Verify actual
  shipped-template redistribution before this stage.
- **DAST-1b:** experimental marker/debugpy and Node Inspector work using Python
  then Juice Shop solely as a public workload fixture, not a security
  assessment; TypeScript `tsc`/esbuild/stale-map, dynamic typing, sink guards,
  false-negative, and overhead experiments. DAST-1a artifacts survive H4/H5
  rejection.
- **DAST-2:** optional `dast.*` facade, local orchestrator, `verify_change`,
  endpoint exercise/results, local-diff flow state, shown/limitation protocol.
  Blocked until per-OS IPC/threat-model prototypes and DAST-1a/1b gates pass.
  Debug/marker work depends on DAST-1b; its rejection pauses that path for ADR
  review without invalidating DAST-1a artifacts.
- **DAST-2.5:** full local scan/preflight and co-located CI after §14.1 SQLite
  preconditions pass. Run source and flow gates simultaneously at the same gate
  sink/decision point and prove neither
  modifies the other's records or verdict. Validate/reject H6 before trusting
  local preview. No supervisor, gateway, or master contract.
- **DAST-3:** hardened co-located/distributed CI behavior, profiles,
  environment mismatch, gate calibration, secret/disposable-data and evidence
  hardening, and complete synthetic conformance.
- **DAST-4:** optional inventory acquisition, Windows named-pipe evaluation
  after Unix conformance, and ordered Go/Delve, Rust LLDB/GDB MI, then
  Java/JDWP increments, each with distinct registries, contracts, guards, and
  fixtures. Crawlers produce inventory only.
- **DAST-5:** additive DAST delivery/query schemas only, then optional host-side
  master synchronization. A remote assessment contour requires a separate ADR.
  This stage does not supply distributed CI debug capability.
- **DAST-6:** pinned releases, notices/SBOM, upgrade/rollback, security review,
  and full conformance before support claims.

Every stage needs separate roadmap approval and green base regressions. No
stage enables autonomous exploitation.

## 18. Hypotheses and experiments

All items below are hypotheses, not established claims. Protocols and thresholds
are pre-registered before implementation baselines.

| ID | Hypothesis | Experiment and measurement |
|---|---|---|
| H1 | Sink guards can discriminate vulnerability from observation contexts | Parameterized-versus-concatenated and ambiguous fixtures, including the later `Statement.execute` case; measure misclassification and inconclusive rates |
| H2 | Detected/SHOWN/acknowledged semantics are clear to agents and users | Agent-called, suppressed-summary, omitted-ID, failed-response, interactive, and pre-authorized headless traces; measure false SHOWN and false blocks |
| H3 | Per-project local IPC preserves the threat model | Unix socket prototype per supported OS and separate Windows pipe validation; attack permissions, peer identity, replay, confused deputy, size, disconnect, deadline |
| H4 | Python and Node markers can be reliable enough for change verification | Python synthetic fixture then Node Juice Shop workload fixture; nested dict/list, object traversal, interning, identity/equality, optimizations, exact/transformed/sink-without-marker; measure false negatives/positives |
| H5 | TypeScript sourcemaps can support verified sink locations | `tsc` and esbuild with matching, stale, missing, and ambiguous maps/build digests; measure resolution fidelity and threshold |
| H6 | Richer dev-local and prod-readonly can remain policy-compatible | Matched DAST-2/2.5 profiles; compare true evidence, coverage, overhead, inconclusive results, and gate outcomes; reject local preview on incompatibility |
| H7 | No-crawl inventory is achievable beyond the FastAPI reference | Compare framework/spec/declarative extraction with known fixture routes/diffs; measure missing/extra endpoints, manual-candidate exclusion, spec-code mismatch, and false change correlation |
| H8 | Source and flow gates can act independently without false interference | Simultaneous mixed source/flow positive/fixed/inconclusive sequences at one gate sink; compare stores, verdicts, false block/warn/pass |
| H9 | Complete preflight is achievable within fixed budgets | All applicable templates/profiles/endpoints on the Python fixture and Juice Shop workload fixture; measure completion, duration, coverage, and limitations |
| H10 | Disposable-data enforcement prevents unsafe local runs | Ephemeral DB, attested local DB, and attempted shared staging/production DB fixtures; verify acceptance, attestation audit, and refusal |
| H11 | Agents can relay every `must_report` limitation | Compare final reports with complete MCP traces, including agent suppression and partial coverage; any omitted required item is a protocol violation |
| H12 | Debug overhead is acceptable for local verification | Instrumentation on/off latency, throughput, memory, startup, disconnect, and per-flow cost |
| H13 | UI and gate output distinguish observation, inconclusive, and clean | Output/trace review for observation-only, unknown sinks, stale maps, partial full scans, CI-only positives, and no-full-scan responses |
| H14 | Existing SARIF scenarios can carry useful DAST evidence without a second channel | Golden URI/web/properties fixtures for host import, one-shot export, and CI artifact; measure field loss and determinism without live ASOC calls |

If a 100% inconclusive smoke persists after contract and fixture bugs are fixed,
pause DAST-2 and escalate to ADR review; do not scale the run or relabel results.

## 19. Conformance plan

All dynamic tests use disposable synthetic/local applications and decoys.
Required scenarios are:

1. With startup DAST config absent/false, no `dast.*` tools are registered and
   base tool names/signatures, source stores, dependencies, default image,
   offline/no-LLM, read-only source, and one-project behavior are unchanged.
2. Main APIs reject `target_url`, arbitrary authority/service/port/templates,
   sink patterns/guards, debug expressions, and scope expansion.
3. Debug ports are never published/returned; agent/MCP/worker debug access
   fails and the orchestrator reaches only allowlisted points.
4. Unix socket tests enforce ownership/permissions, peer identity where
   available, opaque IDs, schemas, size/deadline limits, and no loopback HTTP or
   `docker.sock`; Windows support awaits its own named-pipe threat prototype.
5. `dev`/`prod` cannot enable `-as`, disable `-ni`, enable redirects, or change
   fixed `-rl 5`, `-c 2`, `-timeout 5`; updates/cloud/OAST and unapproved
   capabilities remain disabled and template/helper validation is mandatory.
6. Exact/transformed marker at a discriminated vulnerability sink produces
   confirmed/transformed; the same evidence at an observation sink produces
   observed and never blocks alone. Unknown/ambiguous class or guard is
   inconclusive with a `must_report` limitation.
7. Method-name-only and parameterized/concatenated ambiguity fixtures cannot be
   confirmed. Sink-without-marker, unknown transform, lost instrumentation, and
   unknown sinks are never clean.
8. Detected DB writes do not activate unresolved-local blocking. Valid delivered
   response IDs mark SHOWN at construction; construction failure, invalid or
   truncated delivery marks none and never infers a prefix. Agent suppression
   retains SHOWN; omitted IDs remain detected with later coverage limitation.
   Explicit/pre-authorized headless acknowledgement is separate, never required.
9. Every new DAST Finding/FlowHit/coverage response carries required
   limitations. Any `must_report` blocks `local_preflight_passed`; final-report
   trace comparison detects omitted relay as a protocol violation. Relay failure
   changes local awareness only; server SHOWN and CI decisions are unaffected.
10. Python fixtures cover dynamic nesting/traversal/interning/optimizations;
    Node uses Inspector; TypeScript `tsc`/esbuild cases require current build
    and map digests. Stale/unverified/unresolved maps produce limitations and
    code-location-gate inconclusive results, never misleading JS/TS locations.
11. Source and flow stores/gates run simultaneously at one sink and prove no
    cross-state mutation: flow not_found cannot fix source and source fixed
    cannot fix flow. Observation-only evidence does not block.
12. Full preflight checks all applicable templates/profiles/endpoints under the
    exact policy. Partial coverage, hard deadline, or auth/instrumentation loss
    is inconclusive and cannot negative-reconcile.
13. With no full scan, `full_scan_age=null`, new-endpoint count equals all
    current inventory, and a recommendation/limitation is returned. Dev new-
    endpoint and prod age recommendations never block locally.
14. Ephemeral DB/fixtures and seeded test accounts pass; attested local data
    records approval. Real-user/browser-profile/non-local credentials and shared
    staging/production DB attempts fail with limitation. Broker mappings remain
    protected host data; only an already allowed host profile can be selected.
15. Co-located CI via same host/read-only volume can apply SHOWN unresolved-local
    rules. Pre-DAST-5 distributed CI has only CI origins and no unresolved-local
    block. DAST-5 delivery without compatible CI debug re-exercise remains
    inconclusive, never fixed.
16. Valid fixed re-exercise requires prior vulnerability-sink positive, healthy
    controls, compatible identity/coverage, and debug-capable negative marker;
    Nuclei/report absence does not fix source or flow.
17. The existing host import scenario accepts supported Nuclei JSONL and DAST
    SARIF through their explicit commands. Import rejects inventory
    ID/provenance and unknown/newer schema/registry mismatches; no reader
    approximates them. Recognized imports get origin=import and source
    environment; unknown environment and all no-live-instrumentation imports
    carry limitations and cannot confirm debug flows.
18. CI-only positives warn, SHOWN compatible local vulnerability positives
    block, valid not-found passes only its flow, and inconclusive follows an
    explicit recorded policy. `local_preflight_passed` never becomes
    `ci_will_pass`.
19. Orchestrator parsing of malformed/oversized/adversarial HTTP, JSONL, debug
    traffic, and stack frames degrades to inconclusive+limitation without crash,
    hang, redirect, or state corruption. Crash/exit closes debug listeners,
    destroys networks/namespaces and ephemeral DBs with no residue. Secrets are
    redacted; compromised/crashed workers cannot affect source, master, debug,
    other runs, or gate integrity.
20. Optional crawlers produce versioned endpoint inventory only. Pentest MCP
    documentation reference ships no executable integration: no dependency,
    subprocess delegation, or MCP-to-MCP bridge. Before DAST-5 no DAST event
    reaches master through source snapshots, ADR-0021, or a shadow channel.
21. DAST SARIF fixtures use URI-addressable endpoints, never fake source paths.
    Existing local export and CI artifact scenarios preserve redacted DAST
    properties and limitations deterministically, validate against SARIF 2.1.0,
    reject secret canaries, and perform no network/source writes. Consumers that
    drop custom/web evidence produce an explicit interoperability limitation;
    AppSecGate's own export is not re-imported as a feedback loop.
22. DAST-1a extraction covers OpenAPI/Swagger, framework routes, declarative
    YAML, and FastAPI auto-OpenAPI without changing static scans or sending
    traffic. Framework/spec entries are members; manual candidates are
    verified=false with limitation; agent URLs cannot enter frozen inventory.
    `spec_code_mismatch` is never clean and artifacts never expand authority.
23. DAST-2.5 fixtures prove WAL/busy_timeout, serialized flow-only writer,
    read-only CI, short transaction or backup copy, same-pass two-store
    snapshots, bounded retention, integrity/corruption handling, version
    refusal, and loud NFS/SMB rejection. CI never locks exclusively, writes,
    checkpoints, vacuums, or migrates either store.
24. Only pinned owner-produced bundle templates pass. Project/agent adaptations
    fail closed unless owner-promoted; actual bundle redistribution terms,
    notices, and SBOM are checked before DAST-1a and on every change.
25. Worker image and CI-DAST gate require separate opt-ins. Source CI passes
    identically without DAST state, and tracks do not mix by default.

`make check` plus container/network/IPC conformance is mandatory for future
implementation. Unit tests alone do not prove debug, network, or IPC isolation.

## 20. Alternatives considered

- **ZAP-first:** rejected for change verification; integrated spiders/active
  contexts broaden runtime and acquisition before targeted Nuclei/marker needs.
  Official [ZAP Docker](https://www.zaproxy.org/docs/docker/about/) and
  [activeScan](https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/)
  documentation makes API/active risks explicit.
- **Katana-first:** rejected as default discovery. [Katana](https://docs.projectdiscovery.io/opensource/katana/overview)
  remains optional inventory acquisition, not a DAST replacement or source
  crawler; its [scope/form/headless controls](https://docs.projectdiscovery.io/opensource/katana/running)
  need separate containment.
- **Separate DAST MCP/supervisor/gateway:** rejected for localhost; only the
  separate optional remote assessment contour may revisit it.
- **Pentest MCP control plane:** rejected; its engagement focus does not supply
  diff correlation, marker evidence, shown-flow lifecycle, or independent CI
  gates. Documentation references only.
- **Generic taint/IAST or sink-only:** rejected; bounded marker observation has
  explicit blind spots but a testable contract and no IAST track.
- **Source-only SARIF/`shown_findings.db` runtime reuse:** rejected because
  endpoint/debug/coverage evidence and flow lifecycle would be corrupted or
  lost. The existing SARIF import/export commands remain in scope through an
  additive URI-artifact mapping, not through the source-only location rule.

## 21. Open questions

Owner decision: Windows named pipes follow Unix conformance and are not a
DAST-2 requirement. Remaining questions are experiment or acceptance inputs,
not claims:

1. Which inventory formats beyond the FastAPI reference proven by DAST-1a cover
   further frameworks without false change correlation?
2. Which Python and Node sink guards/controls/propagators belong in the first
   host registry, and which ambiguous calls must always remain inconclusive?
3. What valid-re-exercise controls make `not_found` meaningful for each flow
   class without treating observation or sink-without-marker as clean?
4. What pre-registered DAST-2 pass/fail threshold and failure procedure should
   apply to marker reliability, sink guards, sourcemap fidelity, overhead, and
   complete preflight, including the pause/ADR-escalation path?
5. How should local/CI identities fold when inventory, template, runtime,
   sourcemap, sink registry, or guard versions differ?
6. Which profile differences are acceptable under H6, and when must local/CI
   share a reduced capability set?
7. What local evidence retention is needed after redaction, and who may inspect
   stacks, requests, and markers?
8. What additive DAST event/query schema should DAST-5 standardize without
   merging source and flow stores or implying distributed debug capability?
9. Which target SARIF consumers preserve the URI, web evidence, and
   `appsecgate_*` properties used by DAST-1a interoperability fixtures?

Questions 1-3 must be explicitly resolved by DAST-1a/1b artifacts and cannot
outlive those experiments; an unresolved answer blocks the dependent stage.

The tag-specific top-level license question remains resolved in §9; version
bumps reopen review rather than inheriting that conclusion.

## 22. Consequences if accepted

Positive:

- developers receive change-correlated dynamic evidence in the coding workflow;
- targeted Nuclei avoids mandatory discovery and broad active scanning;
- vulnerability and observation sinks have distinct, testable meanings;
- markers plus discriminated debug evidence are stronger than sink alerts alone;
- explicit SHOWN and limitation-relay semantics make unresolved-local gating
  behavior auditable rather than dependent on agent summaries;
- separate independent flow state protects source-finding lifecycle;
- local IPC/network and orchestrator-only debug preserve the offline MCP and
  keep debug RCE away from agents;
- base coding, one-project sessions, master isolation, and monorepo ownership
  remain intact.

Costs and limitations:

- host orchestration, IPC, runtime adapters, and sink guards are security-
  critical and OS/runtime-specific;
- unknown sinks are invisible, ambiguous guards are inconclusive, and complex
  transforms need propagators;
- Python/Node dynamic behavior and TypeScript maps may make confirmation or
  verified locations unreliable; experiments may reject the approach;
- complete preflight may be expensive or unachievable under fixed budgets;
- local/CI differences can produce false confidence if H6 is not validated;
- distributed CI cannot claim debug-backed fixes without its own compatible
  debug evidence, and master needs separate endpoint-aware contracts.

## 23. Official references

- SARIF 2.1.0, including URI-addressable artifacts and web evidence:
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- Nuclei execution/flags/JSONL/rate limits:
  https://docs.projectdiscovery.io/opensource/nuclei/running
- Nuclei template signing/helper digest limits:
  https://docs.projectdiscovery.io/templates/reference/template-signing
- Nuclei `v3.11.1` and tag-specific MIT license:
  https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1
  https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.11.1/LICENSE.md
- nuclei-templates `v10.5.3` and tag-specific MIT license:
  https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.5.3
  https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/v10.5.3/LICENSE.md
- Katana `v1.8.0`, acquisition docs, and tag-specific MIT license:
  https://docs.projectdiscovery.io/opensource/katana/overview
  https://docs.projectdiscovery.io/opensource/katana/running
  https://github.com/projectdiscovery/katana/releases/tag/v1.8.0
  https://raw.githubusercontent.com/projectdiscovery/katana/v1.8.0/LICENSE.md
- Debug Adapter Protocol and Node Inspector:
  https://microsoft.github.io/debug-adapter-protocol/
  https://nodejs.org/api/inspector.html
- MCP tool-name format, including the permitted `dast.*` dot namespace:
  https://modelcontextprotocol.io/seps/986-specify-format-for-tool-names
- ZAP alternatives:
  https://www.zaproxy.org/docs/docker/about/
  https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/
