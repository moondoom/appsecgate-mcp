# ADR-0027: Multi-project mode for the autonomous agent

**Status:** IMPLEMENTED AND VALIDATED (MP-0…MP-5) — B10 resolved 2026-11-30  
**Date:** 2026-11-30  
**Related:** ADR-0005 (project reconciliation), ADR-0014 (multi-mode image),
ADR-0015 (autonomous triage), ADR-0022 (Agent Pack), UPD-1 (host-side updates)

> This ADR explicitly supersedes the ADR-0022 non-goal "a shared
> multi-project MCP daemon or project switching within a session" only for the
> new opt-in mode described below. The default one-session/one-project Agent
> Pack remains unchanged.

## 1. Context

The scanner currently binds a session to one immutable `project_id` and one
read-only project root. This is a useful isolation boundary, but an autonomous
agent managing a portfolio must otherwise start and coordinate one client and
MCP connection per project. Path moves also look like new project identities.

The requested capabilities are:

1. an explicit multi-project launch mode;
2. project registration by path and alias, followed by scanning;
3. path and alias changes without losing project history;
4. an explicit project selector on every project-bound call;
5. scanner updates.

Scanner updates do not require relaxing scanner network isolation. They are
already host-side operations, like external Semgrep rule installation and
master synchronization. Coupling portfolio orchestration to outbound network
access would increase the impact of a compromised agent without making updates
simpler.

## 2. Goals and non-goals

### Goals

- Let one autonomous agent enumerate and scan multiple explicitly registered
  projects through one control-plane session.
- Preserve stable project identity across path moves and alias renames.
- Keep every finding, scan run, gate, suppression, feedback record, cache, and
  master event scoped to exactly one `project_id`.
- Preserve read-only source mounts and offline scanner workers.
- Support bounded parallel work without cross-project reconciliation.
- Make registration and path changes inspectable and reversible.

### Non-goals

- Changing default single-project tool behavior.
- Arbitrary agent-selected host paths or unrestricted filesystem reads.
- A shared mutable source mount containing the whole host filesystem.
- Cross-project deduplication, suppression, negative merge, or `verify_fix`.
- Network access from scanner MCP workers or automatic scanner self-updates.
- RW auto-fix, DAST, or changes to master RBAC in this ADR.
- Silent migration of existing installations.

## 3. Decision

### 3.1 Explicit launch mode

Multi-project behavior is disabled by default and requires a host launch flag:

```sh
appsecgate-mcp serve --multi-project \
  --project-registry <state-path> \
  --allowed-root <approved-parent-directory>
```

A container deployment uses the equivalent explicit environment/compose
profile. Starting without `--multi-project` preserves the current contract:
one immutable session project and no `project_id` argument on existing tools.

The mode runs a **host-side broker** with isolated per-project logical workers.
For the primary no-Docker-agent HTTP profile, the production backend is an
in-process pool of independent `SessionState`, coordinator, storage, and scan
guard instances. Each project has its own canonical root and writable state;
scanners remain offline subprocesses. The container itself retains
`network_mode: none` when used as a stdio/local service; an HTTP service opens
only its explicit control-plane listener and makes no outbound scanner calls.

The `Supervisor`/`WorkerBackend` abstraction also supports a container-worker
profile with exactly one read-only source mount per worker, `network_mode:
none`, non-root user, dropped capabilities, no-new-privileges, and separate
writable state. That profile is optional; container isolation is not claimed
for the in-process HTTP backend. Its trust boundary is the delegated-agent
contract in §4, not per-project process sandboxing.

#### Primary deployment: operator-managed streamable HTTP

The priority scenario is an agent that **cannot manage Docker at all**. An
operator starts the multi-project service on a reachable host with an explicit
set of directories. The agent receives only an MCP HTTP endpoint and its
authentication configuration; it needs no Docker CLI, Docker socket, container
permissions, source mounts, or permission to mutate the project registry.

The operator-facing launch shape is:

```sh
appsecgate-mcp serve --multi-project --transport streamable-http \
  --project-registry <state-path> \
  --project <alias>=<approved-path> \
  --project <other-alias>=<other-approved-path>
```

Repeated `--project` values are the initial explicit allowlist. The remote MCP
agent may also call `register_project`, `update_project`, and `detach_project`
for paths inside the operator-configured `allowed_root` boundaries. Host CLI
management remains available but is not required. The server validates path
syntax, canonical containment, registry consistency, and ID routing; it does
not decide whether the agent is entitled to use a particular project.

The HTTP listener is the control-plane boundary, not a scanner-worker network
exception. Loopback is the default. A non-loopback listener requires explicit
opt-in, bearer authentication, TLS directly or through a trusted reverse proxy,
and network policy restricting which agent hosts can connect. Credentials come
from the client environment/secret store and must not be embedded in source,
logs, aliases, or project configuration. The unauthenticated HTTP mode is not
approved for remote or shared-host use.

DNS rebinding protection (MCP SDK Host header validation) stays enabled on all
HTTP transports. Only loopback Host values are accepted by default; a listener
reached through a Docker network or reverse-proxy hostname therefore answers
`421 Misdirected Request` until the operator explicitly allowlists that
hostname with the repeatable `--allowed-host <host:port|host:*>` flag (or the
comma-separated `APPSECGATE_ALLOWED_HOSTS` environment variable). The flag
extends the allow-list — the loopback defaults are always kept and the
protection is never disabled.

This deployment also works when the agent itself is isolated in Docker: it
makes outbound MCP HTTPS calls only. No `docker.sock`, DinD, or Compose control
is delegated to that agent container.

### 3.2 Project registry

The registry is host-owned, durable state with this logical schema:

| Field | Meaning |
|---|---|
| `project_id` | Stable canonical 16-lowercase-hex identity generated and collision-checked by the system |
| `alias` | Unique human-facing name; mutable; never an authorization boundary |
| `path` | Current canonical host path; mutable only through the update operation |
| `state_path` | Project-specific writable state outside every source tree |
| `revision` | Monotonic registry revision used for optimistic concurrency |
| `status` | `active`, `updating`, `detached`, or `error` |

The model never generates an ID, normalizes a path, or computes a revision.
When an existing single-project installation is explicitly enrolled, its
current `project_id` is retained so its history is not orphaned. New projects
receive a system-generated ID independent of path and alias.

Registration rejects:

- paths outside configured `allowed_root` values;
- missing paths, non-directories, symlink escapes, and overlapping registrations;
- duplicate aliases or paths and invalid/explicitly supplied IDs;
- source trees containing the registry or another project's writable state;
- registration while the same registry is being modified by another operation.

Path validation and canonicalization happen on the host immediately before a
worker starts, not only when the registry entry is created. This reduces
symlink/rename time-of-check/time-of-use risk. The broker never follows a
model-provided path outside the allowlist.

### 3.3 Management operations

The following are proposed management capabilities, not yet public MCP tool
signatures:

```text
list_projects() -> deterministic registry page
register_project(path, alias) -> project_id + registration plan
update_project(project_id, expected_revision, path=None, alias=None) -> update plan
detach_project(project_id, expected_revision) -> detached status
```

`register_project`, `update_project`, and `detach_project` are available to the
trusted remote agent in this mode. The agent is responsible for obtaining any
required user authorization before invoking them. The server does not add an
interactive confirmation round to MCP management calls. A raw scan request
still cannot silently register a path: registration is an explicit tool call.
After registration, the normal project scan operation uses only `project_id`.

Path update behavior:

1. lock the registry entry and require `expected_revision`;
2. stop or drain the old worker and reject active-scan mutation;
3. validate the new path against the allowlist;
4. write the new registry revision atomically;
5. start a worker with the new read-only mount and the same project state;
6. run a small identity/readiness check before returning `active`.

Alias changes do not restart the worker. A failed update leaves the previous
valid binding usable. `detach_project` stops future routing but does not delete
source, findings, state, or master history. Permanent deletion is outside this
ADR and must be a separate confirmed operation.

### 3.4 Required project selector

In multi-project mode, every project-bound MCP operation requires a canonical
`project_id`. This includes scans, findings/history queries, fix contexts,
verification, feedback, suppressions, snapshots, gate checks, scan-run events,
and project configuration operations.

Examples of the target call shape:

```text
scan_project(project_id="0123456789abcdef")
scan_file(project_id="0123456789abcdef", path="src/app.py")
check_gate(project_id="0123456789abcdef", scope="diff")
```

The broker resolves the ID to the current worker internally. Tools do not
accept an alias, path, session-default project, wildcard, or a list of IDs as a
substitute. Missing, malformed, detached, or unknown IDs fail closed before a
worker starts.

Adding optional routing fields to public tools is a separate implementation
change and must preserve single-project callers. During implementation, each
tool contract is reviewed explicitly; this ADR does not silently authorize a
blanket signature change. `query_findings_db` remains SELECT-only on public
views and is executed against one selected project database, never an attached
cross-project database.

Broker-level operations such as `list_projects` are the only calls without a
project selector. Cross-project portfolio summaries, if added later, must be
new read-only aggregate operations with deterministic per-project attribution.

### 3.5 Scan and state isolation

For every operation, the routing key is `project_id`; no global current-project
variable is introduced. State and reconciliation remain equivalent to running
independent single-project servers:

- negative merge affects only the selected project and scanner scope;
- shown findings, suppressions, feedback, verdicts, and gates cannot leak across
  projects;
- scan caches and state volumes are project-specific;
- path strings returned by tools remain project-relative with forward slashes;
- master sync retains the same stable `project_id` after a path move;
- scanner/rule cache sharing is allowed only when content-addressed and unable
  to mix project findings or writable project state.

One scan per project may run at a time. Different projects can run in parallel
through a bounded global queue with explicit per-project and total worker
limits. Duplicate management or scan requests return the existing run/lock
state rather than spawning unbounded workers. Registry updates and scans of the
same project are mutually exclusive.

### 3.6 Network and scanner updates

**Scanner MCP workers remain `network_mode: none`. Multi-project mode itself
does not enable networking.** This preserves invariant #2 and avoids turning a
portfolio broker into a network-capable reader of every registered repository.

Updates use separate host-side one-shot commands (UPD-1):

- image/scanner updates: authenticated host update flow, pinned versions and
  digests, explicit confirmation, doctor and rollback;
- Trivy DB: packaged seed/cache update flow without runtime scanner downloads;
- additional Semgrep rules: `appsecgate-mcp rules list/install` on the host with
  explicit sources/languages and `--accept-licenses` after user approval;
- master sync: existing separate host-side sync process.

An autonomous agent may itself need network access for its LLM. That access is
held by the agent container/process and is not inherited by scanner workers.
The broker mediates MCP calls; it does not proxy arbitrary agent network
traffic into workers.

If a future requirement demands network-capable scanner workers, it requires a
new threat model and an explicit amendment to the project invariants. It is not
part of this decision.

## 4. Security, delegated isolation, and failure behavior

### Trusted-agent isolation contract

Multi-project HTTP mode delegates operational isolation to the agent. The
operator trusts the agent with every project reachable under `allowed_root`;
there are no per-project bearer tokens, per-project MCP authorization decisions,
or server-side proof that the user approved a registration or path change.
Aliases, registry entries, and `project_id` values are routing mechanisms, not
security boundaries between projects.

The agent MUST:

- register or update only user-authorized paths and keep their IDs/aliases
  attributed correctly;
- pass the intended `project_id` on every project-bound call and never reuse a
  finding, fix, suppression, verdict, or gate result across projects;
- keep concurrent work and reports separated by project;
- treat the full accessible directory set as within its trust scope and not
  claim that the server protects one registered project from the agent itself.

The server still enforces deterministic structural invariants: canonical
allowed-root containment, one read-only source mount per worker, separate
project state, valid IDs, atomic registry updates, and no scanner-worker
network. These mechanisms limit accidental state mixing and host filesystem
reach; they do not isolate projects from a malicious or confused trusted agent.
Deployments requiring mutually untrusted agents or per-project authorization
must use separate single-project MCP endpoints and credentials instead.

- The configured `allowed_root` values are the outer filesystem boundary;
  operational project isolation within that boundary is the agent's
  responsibility. Aliases and LLM instructions are not authorization controls.
- Registry writes use atomic replacement, file locking, restrictive
  permissions, and no secret values. Logs contain IDs/aliases and canonical
  paths only according to the existing publication/redaction policy.
- A worker is never given Docker socket access or another project's state.
- Missing worker, stale registry revision, changed path, and ID mismatch fail
  closed with a deterministic `next_action`.
- Broker restart recovers or marks interrupted registrations `error`; it never
  guesses which path should retain an identity.
- Portfolio stop terminates workers without deleting source or project state.
- No new production dependency is approved by this draft.

## 5. Implementation stages and verification

| Stage | Deliverable | Required evidence |
|---|---|---|
| MP-0 | Finalize threat model, allowed-root semantics, and public routing contract | ADR review; explicit approval for every changed tool signature |
| MP-1 | Atomic registry + register/list/update/detach host operations | path escape, overlap, symlink, race, crash recovery, path-move identity tests |
| MP-2 | Registry-backed supervisor abstraction and in-process isolated session lifecycle | path/state isolation, worker constraints, failure and restart tests; no container-isolation claim for in-process HTTP |
| MP-3 | Broker routing and required `project_id` enforcement | every project-bound tool rejects missing/wrong/detached IDs; single-project compatibility suite |
| MP-4 | Bounded autonomous-agent orchestration | two-project real MCP scans, parallel limits, no cross-project writes or reconciliation |
| MP-5 | Update/runbook and release documentation | host-only image/rules update, doctor, rollback, Agent Pack skill instructions |

Minimum acceptance scenario:

1. As the operator, start streamable HTTP with projects A and B preconfigured;
   connect an agent that has no Docker socket/CLI and verify `list_projects`.
2. Register an additional authorized path through remote MCP, move its path,
   and retain its ID. Scan both projects through HTTP by `project_id`,
   including a bounded parallel run, and produce findings in each. Verify
   allowed-root rejection and correct agent-side per-project attribution.
3. Verify that queries, suppression, feedback, gate, and `verify_fix` for A
   cannot address B.
4. Move A to a new approved path, update its registration, rescan, and confirm
   continuity of its `project_id`, findings, and history.
5. Restart the broker and repeat routing without a default project.
6. Prove worker network isolation and run a host-side rules/image update.
7. Run `make check` and the Agent Pack/live conformance suites on the final
   image.

## 6. Open questions

- Should a future hardened profile add per-project capability tokens, or should
  mutually untrusted consumers always use separate single-project endpoints?
- What worker idle timeout and maximum registry size are appropriate?
- Should a portfolio summary live in the broker or use the existing master/BI
  aggregation layer instead?
- How should existing path-derived IDs be enrolled when two registries claim
  the same historical project?

These questions do not weaken the core decisions: explicit opt-in, stable IDs,
required routing, per-project workers, and no scanner-worker network.
