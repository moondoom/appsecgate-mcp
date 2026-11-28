# ADR-0024: Edge SARIF export — CI/local DefectDojo/ASOC integration as file artifact (MS-8)

**Status:** Accepted (owner decisions 2026-11-28: export from CI/edge, not
from master; local one-shot export without scanning)
**Date:** 2026-11-28
**Track:** MS-8 (un-deferred and re-scoped by owner decision 2026-11-28)
**Related:** ADR-0004 §8 (MS-8 origin), ADR-0003 (CI gate contour),
ADR-0006 (finding lifecycle states), ADR-0014 §5 (unified CLI),
ADR-0021 (inverse direction: SARIF import, conventions for scanner naming,
correlation-key policy)

> Supersedes the earlier draft of this ADR
> (`ADR-0024-master-sarif-export.md`), which placed the export on the master
> REST API. Owner decision: the export runs in the **CI pipeline after the
> scan** and as a **local one-shot command without scanning**; master is not
> involved.

## 1. Context

ADR-0004 §8 deferred MS-8 ("DefectDojo/ASOC export") as out of plan. The
owner has now un-deferred it with a re-scoping decision: close MS-8 by
exporting a **SARIF 2.1.0 artifact from the edge**, in two scenarios:

1. **CI pipeline (primary).** The pipeline runs the existing scan/gate step
   and then simply exports a SARIF file. Any ASOC platform that ingests
   SARIF — DefectDojo, commercial ASOC, or a custom in-house system — can
   consume it through its existing file-import path. This deliberately
   targets broad compatibility rather than one vendor's API.
2. **Migration / coexistence.** A team migrating to AppSecGate keeps its
   existing ASOC tooling alive for a transition period: AppSecGate is the
   scanning and gating system, while the legacy ASOC keeps receiving
   findings as SARIF artifacts. One-way flow, no dual-write API coupling.

The artifact is produced from the edge's own local SQLite state, which is
already redacted before DB write (invariant #4) and already drives the CI
gate (ADR-0003/0005/0006). Master sync is orthogonal: export works fully
offline and does not require a master deployment.

### 1.1 Goals

| # | Goal | Metric |
|---|------|--------|
| G1 | `appsecgate-mcp ci` can emit a valid SARIF 2.1.0 file for the scan it just ran | artifact validates against the SARIF 2.1.0 schema |
| G2 | Local one-shot export works without scanning and without network, from the existing local DBs | `appsecgate-mcp export --format sarif` produces an artifact with zero scanner invocations |
| G3 | No raw secrets in the artifact | redaction regression tests with secret-canary fixtures |
| G4 | Deterministic, reproducible output for identical local state and filters | byte-identical export |
| G5 | No new production dependencies | SARIF generation is stdlib JSON serialization; `pyproject.toml` unchanged |
| G6 | Invariants preserved: MCP server keeps no network; project mount stays read-only; export never writes into the project | compose/one-shot run configuration review |

### 1.2 Non-goals

- Live DefectDojo REST API integration, engagement management, two-way
  status sync, ASOC webhook push or polling. Upload is the caller's
  responsibility (CI step or operator), same automation model as
  ADR-0021 §2.
- Master-side export endpoint (rejected, §2.3).
- SARIF `codeFlows`/taint traces, `fixes`, `graphs`, `taxa` beyond the CWE
  identifier when trivially present in rule metadata (mirrors ADR-0021 §7).
- Re-import of exported SARIF back into AppSecGate as a reconciliation
  channel (feedback loop; ADR-0021 findings use scanner-scoped identity
  and this export is not a scanner).
- Any change to existing MCP tool signatures or CI gate semantics
  (exit codes, block/warn logic stay identical; export is additive).

## 2. Decision

### 2.1 Primary surface: `appsecgate-mcp ci --sarif-output <path>`

The unified CLI (`appsecgate-mcp`, ADR-0014 §5) gains an optional flag on
the existing `ci` command:

```text
appsecgate-mcp ci --project . --sarif-output artifacts/appsecgate.sarif
```

Behavior:

1. The CI command runs exactly as today: scan, master-backed gate
   (fail-closed per ADR-0004 §6), verdict, exit code 0/2.
2. When `--sarif-output` is set, the SARIF artifact is written **after the
   scan and before process exit**, from the same local finding state the
   gate just evaluated. Export runs for both gate outcomes (block and
   pass): a blocked pipeline still needs the artifact for the ASOC side.
3. Export failure (unwritable path, serialization error) is reported
   distinctly (`exit_reason`/stderr message) and does not silently pass;
   it never changes a gate block into a pass. Whether export failure
   overrides a passing gate with exit 2 is config-free: yes — a requested
   artifact that cannot be produced is a CI contract violation
   (fail-closed, matching the CI posture of ADR-0003).
4. The pipeline then uploads the file to DefectDojo/ASOC with its own
   existing mechanism (curl, platform CLI, artifact collector). AppSecGate
   performs no upload itself (invariant #2).

**Clarification (owner ruling 2026-11-28):** the CI artifact is built
**in-memory** from the scan just performed plus the gate decisions — CI
runs with `persist=False` and holds lifecycle state only via the master
`GET /v1/findings` records, so there is no persisted local DB read to
export from. `properties.appsecgate_status` is derived from the gate
reason (`unconfirmed_fix*` → POTENTIALLY_FIXED, `fixed` → FIXED,
`suppressed` → SUPPRESSED, `wont_fix*` → WONT_FIX, `reopened` → REOPENED,
otherwise SHOWN), and the §6 default/include filter is applied to that
derived state; suppression scope is not re-resolved in CI, so a
SUPPRESSED result carries no `appsecgate_suppression_scope` property.

### 2.2 Secondary surface: local one-shot `appsecgate-mcp export`

```text
appsecgate-mcp export --format sarif --project . --output appsecgate.sarif
```

- Reads only the local DBs of the project (`shown_findings.db` and the
  suppression state); **no scan is started**, no scanner binary runs, no
  LLM, no network.
- Use case: an operator or a developer exports the current known state on
  demand, e.g. for a manual DefectDojo upload or a migration rehearsal.
- Docker one-shot form (isolation invariants preserved):

  ```text
  docker run --rm --network none \
    -v /path/to/project:/workspace:ro \
    -v appsecgate-data:/data \
    -v /path/to/output:/out \
    moondoom/appsecgate-mcp:0.1.0 \
    export --format sarif --project /workspace --output /out/appsecgate.sarif
  ```

  The project mount stays `:ro` (invariant #1); the artifact goes to a
  **separate writable output mount**, never into the project tree. Data
  dir is the existing volume; `--network none` keeps invariant #2.
- If the local state is empty (no prior scan), the command fails with an
  explicit message instead of emitting a vacuous artifact.

### 2.3 Rejected alternative: master REST export

The earlier draft proposed `GET /v1/export/sarif` on master. Rejected by
owner decision: the integration scenario lives in the pipeline and on the
developer machine, and the edge already holds everything the artifact
needs. A master endpoint would add a second retrieval path, require a
master deployment for a purely local need, and expand the master API
surface for no scenario benefit. Master remains a sync/aggregate backend,
not an export surface.

## 3. Artifact shape

One SARIF document per export, **one `run`** representing the current
finding state (CI: the scan just performed; local: the latest known
state). Multi-run splitting (ADR-0021 §9, one scan per `run` on import) is
not mirrored: export represents one folded edge state, not a batch of
analyzer outputs.

- `version: "2.1.0"`, `$schema` pointing at the official SARIF 2.1.0
  schema URL.
- `tool.driver.name: "AppSecGate"`, `tool.driver.version` = package
  version, `informationUri` = project documentation URL.
- `tool.driver.rules[]`: one entry per distinct `rule_id` in the exported
  set, with `id`, `shortDescription.text`, `defaultConfiguration.level`
  from §4, and `properties` carrying the AppSecGate scanner/category.
- `results[]`: one per finding (§4–§6).

All deterministic values (ordering, hashes, counts) are computed by the
system, never delegated to a model (AGENTS.md rule).

## 4. Result mapping

| SARIF field | Source |
|---|---|
| `ruleId` | `rule_id` of the finding |
| `level` | severity mapping below |
| `message.text` | redacted finding message/description as stored |
| `locations[0].physicalLocation.artifactLocation.uri` | project-relative path, forward slashes |
| `locations[0].physicalLocation.region.startLine/endLine` | stored line window |
| `locations[0].physicalLocation.region.snippet.text` | **already-redacted** stored snippet (§5) |
| `partialFingerprints` | §7 |
| `properties.appsecgate_status` | lifecycle state (§6) |
| `properties.appsecgate_fp` | AppSecGate fingerprint (ADR-0001) |
| `properties.appsecgate_scanner` | scanner name incl. `sarif:<name>` for imported findings |

Severity mapping is the exact inverse of ADR-0021 §3:

| AppSecGate severity | SARIF `level` |
|---|---|
| critical / high | `error` |
| medium | `warning` |
| low | `note` |
| info | `none` |

The mapping is not symmetric-lossless (`critical` and `high` both map to
`error`); the original severity is preserved in
`properties.appsecgate_severity`. The table is a fixed constant in the
export module, not config: export has exactly one source ontology — ours.

## 5. Redaction and secrecy

Local findings are redacted **before DB write** (invariant #4). The export
path therefore has a **no-enrichment rule**: it serializes stored fields
only and never re-reads project source to "fill in" richer snippets, even
though the source is mounted — reading it for export would create a second
redaction boundary to audit for zero scenario value.

- Snippets and messages are emitted as stored; the export adds no fields
  beyond what is stored.
- No `contextRegion`, no surrounding lines, no `fixes` suggestions.
- Suppression/wont-fix reasons are free-text fields that passed write-time
  redaction; they appear only in `properties`, only for states exported
  per §6.
- Regression tests include secret-canary fixtures: a snippet shaped like a
  credential must appear exactly as the redactor left it (placeholder),
  never raw. A failing canary is a release blocker.

## 6. Lifecycle states: what is exported

Local `shown_findings` states (ADR-0005/0006): SHOWN, POTENTIALLY_FIXED,
FIXED, REOPENED, SUPPRESSED, WONT_FIX. Default export policy mirrors the
CI gate semantics so the ASOC view and the gate verdict agree:

| Status | Exported by default? | Rationale |
|---|---|---|
| SHOWN, REOPENED | yes, `level` per severity | the open findings an ASOC tool must track |
| POTENTIALLY_FIXED | yes, with `properties.appsecgate_status` | gate treats it as warn/unconfirmed, not resolved; the ASOC consumer should still see it |
| FIXED | no (default) | emitting fixed findings as results would resurrect them in the consumer |
| SUPPRESSED (ci/global, not expired) | **no** | closed for the consumer; exporting as open would contradict the gate |
| SUPPRESSED (local scope) | yes | local suppressions do not affect CI; finding is still open |
| WONT_FIX | no (default) | terminal human decision, not an open finding |

An explicit `--include=suppressed,fixed,wont_fix` option (comma list,
validated against a fixed enum) exports those states as `results` with
`level: none` and `properties.appsecgate_status` set, for audit-grade
consumers. Expired suppressions fall back to the underlying state
(existing expiry logic).

DefectDojo deduplicates/reactivates by its own keys; AppSecGate does not
attempt to drive the consumer's `active/verified/mitigated` flags beyond
what SARIF `level`/`properties` express. Status reconciliation back from
the ASOC tool is out of scope: re-export is the reconciliation mechanism.

## 7. Fingerprints as correlation keys

ADR-0021 deferred persisting SARIF `partialFingerprints`/file SHA-256 as
correlation keys to P1/P2 (redaction invariant #4: content hashes can
derive from secret-bearing content). Export respects that deferral:

- `partialFingerprints` carries **only** the AppSecGate fingerprint under
  `appsecgateFingerprint/v1`. The fingerprint derives from non-secret
  structure (scanner, rule_id, normalized path, line window, normalized
  snippet per ADR-0001), never from raw secret values.
- No additional correlation-key scheme (content hashes, file SHA-256) is
  introduced. When P1/P2 lands a correlation-key storage policy, that ADR
  extends this export; this ADR records the extension point only.
- Imported SARIF findings (scanner `sarif:<name>`) are exported with their
  AppSecGate fingerprint like any other finding; original external
  `partialFingerprints` provenance is not persisted (ADR-0021), so there
  is nothing to re-emit.

## 8. Determinism and reproducibility

- Results ordered by `(rule_id, uri, startLine, fp)`; rules by `id`.
  Byte-identical output for unchanged local state and identical options
  (G4).
- No time-varying fields in the `run`: no `startTimeUtc`, no invocation
  timestamps. `tool.driver.version` is the only environment-varying field
  and is required metadata.
- No caching layer; every invocation regenerates the artifact from current
  local state.

## 9. Implementation plan (stages)

"One PR = one roadmap stage" applies. Unit tests only; integration/E2E
(docker one-shot smoke) deferred until an explicit owner command;
ASOC-integration testing is cancelled by owner decision 2026-11-28
(see "Deferred" below).

| Stage | Content | Package |
|---|---|---|
| **MS-8a** | SARIF serializer module `appsecgate_mcp/exporter/sarif.py`: pure function findings+state → SARIF dict; mappings of §4/§6/§7; stdlib `json` only | mcp-server |
| **MS-8b** | `appsecgate-mcp export` host subcommand + `ci --sarif-output` flag; output-path handling outside the project; empty-state error; fail-closed export error in CI | mcp-server |
| **MS-8c** | Docs: README (CI/export usage, DefectDojo upload example), docker one-shot example, ADR-0004 §8 annotation (MS-8 closed via this ADR), open-tasks update | docs |

### Unit-test plan (per stage, no E2E)

- MS-8a: severity mapping (all severities); status inclusion/exclusion
  matrix (§6, every state); expired-suppression fallback; deterministic
  ordering (two calls, byte equality); schema validation against a
  vendored SARIF 2.1.0 JSON schema (test-only fixture, license notice);
  secret-canary pass-through (§5); `partialFingerprints` contains exactly
  `appsecgateFingerprint/v1`; file-level findings (line_start=1) and
  missing snippets serialize without invention; `sarif:<name>` imported
  findings export with scanner property.
- MS-8b: `export` produces the artifact with zero scanner invocations
  (assert no subprocess spawn); empty state → explicit error; output path
  inside the project → rejected; `ci --sarif-output` writes the artifact
  on both gate outcomes; unwritable output → fail-closed exit 2 with
  distinct message; `--include` validation rejects unknown values.
- Regression: `make check` green; no changes to existing tool signatures,
  gate semantics, or dependency manifests.

### Deferred (not in any stage without owner command)

- ASOC-integration testing (live DefectDojo import smoke, E2E CI scan →
  artifact → ASOC import → visual status check) is **cancelled by owner
  decision 2026-11-28**: MS-8 functionality is closed via the SARIF export
  itself; the export artifact is the deliverable.
- Docker one-shot smoke with real volumes.

## 10. Resolved questions (owner, 2026-11-28)

1. **Export surface**: CI + local edge export, not master REST (§2).
2. **Local export without scanning**: yes, one-shot command / docker run,
   isolation invariants preserved via separate output mount (§2.2).
3. **Target platforms**: any SARIF-ingesting ASOC, including custom
   in-house systems; migration/coexistence is a first-class scenario (§1).
4. **Correlation keys**: P1/P2 deferral from ADR-0021 stands (§7).

Remaining open questions:

1. **`include=` default for WONT_FIX**: excluded (draft default) vs visible
   as informational results — product semantics, owner may flip later;
   the `--include` escape hatch exists either way.
2. **Schema fixture provenance**: vendoring the official SARIF 2.1.0 JSON
   schema as a test fixture (license check + notice) vs structural-only
   validation in tests.

## 11. Consequences

Positive:

- MS-8 closes with a small, auditable, stdlib-only surface on the edge;
  no master change, no new dependencies, no new network behavior.
- Every SARIF-ingesting ASOC platform is reached at once, including custom
  in-house systems; no vendor API lifecycle to track.
- Migration/coexistence is supported: AppSecGate scans and gates while the
  legacy ASOC keeps receiving artifacts for as long as needed.
- Lifecycle defaults keep the artifact consistent with the CI gate
  verdict; redaction posture is structural (write-time redaction +
  no-enrichment), not a runtime promise.

Costs and limitations:

- One-way flow: status changes inside the ASOC tool never return;
  re-export is the reconciliation mechanism.
- Severity round-trip loses the critical/high distinction unless the
  consumer reads `properties.appsecgate_severity`.
- CI export reflects the edge's local state; teams relying on
  master-only aggregates from other machines must sync first (existing
  `appsecgate-mcp sync` flow) if they want those in the artifact.
- No cross-scanner correlation keys until P1/P2; imported SARIF findings
  and native findings for the same code remain distinct results
  (known duplication, ADR-0021 §4).

## 12. References

- `docs/adr/ADR-0003-ci-unresolved-local-delivery.md` (CI gate contour)
- `docs/adr/ADR-0004-master-server-sync.md` §8 (MS-8 origin)
- `docs/adr/ADR-0021-sarif-import.md` (inverse mapping, correlation-key
  deferral, host-side command model)
- `docs/adr/ADR-0006-unified-finding-lifecycle-model.md` (statuses, CI
  verdict rules)
- `docs/adr/ADR-0014-multi-mode-mcp-image.md` §5 (unified CLI)
- SARIF 2.1.0 specification (OASIS standard)
