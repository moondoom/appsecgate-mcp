#!/usr/bin/env python3
"""Deterministic SYNTHETIC demo seed for the dev BI stack (ADR-0026 §3 demo).

DEMO DATA ONLY — no real repositories, no secrets, no private infra.
All project keys are prefixed ``demo-``; all payloads are fabricated.

Emits PostgreSQL SQL to stdout; the Makefile pipes it into psql:

    python3 appsecgate-master/bi/dev/seed.py | docker compose ... psql

Deterministic: same offsets/rules on every run; timestamps are expressed as
``now() - interval ...`` so trailing-30d dashboard windows stay populated.
Re-runnable: existing ``demo-%`` rows are deleted first (dev stack only —
the production append-only triggers are not present in this dev schema).
"""

from __future__ import annotations

import json

PROJECTS = ("demo-webshop", "demo-payment-api", "demo-iot-firmware")
BRANCHES = ("main", "develop")
SEVERITIES = ("critical", "high", "medium", "low")
# (scanner, rule_id, cve_id|None) → category per README §taxonomy.
RULES = (
    ("semgrep", "python.lang.security.audit.subprocess-shell-true", None),  # sast
    ("semgrep", "javascript.express.security.audit.xss", None),  # sast
    ("gitleaks", "generic-api-key", None),  # secret
    ("trufflehog", "aws-access-key", None),  # secret
    ("trivy", "trivy:vuln:openssl", "CVE-2024-0727"),  # cve
    ("trivy", "trivy:vuln:busybox", None),  # sca
    ("opengrep", "terraform.aws.security-group-open-ingress", None),  # iac
    ("semgrep", "docker.security.missing-user", None),  # iac
)
STATUSES = ("SHOWN", "SHOWN", "SUPPRESSED", "WONT_FIX", "FIXED", "REOPENED")
VERDICTS_LLM = ("clean", "issues", "issues", "blocked")

FINDINGS_PER_PROJECT = 16
RUNS_PER_PROJECT = 8


def _ts(days: int, hours: int = 0) -> str:
    """SQL expression for now() - offset (keeps demo data inside time windows)."""
    return f"(now() - interval '{days} days {hours} hours')"


def _q(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _event_lines() -> list[str]:
    lines: list[str] = []
    seq = 0

    def ins(
        project: str,
        event_type: str,
        fp: str | None,
        at: str,
        payload: dict[str, str],
    ) -> None:
        nonlocal seq
        seq += 1
        lines.append(
            "INSERT INTO events (client_event_id, project_key, event_type, fp, at,"
            " payload, received_at) VALUES ("
            f"{_q(f'seed-{project}-{seq:04d}')}, {_q(project)}, {_q(event_type)}, "
            f"{_q(fp) if fp else 'NULL'}, {at}, {_q(json.dumps(payload, sort_keys=True))}, "
            f"{at});"
        )

    for pi, project in enumerate(PROJECTS):
        for i in range(FINDINGS_PER_PROJECT):
            fp = f"fp-{project}-{i:02d}"
            scanner, rule_id, cve_id = RULES[(pi + i) % len(RULES)]
            status = STATUSES[(pi * 3 + i) % len(STATUSES)]
            first_day = 20 + ((pi * 7 + i * 3) % 55)  # 20..74 days ago
            payload: dict[str, str] = {"rule_id": rule_id, "scanner": scanner}
            if cve_id:
                payload["cve_id"] = cve_id
            ins(project, "discovered", fp, _ts(first_day), payload)
            for k in range(1, 3 + (i % 3)):
                ins(project, "reaffirmed", fp, _ts(first_day - k * 5), payload)
            if status == "SUPPRESSED":
                ins(project, "suppressed", fp, _ts(first_day - 6), payload)
            elif status == "WONT_FIX":
                ins(project, "verify_wont_fix", fp, _ts(first_day - 8), payload)
            elif status == "FIXED":
                ins(project, "verify_fixed", fp, _ts(first_day - 10), payload)
            elif status == "REOPENED":
                ins(project, "verify_not_fixed", fp, _ts(first_day - 9), payload)
                ins(project, "reopened", fp, _ts(first_day - 7), payload)
            # Triage verdicts (drive bi_noisy_rules / bi_triage_daily).
            verdict = ("FALSE_POSITIVE", "TRUE_POSITIVE", "NEEDS_REVIEW")[i % 3]
            for k in range(1 + (i % 4)):
                vpayload = dict(payload)
                vpayload["verdict"] = verdict
                ins(project, "triage_verdicted", fp, _ts((i * 2 + k * 6) % 28, k), vpayload)
        # Lifecycle extras: expiry + unsuppress churn on synthetic fps.
        ins(project, "suppression_expired", f"fp-{project}-02", _ts(4), {})
        ins(project, "unsuppressed", f"fp-{project}-05", _ts(2), {})
    return lines


def _aggregate_lines() -> list[str]:
    lines: list[str] = []
    for pi, project in enumerate(PROJECTS):
        for i in range(FINDINGS_PER_PROJECT):
            fp = f"fp-{project}-{i:02d}"
            severity = SEVERITIES[(pi + i) % len(SEVERITIES)]
            status = STATUSES[(pi * 3 + i) % len(STATUSES)]
            branch = BRANCHES[i % 2]
            first_day = 20 + ((pi * 7 + i * 3) % 55)
            first_seen = _ts(first_day)
            last_seen = _ts(max(first_day - 18, 0))
            cols = (
                "project_key, fp, status, severity, first_seen_at, last_seen_at,"
                " first_seen_branch, last_seen_branch, scan_count, missed_scan_count,"
                " suppression_scope, suppression_expires_at, suppressed_at,"
                " affects_ci, wont_fix_at, verified_status, verified_at, status_updated_at"
            )
            scope = expires = suppressed_at = wont_fix_at = "NULL"
            verified_status = "NULL"
            verified_at = "NULL"
            if status == "SUPPRESSED":
                # Vary by project: status rotation fixes i≡2 (mod 6), so i%3
                # alone would collapse to a single bucket.
                mix = ((i // 2) + pi) % 3
                scope = _q(("local", "ci", "global")[mix])
                suppressed_at = _ts(first_day - 6)
                # Rotate: expiring <=30d, expired-but-active, far future.
                expires = (_ts(-9), _ts(3), _ts(-120))[mix]
            elif status == "WONT_FIX":
                wont_fix_at = _ts(first_day - 8)
            elif status == "FIXED":
                verified_status = _q("fixed")
                verified_at = _ts(first_day - 10)
            elif status == "REOPENED":
                verified_status = _q("not_fixed")
                verified_at = _ts(first_day - 9)
            lines.append(
                f"INSERT INTO aggregates ({cols}) VALUES ("
                f"{_q(project)}, {_q(fp)}, {_q(status)}, {_q(severity)}, {first_seen},"
                f" {last_seen}, {_q(branch)}, {_q(branch)}, {3 + (i % 5)}, {i % 2},"
                f" {scope}, {expires}, {suppressed_at}, {1 if i % 4 else 0},"
                f" {wont_fix_at}, {verified_status}, {verified_at}, {last_seen});"
            )
    return lines


def _run_lines() -> list[str]:
    lines: list[str] = []
    for pi, project in enumerate(PROJECTS):
        for r in range(RUNS_PER_PROJECT):
            run_id = f"seed-run-{project}-{r:02d}"
            branch = BRANCHES[r % 2]
            start_day = 3 + r * 7
            hung = pi == 0 and r == RUNS_PER_PROJECT - 1
            if hung:
                started = _ts(0, 3)  # started 3h ago, never completed
                lines.append(
                    "INSERT INTO scan_runs (scan_run_id, project_key, branch,"
                    " commit_sha, scope, started_at, completed_at, status,"
                    " agent_version, counters_json) VALUES ("
                    f"{_q(run_id)}, {_q(project)}, {_q(branch)},"
                    f" {_q('0' * 40)}, 'full', {started}, NULL, 'running',"
                    f" '0.1.0', '{{\"loc_estimate\": 42000}}');"
                )
                continue
            verdict = ("clean", "issues", "blocked", "issues")[(pi + r) % 4]
            loc = 30000 + pi * 9000 + r * 500
            lines.append(
                "INSERT INTO scan_runs (scan_run_id, project_key, branch, commit_sha,"
                " scope, started_at, completed_at, status, verdict, agent_version,"
                " llm_model, llm_backend, counters_json, client_event_id) VALUES ("
                f"{_q(run_id)}, {_q(project)}, {_q(branch)}, {_q('0' * 40)}, 'full',"
                f" {_ts(start_day, 1)}, {_ts(start_day)},"
                f" 'completed', {_q(verdict)}, '0.1.0', 'demo-llm', 'mock',"
                f" {_q(json.dumps({'loc_estimate': loc}))},"
                f" {_q(f'seed-completed-{run_id}')});"
            )
            triaged = 8 + r
            fp_c = r % 4
            tp_c = triaged - fp_c
            lines.append(
                "INSERT INTO triage_summaries (scan_run_id, project_key, model,"
                " findings_triaged, fp_count, tp_count, verdict_llm, completed_at)"
                f" VALUES ({_q(run_id)}, {_q(project)}, 'demo-llm', {triaged},"
                f" {fp_c}, {tp_c}, {_q(VERDICTS_LLM[(pi + r) % 4])}, {_ts(start_day)});"
            )
    return lines


def _audit_lines() -> list[str]:
    lines: list[str] = []
    seq = 0
    for pi, project in enumerate(PROJECTS):
        for d in range(0, 60, 4):
            for outcome, n in (
                ("accepted", 3 + (d + pi) % 5),
                ("duplicate", d % 3),
                ("rejected:schema_version", (d + pi) % 2),
                (f"accepted:tool:{pi}{d}:7", 1),
            ):
                for _ in range(n):
                    seq += 1
                    lines.append(
                        "INSERT INTO audit_log (client_event_id, project_key,"
                        " event_type, outcome, received_at) VALUES ("
                        f"{_q(f'seed-audit-{seq:05d}')}, {_q(project)},"
                        f" 'discovered', {_q(outcome)}, {_ts(d, pi)});"
                    )
    return lines


def main() -> None:
    sections = (
        "-- demo seed: clean previous demo rows (dev stack only, demo data ONLY).",
        "-- events/audit_log have append-only triggers (master init); row",
        "-- triggers do not fire on TRUNCATE, and the dev DB holds only demo",
        "-- rows, so TRUNCATE is safe here.",
        "TRUNCATE events, audit_log;",
        "DELETE FROM triage_summaries WHERE project_key LIKE 'demo-%';",
        "DELETE FROM scan_runs WHERE project_key LIKE 'demo-%';",
        "DELETE FROM aggregates WHERE project_key LIKE 'demo-%';",
        "",
        "-- demo seed: events (lifecycle + triage verdicts)",
        *_event_lines(),
        "",
        "-- demo seed: aggregates (finding state)",
        *_aggregate_lines(),
        "",
        "-- demo seed: scan_runs + triage_summaries",
        *_run_lines(),
        "",
        "-- demo seed: audit_log (ingest activity)",
        *_audit_lines(),
    )
    print("BEGIN;")
    print("\n".join(sections))
    print("COMMIT;")


if __name__ == "__main__":
    main()
