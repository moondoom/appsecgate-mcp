"""Structural/validation tests for the BI dataset (ADR-0026 §6).

No live PostgreSQL/Grafana runs: SQL files are checked structurally,
MANIFEST checksums are verified, the dashboard JSON is validated, and
SKILL.md files are checked against the actually implemented master MCP
tools in ``mcp/server.py``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

BI_DIR = Path(__file__).resolve().parents[2] / "appsecgate-master" / "bi"
SQL_DIR = BI_DIR / "sql"
DASHBOARDS = {
    "appsecgate-bi-overview": BI_DIR / "grafana" / "dashboard.json",
    "appsecgate-bi-projects": BI_DIR / "grafana" / "dashboard-projects.json",
}
_EXPECTED_VARIABLES = {"project", "severity", "category", "status", "branch"}
SERVER_PY = (
    Path(__file__).resolve().parents[2]
    / "appsecgate-master"
    / "src"
    / "appsecgate_master"
    / "mcp"
    / "server.py"
)

_EXPECTED_VIEWS = {
    "bi_funnel_daily",
    "bi_finding_state",
    "bi_escalation_latency",
    "bi_scan_runs",
    "bi_triage_daily",
    "bi_noisy_rules",
    "bi_suppression_debt",
    "bi_local_catch",
    "bi_audit_activity",
}
_FORBIDDEN_SQL = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP\s+TABLE|TRUNCATE|COPY|EXECUTE\s+IMMEDIATE)\b",
    re.IGNORECASE,
)
_RFC1918 = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)


def _sql_files() -> list[Path]:
    return sorted(SQL_DIR.glob("*.sql"))


def _all_sql() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in _sql_files())


def _skill_files() -> list[Path]:
    return sorted((BI_DIR / "skills").glob("*/SKILL.md"))


def _real_mcp_tools() -> set[str]:
    """Tools actually registered in master MCP (mcp/server.py)."""
    tree = ast.parse(SERVER_PY.read_text(encoding="utf-8"))
    tools: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef):
            continue
        for decorator in node.decorator_list:
            if (
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr == "tool"
            ):
                tools.add(node.name)
    return tools


def test_manifest_checksums_match_files() -> None:
    manifest = (SQL_DIR / "MANIFEST.md").read_text(encoding="utf-8")
    entries = {
        name: digest for digest, name in re.findall(r"\n([0-9a-f]{64})\s+(\S+\.sql)", manifest)
    }
    assert set(entries) == {path.name for path in _sql_files()}
    for path in _sql_files():
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert entries[path.name] == digest, f"{path.name} checksum drifted"


def test_sql_files_have_no_mutations_and_bi_prefix() -> None:
    for path in _sql_files():
        text = path.read_text(encoding="utf-8")
        assert not _FORBIDDEN_SQL.search(text), f"{path.name}: forbidden keyword"
        assert "password" not in text.lower() or "never" in text.lower(), (
            f"{path.name}: possible credential material"
        )
    views = set(re.findall(r"CREATE OR REPLACE VIEW\s+bi\.(bi_[a-z_]+)", _all_sql()))
    assert views == _EXPECTED_VIEWS
    # ADR-0026 §2.2: all views live in the dedicated bi schema, bi_* prefixed.
    assert not re.search(r"CREATE OR REPLACE VIEW\s+(?!bi\.)", _all_sql())


def test_bi_role_is_least_privilege() -> None:
    role_sql = (SQL_DIR / "001_bi_role.sql").read_text(encoding="utf-8")
    assert "NOBYPASSRLS" in role_sql
    assert "NOSUPERUSER" in role_sql
    assert re.search(r"GRANT SELECT ON ALL TABLES IN SCHEMA bi", role_sql)
    assert re.search(r"REVOKE ALL ON ALL TABLES IN SCHEMA public", role_sql)
    assert "statement_timeout" in role_sql


def _dashboards() -> dict[str, dict]:
    return {uid: json.loads(path.read_text(encoding="utf-8")) for uid, path in DASHBOARDS.items()}


def test_dashboards_json_valid_and_five_variables() -> None:
    # ADR-0026 (amended): two provisioned dashboards, both exposing the same
    # five variables (project, severity, category, status, branch).
    dashboards = _dashboards()
    assert set(dashboards) == set(DASHBOARDS)
    for uid, dashboard in dashboards.items():
        assert dashboard["uid"] == uid
        assert dashboard["title"].startswith("AppSecGate — "), uid
        variables = dashboard["templating"]["list"]
        assert {var["name"] for var in variables} == _EXPECTED_VARIABLES, uid
        for var in variables:
            assert var["multi"] and var["includeAll"], (uid, var["name"])
            assert var["type"] == "query", (uid, var["name"])
            assert re.search(r"\bFROM\s+bi_\w+", var["query"]), (uid, var["name"])
        # Panel SQL reads only bi.* views, no raw tables, no mutations.
        for panel in dashboard["panels"]:
            for target in panel["targets"]:
                sql = target["rawSql"]
                tables = set(re.findall(r"\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", sql))
                assert tables and tables <= _EXPECTED_VIEWS, (uid, panel["id"], tables)
                assert not _FORBIDDEN_SQL.search(sql), (uid, panel["id"])


def test_dashboards_variables_used_via_sqlstring_macros() -> None:
    # Every template variable referenced in panel SQL is one of the five
    # declared variables and is expanded via the safe :sqlstring format
    # (no raw ${var} interpolation into SQL text).
    for uid, dashboard in _dashboards().items():
        for panel in dashboard["panels"]:
            for target in panel["targets"]:
                sql = target["rawSql"]
                for name, fmt in re.findall(r"\$\{(\w+)(?::(\w+))?\}", sql):
                    assert name in _EXPECTED_VARIABLES, (uid, panel["id"], name)
                    assert fmt == "sqlstring", (uid, panel["id"], name)
                # Only whitelisted Grafana macros beyond template variables.
                assert set(re.findall(r"\$__\w+", sql)) <= {"$__timeFilter"}


def test_dashboards_grid_layout_conventions() -> None:
    # Layout conventions (bi/README.md, ADR-0026 §3.1): the 24-column grid is
    # never overflowed, panels in one row band share the same height, panel
    # ids are unique per dashboard.
    for uid, dashboard in _dashboards().items():
        panels = dashboard["panels"]
        assert len({panel["id"] for panel in panels}) == len(panels), uid
        rows: dict[int, set[int]] = {}
        for panel in panels:
            grid = panel["gridPos"]
            assert grid["x"] >= 0 and grid["w"] >= 1 and grid["h"] >= 1, uid
            assert grid["x"] + grid["w"] <= 24, (uid, panel["id"])
            rows.setdefault(grid["y"], set()).add(grid["h"])
        for y, heights in rows.items():
            assert len(heights) == 1, (uid, y, heights)


def test_dashboards_stat_and_barchart_orientation() -> None:
    # Multi-field stat panels at height <= 8 use horizontal orientation;
    # bar charts over project_key (long names) are horizontal.
    for uid, dashboard in _dashboards().items():
        for panel in dashboard["panels"]:
            options = panel.get("options", {})
            if panel["type"] == "stat" and panel["gridPos"]["h"] <= 8:
                n_fields = len(
                    re.findall(r"\bAS\s+\"", panel["targets"][0]["rawSql"], re.IGNORECASE)
                )
                if n_fields > 1:
                    assert options.get("orientation") == "horizontal", (
                        uid,
                        panel["id"],
                    )
            if panel["type"] == "barchart" and options.get("xField") == "project_key":
                assert options.get("orientation") == "horizontal", (uid, panel["id"])


def test_dashboards_have_no_private_infra() -> None:
    for uid, path in DASHBOARDS.items():
        text = path.read_text(encoding="utf-8")
        assert not _RFC1918.search(text), uid
        assert "appsecgate-bi" in text  # placeholder datasource uid only
    for uid, dashboard in _dashboards().items():
        for panel in dashboard["panels"]:
            assert panel["datasource"] == {"type": "postgres", "uid": "appsecgate-bi"}, (
                uid,
                panel["id"],
            )


def test_skills_front_matter_and_guardrails() -> None:
    skills = _skill_files()
    assert len(skills) == 7, [str(p) for p in skills]
    for skill in skills:
        text = skill.read_text(encoding="utf-8")
        front = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
        assert front, skill
        fields = dict(re.findall(r"^(\w+):\s*(.+)$", front.group(1), re.MULTILINE))
        assert fields["name"] == skill.parent.name
        assert fields["description"]
        assert "SELECT-only" in text
        assert "untrusted" in text
        assert not _RFC1918.search(text)


def test_skills_reference_real_mcp_tools_only() -> None:
    real_tools = _real_mcp_tools()
    assert real_tools == {
        "describe_schema",
        "query_findings_db",
        # ADR-0025 §7 (RBAC-7): read tools approvals/policy.
        "list_approvals",
        "get_policy",
    }
    for skill in _skill_files():
        text = skill.read_text(encoding="utf-8")
        # Numbered tool-call items in the "Tool calls" section, backticked.
        mentions = set(re.findall(r"^\d+\.\s+`([a-z_]+)", text, re.MULTILINE))
        assert mentions, skill
        assert mentions <= real_tools, (skill, mentions)
        # Both tools are actually exercised somewhere in the skill.
        assert "describe_schema" in text and "query_findings_db" in text


def test_bi_docs_have_no_private_infra() -> None:
    for path in BI_DIR.rglob("*"):
        if path.suffix in {".md", ".sql", ".json"}:
            text = path.read_text(encoding="utf-8")
            assert not _RFC1918.search(text), path
            assert "Bearer " not in text and "api_key=" not in text, path
