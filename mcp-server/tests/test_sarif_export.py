"""Тесты SARIF-сериализатора (ADR-0024 MS-8a, §9 test plan).

Покрывает: severity mapping, матрицу включения/исключения статусов (§6),
fallback истёкших suppression, детерминированный байт-идентичный вывод,
структурную валидацию документа, secret-canary pass-through, единственный
partialFingerprints ключ, file-level находки и отсутствующие snippet,
экспорт импортированных `sarif:<name>` находок.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from appsecgate_mcp.exporter.sarif import (
    FINGERPRINT_KEY,
    SCHEMA_URI,
    ExportFinding,
    build_sarif,
    dump_sarif,
    parse_include,
    validate_output_path,
)


def _finding(**overrides) -> ExportFinding:
    base = {
        "fingerprint": "fp1",
        "rule_id": "rule.one",
        "severity": "high",
        "file_path": "src/app.py",
        "line_start": 3,
        "line_end": 5,
        "message": "desc",
        "snippet": "x = 1",
        "scanner": "semgrep",
        "category": "sast",
        "status": "SHOWN",
    }
    return ExportFinding(**(base | overrides))


def _results(doc: dict) -> list[dict]:
    return doc["runs"][0]["results"]


# ---------------------------------------------------------------------------
# Структурная валидация (вместо vendored-схемы — открытый вопрос ADR-0024 §10)
# ---------------------------------------------------------------------------
def test_document_structure():
    doc = build_sarif([_finding()])
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == SCHEMA_URI
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "AppSecGate"
    assert driver["version"]
    assert driver["informationUri"].startswith("https://")
    assert "startTimeUtc" not in run  # нет time-varying полей (§8)
    assert isinstance(driver["rules"], list)
    assert isinstance(run["results"], list)


def test_result_shape_and_fingerprint_key():
    doc = build_sarif([_finding()])
    (result,) = _results(doc)
    assert result["ruleId"] == "rule.one"
    assert result["partialFingerprints"] == {FINGERPRINT_KEY: "fp1"}
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/app.py"
    assert loc["region"]["startLine"] == 3
    assert loc["region"]["endLine"] == 5
    assert loc["region"]["snippet"]["text"] == "x = 1"
    props = result["properties"]
    assert props["appsecgate_status"] == "SHOWN"
    assert props["appsecgate_fp"] == "fp1"
    assert props["appsecgate_severity"] == "high"
    assert props["appsecgate_scanner"] == "semgrep"


# ---------------------------------------------------------------------------
# Severity mapping (§4) — все severities
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("severity", "level"),
    [
        ("critical", "error"),
        ("high", "error"),
        ("medium", "warning"),
        ("low", "note"),
        ("info", "none"),
    ],
)
def test_severity_mapping(severity: str, level: str):
    doc = build_sarif([_finding(severity=severity)])
    (result,) = _results(doc)
    assert result["level"] == level
    # Исходная severity сохранена (mapping не симметрично-lossless, §4).
    assert result["properties"]["appsecgate_severity"] == severity


# ---------------------------------------------------------------------------
# Матрица включения/исключения статусов (§6)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("status", ["SHOWN", "REOPENED", "POTENTIALLY_FIXED"])
def test_default_included_statuses(status: str):
    doc = build_sarif([_finding(status=status)])
    assert len(_results(doc)) == 1
    assert _results(doc)[0]["properties"]["appsecgate_status"] == status


@pytest.mark.parametrize("status", ["FIXED", "WONT_FIX"])
def test_default_excluded_terminal_statuses(status: str):
    doc = build_sarif([_finding(status=status)])
    assert _results(doc) == []


def test_local_suppressed_exported_by_default():
    finding = _finding(status="SUPPRESSED", suppression_scope="local", suppression_reason="ok")
    doc = build_sarif([finding])
    (result,) = _results(doc)
    assert result["properties"]["appsecgate_status"] == "SUPPRESSED"
    assert result["properties"]["appsecgate_suppression_scope"] == "local"
    assert result["properties"]["appsecgate_suppress_reason"] == "ok"
    assert result["level"] == "error"  # open finding: level по severity


@pytest.mark.parametrize("scope", ["ci", "global", None])
def test_nonlocal_suppressed_excluded_by_default(scope: str | None):
    finding = _finding(status="SUPPRESSED", suppression_scope=scope)
    assert _results(build_sarif([finding])) == []


def test_include_suppressed_exports_with_level_none():
    finding = _finding(status="SUPPRESSED", suppression_scope="global", suppression_reason="risk")
    doc = build_sarif([finding], include=frozenset({"suppressed"}))
    (result,) = _results(doc)
    assert result["level"] == "none"
    assert result["properties"]["appsecgate_status"] == "SUPPRESSED"
    assert result["properties"]["appsecgate_suppression_scope"] == "global"
    assert result["properties"]["appsecgate_suppress_reason"] == "risk"


def test_include_fixed_and_wont_fix():
    findings = [
        _finding(fingerprint="f1", status="FIXED"),
        _finding(fingerprint="f2", status="WONT_FIX", wont_fix_reason="by design"),
    ]
    doc = build_sarif(findings, include=frozenset({"fixed", "wont_fix"}))
    results = _results(doc)
    assert {r["partialFingerprints"][FINGERPRINT_KEY] for r in results} == {"f1", "f2"}
    assert all(r["level"] == "none" for r in results)
    statuses = {r["properties"]["appsecgate_status"] for r in results}
    assert statuses == {"FIXED", "WONT_FIX"}
    wf = next(r for r in results if r["properties"]["appsecgate_status"] == "WONT_FIX")
    assert wf["properties"]["appsecgate_wont_fix_reason"] == "by design"


def test_expired_suppression_falls_back_to_underlying_state():
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    expired = _finding(status="SUPPRESSED", suppression_scope="ci", suppression_expires_at=past)
    active = _finding(
        fingerprint="fp2",
        status="SUPPRESSED",
        suppression_scope="ci",
        suppression_expires_at=future,
    )
    doc = build_sarif([expired, active])
    (result,) = _results(doc)
    # Истёкший ci suppression → underlying SHOWN (§6), активный — исключён.
    assert result["properties"]["appsecgate_status"] == "SHOWN"
    assert "appsecgate_suppression_scope" not in result["properties"]


# ---------------------------------------------------------------------------
# Детерминизм (§8)
# ---------------------------------------------------------------------------
def test_deterministic_byte_identical_output():
    findings = [
        _finding(fingerprint="fp-b", rule_id="rule.b", file_path="b.py"),
        _finding(fingerprint="fp-a", rule_id="rule.a", file_path="a.py"),
        _finding(fingerprint="fp-a2", rule_id="rule.a", file_path="a.py", line_start=9),
    ]
    first = dump_sarif(build_sarif(findings))
    second = dump_sarif(build_sarif(findings))
    assert first == second
    doc = json.loads(first)
    keys = [
        (
            r["ruleId"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["partialFingerprints"][FINGERPRINT_KEY],
        )
        for r in doc["runs"][0]["results"]
    ]
    assert keys == sorted(keys)
    rule_ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(rule_ids)


def test_rule_entry_per_distinct_rule_id():
    findings = [
        _finding(fingerprint="f1", severity="low"),
        _finding(fingerprint="f2", severity="critical"),  # тот же rule_id
        _finding(fingerprint="f3", rule_id="rule.two"),
    ]
    doc = build_sarif(findings)
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["rule.one", "rule.two"]
    one = rules[0]
    assert one["defaultConfiguration"]["level"] == "error"  # max severity правила
    assert one["properties"]["appsecgate_scanner"] == "semgrep"
    assert one["properties"]["appsecgate_category"] == "sast"


# ---------------------------------------------------------------------------
# Redaction / file-level / импортированные находки (§5/§7)
# ---------------------------------------------------------------------------
def test_secret_canary_passthrough():
    """Redacted placeholder проходит как есть; экспорт не «де-редактирует» (§5)."""
    canary = _finding(snippet='token = "[REDACTED]"', message="hardcoded [REDACTED]")
    text = dump_sarif(build_sarif([canary]))
    assert "[REDACTED]" in text
    assert "AKIAIOSFODNN7EXAMPLE" not in text


def test_file_level_finding_and_missing_snippet():
    finding = _finding(line_start=1, line_end=1, snippet="", message="")
    (result,) = _results(build_sarif([finding]))
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 1
    assert "snippet" not in region  # отсутствующий snippet не выдумывается (§5)
    assert result["message"]["text"] == "rule.one"  # fallback без изобретения данных


def test_imported_sarif_scanner_property():
    finding = _finding(scanner="sarif:codeql", category="sast")
    (result,) = _results(build_sarif([finding]))
    assert result["properties"]["appsecgate_scanner"] == "sarif:codeql"
    assert result["partialFingerprints"] == {FINGERPRINT_KEY: "fp1"}


# ---------------------------------------------------------------------------
# --include валидация и output-path
# ---------------------------------------------------------------------------
def test_parse_include_validation():
    assert parse_include(None) == frozenset()
    assert parse_include("suppressed,fixed") == frozenset({"suppressed", "fixed"})
    with pytest.raises(ValueError):
        parse_include("suppressed,bogus")


def test_validate_output_path_rejects_inside_project(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    with pytest.raises(ValueError):
        validate_output_path(str(project), str(project / "out.sarif"))
    outside = validate_output_path(str(project), str(tmp_path / "out.sarif"))
    assert outside == str(tmp_path / "out.sarif")
