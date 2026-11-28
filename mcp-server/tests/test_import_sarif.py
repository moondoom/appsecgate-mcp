"""Тесты SARIF-импорта (ADR-0021 §8): парсинг, маппинг, skip-учёт, CLI.

Покрывает: таблицу маппинга severity, идемпотентный re-import, учёт
отклонённых результатов, redaction сниппетов, стабильность fingerprint,
multi-run файлы, защиту native-находок от чужого negative-merge.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from appsecgate_mcp.config.models import Config
from appsecgate_mcp.importer.cli import import_main
from appsecgate_mcp.importer.sarif import (
    SarifParseError,
    load_sarif,
    map_run,
    scanner_names,
)
from appsecgate_mcp.models.finding import Category
from appsecgate_mcp.normalization.fingerprint import FingerprintGenerator

FIXTURES = Path(__file__).parent / "fixtures" / "sarif"
SEVERITY_MAP = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "app.py").write_text("x = 1\nassert x > 0\n", encoding="utf-8")
    (proj / "src" / "runner.py").write_text("import subprocess\n", encoding="utf-8")
    (proj / "src" / "config.py").write_text("aws_key = 'x'\n", encoding="utf-8")
    return proj


def _run_import(proj: Path, data: Path, report: Path, *extra: str) -> int:
    return import_main(
        [
            "--format",
            "sarif",
            "--scanner",
            "bandit",
            "--project",
            str(proj),
            "--data-dir",
            str(data),
            *extra,
            str(report),
        ]
    )


def _rows(data: Path) -> list[dict]:
    db = sqlite3.connect(f"file:{data}/shown_findings.db?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute("SELECT * FROM shown_findings ORDER BY rule_id")]
    db.close()
    return rows


def _context_rows(data: Path) -> list[dict]:
    db = sqlite3.connect(f"file:{data}/shown_findings.db?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute("SELECT * FROM finding_context")]
    db.close()
    return rows


# ---------------------------------------------------------------------------
# Парсинг и маппинг (unit)
# ---------------------------------------------------------------------------
def test_load_minimal_parses_runs_and_rules():
    report = load_sarif(FIXTURES / "minimal.sarif")
    assert len(report.sha256) == 64
    (run,) = report.runs
    assert run.driver_name == "Bandit"
    assert run.driver_version == "1.7.4"
    assert run.rules["B101"].default_level == "warning"
    assert run.rules["B101"].description == "Assert used"
    assert len(run.results) == 2


@pytest.mark.parametrize("content", ["not json{", '{"no_runs": 1}', '{"runs": {}}', '{"runs": []}'])
def test_load_malformed_raises(tmp_path: Path, content: str):
    bad = tmp_path / "bad.sarif"
    bad.write_text(content, encoding="utf-8")
    with pytest.raises(SarifParseError):
        load_sarif(bad)


def test_map_run_severity_mapping_defaults(tmp_path: Path):
    report = load_sarif(FIXTURES / "minimal.sarif")
    mapping = map_run(
        report.runs[0],
        scanner="sarif:bandit",
        category=Category.SAST,
        severity_map=SEVERITY_MAP,
        project_root=tmp_path,
    )
    by_rule = {f.rule_id: f for f in mapping.findings}
    assert by_rule["B101"].raw_severity == "low"  # note → low
    assert by_rule["B602"].raw_severity == "high"  # error → high
    assert not mapping.skips


def test_map_run_level_fallback_to_rule_default(tmp_path: Path):
    run = {
        "tool": {
            "driver": {
                "name": "T",
                "rules": [{"id": "R1", "defaultConfiguration": {"level": "error"}}],
            }
        },
        "results": [
            {
                "ruleId": "R1",
                "message": {"text": "no level"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}],
            },
            {
                "ruleId": "R2",
                "message": {"text": "no level, no rule"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "b.py"}}}],
            },
        ],
    }
    report = load_sarif(_write(tmp_path, {"runs": [run]}))
    mapping = map_run(
        report.runs[0],
        scanner="sarif:t",
        category=Category.SAST,
        severity_map=SEVERITY_MAP,
        project_root=tmp_path,
    )
    by_rule = {f.rule_id: f for f in mapping.findings}
    assert by_rule["R1"].raw_severity == "high"  # defaultConfiguration.level=error
    assert by_rule["R2"].raw_severity == "medium"  # SARIF default level=warning


def test_map_run_file_level_when_region_missing(tmp_path: Path):
    run = {
        "tool": {"driver": {"name": "T"}},
        "results": [
            {
                "ruleId": "R1",
                "message": {"text": "no region"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}],
            }
        ],
    }
    report = load_sarif(_write(tmp_path, {"runs": [run]}))
    mapping = map_run(
        report.runs[0],
        scanner="sarif:t",
        category=Category.SAST,
        severity_map=SEVERITY_MAP,
        project_root=tmp_path,
    )
    (finding,) = mapping.findings
    assert (finding.line_start, finding.line_end) == (1, 1)


def _write(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "case.sarif"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_normalize_uri_variants(tmp_path: Path):
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    run = {
        "tool": {"driver": {"name": "T"}},
        "results": [
            {
                "ruleId": "OK1",
                "message": {"text": "rel"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}}}],
            },
            {
                "ruleId": "OK2",
                "message": {"text": "file uri inside"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f"file://{proj}/src/b.py"}}}
                ],
            },
            {
                "ruleId": "OK3",
                "message": {"text": "encoded space"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": "src/my%20file.py"}}}
                ],
            },
        ],
    }
    report = load_sarif(_write(tmp_path, {"runs": [run]}))
    mapping = map_run(
        report.runs[0],
        scanner="sarif:t",
        category=Category.SAST,
        severity_map=SEVERITY_MAP,
        project_root=proj,
    )
    paths = {f.rule_id: f.file_path for f in mapping.findings}
    assert paths == {"OK1": "src/a.py", "OK2": "src/b.py", "OK3": "src/my file.py"}


def test_scanner_names_rules(tmp_path: Path):
    single = load_sarif(FIXTURES / "minimal.sarif")
    assert scanner_names(single, "bandit") == ["sarif:bandit"]
    distinct = load_sarif(FIXTURES / "multi_run.sarif")
    assert scanner_names(distinct, "x") == ["sarif:CodeQL", "sarif:Bandit"]
    same = load_sarif(FIXTURES / "multi_run_same_driver.sarif")
    assert scanner_names(same, "semgrep") == ["sarif:semgrep:0", "sarif:semgrep:1"]
    unnamed = load_sarif(
        _write(
            tmp_path,
            {
                "runs": [
                    {"tool": {"driver": {}}, "results": []},
                    {"tool": {"driver": {"name": "Solo"}}, "results": []},
                ]
            },
        )
    )
    assert scanner_names(unnamed, "base") == ["sarif:base:0", "sarif:Solo"]


def test_fingerprint_stable_across_mappings(tmp_path: Path):
    gen = FingerprintGenerator()
    fps = []
    for _ in range(2):
        report = load_sarif(FIXTURES / "minimal.sarif")
        mapping = map_run(
            report.runs[0],
            scanner="sarif:bandit",
            category=Category.SAST,
            severity_map=SEVERITY_MAP,
            project_root=tmp_path,
        )
        fps.append(
            sorted(gen.generate_for(f.rule_id, f.file_path, f.snippet) for f in mapping.findings)
        )
    assert fps[0] == fps[1]


def test_config_import_severity_map_validation():
    from pydantic import ValidationError

    cfg = Config.model_validate({"import": {"severity_map": {"error": "critical"}}})
    assert cfg.import_.severity_map == {"error": "critical"}
    with pytest.raises(ValidationError):
        Config.model_validate({"import": {"severity_map": {"bogus-level": "high"}}})
    with pytest.raises(ValidationError):
        Config.model_validate({"import": {"severity_map": {"error": "bogus-severity"}}})


# ---------------------------------------------------------------------------
# CLI import (интеграция с БД)
# ---------------------------------------------------------------------------
def test_import_minimal_writes_findings(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "minimal.sarif") == 0
    rows = _rows(data)
    # B101 (note → low) отфильтрован стандартным severity_threshold=medium —
    # pipeline неизменен для импорта (ADR-0021 §2); B602 (error → high) записан.
    assert [(r["rule_id"], r["scanner"], r["severity"], r["status"]) for r in rows] == [
        ("B602", "sarif:bandit", "high", "SHOWN"),
    ]
    assert all(r["category"] == "sast" for r in rows)
    contexts = _context_rows(data)
    assert len(contexts) == 1
    metadata = json.loads(contexts[0]["metadata_json"])
    assert metadata["sarif"]["tool_name"] == "Bandit"
    assert "file_sha256" not in metadata["sarif"]  # high-entropy — не пишем (redactor)


def test_import_low_severity_persists_with_lowered_threshold(tmp_path: Path):
    """note → low сохраняется, если проектный конфиг понижает severity_threshold."""
    proj = _project(tmp_path)
    conf = proj / ".appsecgate-mcp"
    conf.mkdir()
    (conf / "config.yaml").write_text(
        "scanners:\n  sast:\n    severity_threshold: low\n", encoding="utf-8"
    )
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "minimal.sarif") == 0
    rows = _rows(data)
    assert {r["rule_id"] for r in rows} == {"B101", "B602"}
    assert {r["severity"] for r in rows} == {"low", "high"}


def test_import_idempotent_reimport(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "minimal.sarif") == 0
    first = {r["fingerprint"] for r in _rows(data)}
    assert _run_import(proj, data, FIXTURES / "minimal.sarif") == 0
    rows = _rows(data)
    assert {r["fingerprint"] for r in rows} == first
    assert len(rows) == 1
    assert all(r["status"] == "SHOWN" for r in rows)


def test_import_reimport_marks_missing(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "minimal.sarif") == 0
    empty = json.loads((FIXTURES / "minimal.sarif").read_text(encoding="utf-8"))
    empty["runs"][0]["results"] = []
    empty_path = tmp_path / "empty.sarif"
    empty_path.write_text(json.dumps(empty), encoding="utf-8")
    assert _run_import(proj, data, empty_path) == 0
    rows = _rows(data)
    assert all(r["status"] == "POTENTIALLY_FIXED" for r in rows)


def test_import_skip_accounting(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "missing_locations.sarif") == 0
    out = capsys.readouterr().out
    assert "imported=0" in out
    assert "no_location=3" in out
    assert "no_rule=1" in out
    assert _rows(data) == []


def test_import_path_escape_rejected(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "path_escape.sarif") == 0
    out = capsys.readouterr().out
    assert "path_outside_root=3" in out
    assert _rows(data) == []


def test_import_malformed_exit2_no_write(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    bad = tmp_path / "bad.sarif"
    bad.write_text("not json{", encoding="utf-8")
    assert _run_import(proj, data, bad) == 2
    assert not (data / "shown_findings.db").exists()


def test_import_secret_snippet_redacted(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "secret_snippet.sarif") == 0
    (ctx,) = _context_rows(data)
    blob = ctx["snippet"] + ctx["message"]
    assert "AKIAIOSFODNN7EXAMPLE" not in blob
    assert "[REDACTED]" in blob


def test_import_multi_run_distinct_drivers(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "multi_run.sarif") == 0
    scanners = {r["scanner"] for r in _rows(data)}
    assert scanners == {"sarif:CodeQL", "sarif:Bandit"}


def test_import_multi_run_same_driver_indexed(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "multi_run_same_driver.sarif") == 0
    scanners = {r["scanner"] for r in _rows(data)}
    assert scanners == {"sarif:bandit:0", "sarif:bandit:1"}


def test_import_empty_run_zero_results(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    assert _run_import(proj, data, FIXTURES / "empty_run.sarif") == 0
    out = capsys.readouterr().out
    assert "imported=0" in out
    assert _rows(data) == []
