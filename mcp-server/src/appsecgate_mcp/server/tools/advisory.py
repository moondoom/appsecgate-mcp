"""Advisory-тулы: submit_triage_summary / submit_project_summary / submit_assessment / get_pattern_library.

ADR-0011 §6/§8. Всё здесь — advisory (`advisory: true`): LLM-выходы хранятся
для сравнения моделей и трендов, но НИКОГДА не влияют на детерминированный
verdict (инвариант §3). Вход валидируется схемой: `evidence_refs` — только
`{file, line}` (prompt-injection защита, §11), код/секреты не принимаются
(инвариант №4). Только локальная запись (инвариант №2).
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from appsecgate_mcp.server.app import mcp
from appsecgate_mcp.server.logging_utils import _log_tool
from appsecgate_mcp.server.tools.common import resolve_session as ensure_session
from appsecgate_mcp.sync.pull import _pattern_cache_path

_MAX_SUMMARY_CHARS = 4000
_MAX_ASSESSMENTS = 50


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TriageSummaryInput(_Strict):
    """Advisory-триаж прогона (ADR-0011 §6.1)."""

    model: str | None = None
    findings_triaged: int = Field(default=0, ge=0)
    fp_count: int = Field(default=0, ge=0)
    tp_count: int = Field(default=0, ge=0)
    suspicious_no_context: int = Field(default=0, ge=0)
    verdict_llm: Literal["clean", "issues", "blocked"] | None = None


class ProjectSummaryInput(_Strict):
    """Advisory-описание проекта (ADR-0011 §6.2)."""

    model: str | None = None
    summary: str = ""
    languages_detected: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("summary")
    @classmethod
    def _cap_summary(cls, value: str) -> str:
        if len(value) > _MAX_SUMMARY_CHARS:
            raise ValueError(f"summary exceeds {_MAX_SUMMARY_CHARS} chars")
        return value


class EvidenceRef(_Strict):
    """Ссылка на доказательство: только путь и строка, без кода (§11)."""

    file: str
    line: int = Field(ge=1)


class AssessmentItem(_Strict):
    """Оценка одного security-паттерна (ADR-0011 §6.3)."""

    pattern_id: str
    status: Literal["pass", "fail", "partial", "not_applicable", "unsure"]
    source: Literal["llm", "deterministic"] = "llm"
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


def _validation_error(exc: ValidationError) -> dict[str, Any]:
    first = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(p) for p in first.get("loc", ())) or "<root>"
    return {"status": "error", "reason": f"invalid summary: {loc}: {first.get('msg', exc)}"}


async def _known_run(state: Any, scan_run_id: str) -> dict[str, Any] | None:
    if state.scan_runs_store is None or state.scan_advisories_store is None:
        return None
    return await state.scan_runs_store.get(scan_run_id)


@mcp.tool()
@_log_tool
async def submit_triage_summary(
    scan_run_id: str, summary: dict[str, Any], project_id: str | None = None
) -> dict[str, Any]:
    """Submit advisory LLM triage summary for a scan run (never affects verdict)."""
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    run = await _known_run(state, scan_run_id)
    if run is None:
        return {"status": "error", "reason": f"unknown scan_run_id: {scan_run_id}"}
    try:
        parsed = TriageSummaryInput.model_validate(summary)
    except ValidationError as exc:
        return _validation_error(exc)
    await state.scan_advisories_store.put_triage_summary(
        scan_run_id,
        model=parsed.model or run.get("llm_model"),
        findings_triaged=parsed.findings_triaged,
        fp_count=parsed.fp_count,
        tp_count=parsed.tp_count,
        suspicious_no_context=parsed.suspicious_no_context,
        verdict_llm=parsed.verdict_llm,
    )
    return {"status": "recorded", "advisory": True, "scan_run_id": scan_run_id}


@mcp.tool()
@_log_tool
async def submit_project_summary(
    scan_run_id: str, summary: dict[str, Any], project_id: str | None = None
) -> dict[str, Any]:
    """Submit advisory LLM project description for a scan run (LWW per run)."""
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    run = await _known_run(state, scan_run_id)
    if run is None:
        return {"status": "error", "reason": f"unknown scan_run_id: {scan_run_id}"}
    try:
        parsed = ProjectSummaryInput.model_validate(summary)
    except ValidationError as exc:
        return _validation_error(exc)
    await state.scan_advisories_store.put_project_summary(
        scan_run_id,
        model=parsed.model or run.get("llm_model"),
        summary=parsed.summary,
        languages_detected=parsed.languages_detected,
        frameworks=parsed.frameworks,
        confidence=parsed.confidence,
    )
    return {"status": "recorded", "advisory": True, "scan_run_id": scan_run_id}


@mcp.tool()
@_log_tool
async def submit_assessment(
    scan_run_id: str, assessments: list[dict[str, Any]], project_id: str | None = None
) -> dict[str, Any]:
    """Submit advisory pattern assessments (one per pattern; dedup by pattern_id)."""
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    run = await _known_run(state, scan_run_id)
    if run is None:
        return {"status": "error", "reason": f"unknown scan_run_id: {scan_run_id}"}
    if len(assessments) > _MAX_ASSESSMENTS:
        return {"status": "error", "reason": f"too many assessments: max {_MAX_ASSESSMENTS}"}
    try:
        parsed = [AssessmentItem.model_validate(item) for item in assessments]
    except ValidationError as exc:
        return _validation_error(exc)
    await state.scan_advisories_store.put_assessments(
        scan_run_id, [item.model_dump(mode="json") for item in parsed]
    )
    return {
        "status": "recorded",
        "advisory": True,
        "scan_run_id": scan_run_id,
        "recorded": len(parsed),
    }


@mcp.tool()
@_log_tool
async def get_pattern_library(project_id: str | None = None) -> dict[str, Any]:
    """Return the local pattern library cache (last sync with master, ADR-0011 §7.1)."""
    await (ensure_session() if project_id is None else ensure_session(project_id))
    cache = _pattern_cache_path()
    if not cache.is_file():
        return {"status": "ok", "patterns": [], "cache": "missing"}
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "reason": f"pattern cache unreadable: {exc}"}
    patterns = data.get("patterns", data) if isinstance(data, dict) else data
    if not isinstance(patterns, list):
        return {"status": "error", "reason": "pattern cache has unexpected shape"}
    return {"status": "ok", "patterns": patterns, "cache": "present"}
