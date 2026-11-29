"""AP-0 (ADR-0022 §13): no_scan/stale_scan guards в check_gate и
compatibility metadata в get_config — на реальных scan/gate тулах."""

from __future__ import annotations

import subprocess

import pytest

from appsecgate_mcp import MCP_CONTRACT_VERSION, __version__
from appsecgate_mcp.config.models import Config
from appsecgate_mcp.models.finding import ScannerError, ScanResult
from appsecgate_mcp.orchestration.coordinator import ScanCoordinator
from appsecgate_mcp.scanners.base import BaseScanner
from appsecgate_mcp.scanners.registry import ScannerRegistry
from appsecgate_mcp.server.session import SessionState
from appsecgate_mcp.server.tools import config as config_tool
from appsecgate_mcp.server.tools import gate as gate_tool
from appsecgate_mcp.server.tools import scan as scan_tool


class _NoopScanner(BaseScanner):
    name = "fake"

    async def is_available(self) -> bool:
        return True

    async def scan(self, files, mode):
        return []


def _git(repo, *args: str) -> None:
    subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    )


def _ensure(session: SessionState):
    async def ensure() -> SessionState:
        return session

    return ensure


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "t@t.t")
    _git(root, "config", "user.name", "t")
    (root / "a.py").write_text("x = 1\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "init")
    return root


@pytest.fixture
def state(repo, monkeypatch: pytest.MonkeyPatch) -> SessionState:
    session = SessionState()
    session.project_path = str(repo)
    session.config = Config()
    registry = ScannerRegistry()
    registry.register(_NoopScanner())
    session.coordinator = ScanCoordinator(session.config, registry, project_root=str(repo))
    monkeypatch.setattr(scan_tool, "ensure_session", _ensure(session))
    monkeypatch.setattr(gate_tool, "ensure_session", _ensure(session))
    monkeypatch.setattr(config_tool, "ensure_session", _ensure(session))
    return session


async def test_get_config_exposes_compatibility_versions(state: SessionState):
    response = await config_tool.get_config()

    assert response["server_version"] == __version__
    assert response["mcp_contract_version"] == MCP_CONTRACT_VERSION
    # Аддитивно: исходные поля конфига на месте.
    assert "network" in response and "gates" in response


async def test_gate_before_scan_is_no_scan(state: SessionState):
    response = await gate_tool.check_gate(scope="diff")

    assert response["can_complete"] is False
    assert response["incomplete"]["type"] == "no_scan"
    assert response["recommended_action"] == "rescan"
    assert response["should_fail"] is False


async def test_scan_then_gate_diff_is_complete(state: SessionState):
    from pathlib import Path

    Path(state.project_path, "a.py").write_text("x = 2\n")
    await scan_tool.scan_diff()

    response = await gate_tool.check_gate(scope="diff")

    assert response["can_complete"] is True
    assert response["incomplete"] is None
    assert response["recommended_action"] == "proceed"


async def test_edit_after_scan_makes_stale_and_rescan_restores(state: SessionState):
    from pathlib import Path

    target = Path(state.project_path, "a.py")
    target.write_text("x = 2\n")
    await scan_tool.scan_diff()

    target.write_text("x = 3\n")
    stale = await gate_tool.check_gate(scope="diff")
    assert stale["can_complete"] is False
    assert stale["incomplete"]["type"] == "stale_scan"
    assert stale["recommended_action"] == "rescan"

    await scan_tool.scan_diff()
    restored = await gate_tool.check_gate(scope="diff")
    assert restored["can_complete"] is True
    assert restored["incomplete"] is None


async def test_scope_isolation_file_scan_does_not_cover_diff(state: SessionState):
    response_file = await scan_tool.scan_file("a.py")
    assert "error" not in response_file

    assert (await gate_tool.check_gate(scope="file"))["can_complete"] is True
    diff_gate = await gate_tool.check_gate(scope="diff")
    assert diff_gate["can_complete"] is False
    assert diff_gate["incomplete"]["type"] == "no_scan"
    full_gate = await gate_tool.check_gate(scope="full")
    assert full_gate["incomplete"]["type"] == "no_scan"


async def test_file_scope_ignores_unrelated_git_change(state: SessionState):
    from pathlib import Path

    await scan_tool.scan_file("a.py")
    Path(state.project_path, "other.py").write_text("y = 1\n")

    assert (await gate_tool.check_gate(scope="file"))["can_complete"] is True


async def test_deleted_scanned_file_makes_stale(state: SessionState):
    from pathlib import Path

    target = Path(state.project_path, "a.py")
    target.write_text("x = 2\n")
    await scan_tool.scan_diff()

    target.unlink()
    response = await gate_tool.check_gate(scope="diff")
    assert response["incomplete"]["type"] == "stale_scan"


async def test_new_untracked_file_makes_diff_stale(state: SessionState):
    from pathlib import Path

    target = Path(state.project_path, "a.py")
    target.write_text("x = 2\n")
    await scan_tool.scan_diff()

    Path(state.project_path, "new.py").write_text("z = 1\n")
    response = await gate_tool.check_gate(scope="diff")
    assert response["incomplete"]["type"] == "stale_scan"


async def test_empty_valid_diff_is_complete(state: SessionState):
    output = await scan_tool.scan_diff()
    assert output["summary"]["total"] == 0

    response = await gate_tool.check_gate(scope="diff")
    assert response["can_complete"] is True
    assert response["incomplete"] is None


async def test_scanner_errors_are_incomplete_not_clean(state: SessionState):
    from pathlib import Path

    Path(state.project_path, "a.py").write_text("x = 2\n")
    result = ScanResult()
    result.meta.mode = "diff"
    result.meta.scanned_files = ["a.py"]
    result.meta.errors.append(ScannerError(scanner="semgrep", error="boom"))
    await scan_tool._register_scan(state, result)

    response = await gate_tool.check_gate(scope="diff")
    assert response["can_complete"] is False
    assert response["incomplete"]["type"] == "incomplete_scan"
    assert response["recommended_action"] == "rescan"


async def test_full_scope_stale_after_content_change(state: SessionState):
    from pathlib import Path

    await scan_tool.scan_project()
    assert (await gate_tool.check_gate(scope="full"))["can_complete"] is True

    Path(state.project_path, "a.py").write_text("x = 42\n")
    response = await gate_tool.check_gate(scope="full")
    assert response["incomplete"]["type"] == "stale_scan"

    await scan_tool.scan_project()
    assert (await gate_tool.check_gate(scope="full"))["can_complete"] is True
