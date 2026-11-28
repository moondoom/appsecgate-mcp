"""AG-9: action log (NDJSON) и audit push server-agent."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from appsecgate_agent.action_log import ActionLog
from appsecgate_agent.audit_push import push_action_log
from appsecgate_agent.cli import main
from appsecgate_agent.runner import run_report


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def call(self, tool: str, arguments: dict | None = None) -> dict:
        self.calls.append(tool)
        if tool.startswith("scan_"):
            return {"summary": {"total": 0}, "findings": []}
        return {"should_fail": False, "recommended_action": "proceed"}


async def test_runner_records_action_log():
    result = await run_report(FakeClient(), scope="full", policy="warn")
    tools = [entry["tool"] for entry in result.action_log.entries]
    assert tools == ["scan_project", "check_gate"]
    for entry in result.action_log.entries:
        assert entry["status"] == "ok"
        assert entry["client_event_id"]
        assert entry["duration_sec"] >= 0
        assert entry["at"]
    assert result.action_log.run_id


def test_action_log_write_ndjson(tmp_path):
    log = ActionLog(scope="diff", policy="block")
    log.record("scan_diff", "ok", 0.5)
    log.record("check_gate", "ok", 0.1)
    target = tmp_path / "actions.ndjson"
    log.write_ndjson(target)
    log.write_ndjson(target)  # append-формат: повторная запись добавляет строки
    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    first = json.loads(lines[0])
    assert first["tool"] == "scan_diff"
    assert first["run_id"] == log.run_id


def _start_master():
    received: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            received.append(body)
            payload = json.dumps(
                {"project": "p1", "recorded": len(body["entries"]), "duplicates": 0}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, received


def test_push_action_log_to_master():
    server, received = _start_master()
    log = ActionLog(scope="diff", policy="block")
    log.record("scan_diff", "ok", 0.2)
    try:
        result = push_action_log(f"http://127.0.0.1:{server.server_port}", "key", log.entries)
    finally:
        server.shutdown()
    assert result["recorded"] == 1
    (payload,) = received
    assert payload["entries"][0]["tool"] == "scan_diff"


def test_cli_action_log_and_audit_push(tmp_path, monkeypatch, capsys):
    async def fake_run(client, *, scope, policy):
        return await run_report(FakeClient(), scope=scope, policy=policy)

    monkeypatch.setattr("appsecgate_agent.cli.run_report", fake_run)
    server, received = _start_master()
    action_log = tmp_path / "actions.ndjson"
    try:
        code = main(
            [
                "--mcp-command",
                "fake",
                "--scope",
                "full",
                "--action-log",
                str(action_log),
                "--master-url",
                f"http://127.0.0.1:{server.server_port}",
                "--api-key",
                "key",
            ]
        )
    finally:
        server.shutdown()
    assert code == 0
    lines = action_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert len(received) == 1
    assert "audit push recorded=2" in capsys.readouterr().err


def test_cli_audit_push_failure_is_fail_soft(tmp_path, monkeypatch, capsys):
    async def fake_run(client, *, scope, policy):
        return await run_report(FakeClient(), scope=scope, policy=policy)

    monkeypatch.setattr("appsecgate_agent.cli.run_report", fake_run)
    code = main(
        [
            "--mcp-command",
            "fake",
            "--master-url",
            "http://127.0.0.1:1",
            "--api-key",
            "key",
        ]
    )
    assert code == 0  # отчёт сформирован; push — fail-soft с warning
    assert "audit push failed" in capsys.readouterr().err
