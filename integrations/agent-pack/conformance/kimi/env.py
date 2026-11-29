"""Shared harness environment for the Kimi conformance suite (stdlib only).

Every scenario runs in a disposable temp project. Docker is replaced by a
shim that answers ``docker inspect`` with the pinned manifest digest and
turns ``docker run`` into the fake/fixture MCP server process, so the real
subprocess path of setup/doctor is exercised without a daemon. A live Kimi
CLI is used only when actually present.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACK_ROOT = HERE.parents[1]
sys.path.insert(0, str(PACK_ROOT))

FAKE_MCP = PACK_ROOT / "tests" / "fake_mcp_server.py"
FIXTURE_MCP = HERE / "fixture_server.py"
MANIFEST = PACK_ROOT / "manifest" / "compatibility.json"
SETUP = PACK_ROOT / "scripts" / "setup"
DOCTOR = PACK_ROOT / "scripts" / "doctor"
KIMI_WRAPPER = PACK_ROOT / "clients" / "kimi"
SKILLS = PACK_ROOT / "skills"

_DOCKER_SHIM = """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if args and args[0] == "inspect":
    print("moondoom/appsecgate-mcp@" + os.environ["FAKE_IMAGE_DIGEST"])
    raise SystemExit(0)
if args and args[0] == "run":
    os.execvp(sys.executable, [sys.executable, os.environ["FAKE_MCP_SERVER"]])
raise SystemExit(1)
"""


class Harness:
    def __init__(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="kimi-conformance-"))
        self.project = self.tmp / "project"
        self.project.mkdir()
        (self.project / "app.py").write_text("print('hello')\n", encoding="utf-8")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        shim = self.bin / "docker"
        shim.write_text(_DOCKER_SHIM, encoding="utf-8")
        shim.chmod(0o755)
        digest = json.loads(MANIFEST.read_text(encoding="utf-8"))["image_digest"]
        home = self.tmp / "home"
        home.mkdir()
        self.env = dict(os.environ)
        self.env.update(
            {
                "FAKE_IMAGE_DIGEST": digest,
                "FAKE_MCP_SERVER": str(FAKE_MCP),
                "FAKE_MCP_MODE": "ok",
                "APPSECGATE_TRIVY_CACHE_DIR": str(self.tmp / "trivy-cache"),
                # Default pack state resolves under $HOME; keep it inside the
                # sandbox so runs never touch the real ~/.cache/appsecgate.
                "HOME": str(home),
                "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
            }
        )
        self.results: list[dict] = []

    def run(
        self,
        args: list[str],
        env_extra: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout: float = 180.0,
    ) -> subprocess.CompletedProcess:
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            args, capture_output=True, text=True, env=env, input=stdin, timeout=timeout
        )

    def record(self, name: str, status: str, details: str = "") -> None:
        assert status in ("pass", "fail", "skip", "known_gap")
        self.results.append({"name": name, "status": status, "details": details})

    def check(self, name: str, problems: list[str], details: str = "") -> None:
        self.record(name, "fail" if problems else "pass",
                    "; ".join(problems) if problems else details)

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
