"""Согласованность release-версий между пакетами и реестром (REL-020A).

Все артефакты одного релиза должны нести одну версию: pyproject каждого
пакета, ``__version__`` пакетов, Makefile defaults, docker-compose images
и ``server.json``. Проверка детерминированная, без сети.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _pyproject_version(rel: str) -> str:
    m = re.search(r'^version = "([^"]+)"', _read(rel), re.MULTILINE)
    assert m, f"version not found in {rel}"
    return m.group(1)


def _init_version(rel: str) -> str:
    m = re.search(r'^__version__ = "([^"]+)"', _read(rel), re.MULTILINE)
    assert m, f"__version__ not found in {rel}"
    return m.group(1)


def test_release_version_consistent() -> None:
    expected = _pyproject_version("mcp-server/pyproject.toml")

    assert _init_version("mcp-server/src/appsecgate_mcp/__init__.py") == expected
    assert _pyproject_version("appsecgate-master/pyproject.toml") == expected
    assert _init_version("appsecgate-master/src/appsecgate_master/__init__.py") == expected
    assert _pyproject_version("appsecgate-agent/pyproject.toml") == expected

    server_json = json.loads(_read("server.json"))
    assert server_json["version"] == expected
    assert server_json["packages"][0]["identifier"].endswith(f":{expected}")

    makefile = _read("Makefile")
    assert re.search(rf"^VERSION\s+\?= {re.escape(expected)}$", makefile, re.MULTILINE)
    assert re.search(rf"^MASTER_VERSION\s+\?= {re.escape(expected)}$", makefile, re.MULTILINE)

    for compose in (
        "docker-compose.yml",
        "docker-compose.dev.yml",
        "mcp-server/docker-compose.yml",
    ):
        text = _read(compose)
        for m in re.finditer(r"moondoom/appsecgate-(?:mcp|master):(\d+\.\d+\.\d+)", text):
            assert m.group(1) == expected, f"{compose}: {m.group(0)}"


def test_contract_version_semver() -> None:
    from appsecgate_mcp import MCP_CONTRACT_VERSION

    assert re.fullmatch(r"\d+\.\d+\.\d+", MCP_CONTRACT_VERSION)
