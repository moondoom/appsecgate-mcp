"""Minimal semver-ish version parsing and bounded-range checks (stdlib only)."""

from __future__ import annotations

import re

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.\-]+)?$")
_CLAUSE_RE = re.compile(r"^(>=|<=|==|!=|>|<)\s*(\d+\.\d+\.\d+)\s*$")


class VersionError(ValueError):
    pass


def parse_version(text: str) -> tuple[int, int, int]:
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise VersionError(f"invalid version: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


_OPS = {
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
}


def in_range(version: str, range_spec: str) -> bool:
    """Check version against a comma-separated bounded range like '>=0.1.0,<0.3.0'."""
    v = parse_version(version)
    clauses = [c.strip() for c in range_spec.split(",") if c.strip()]
    if not clauses:
        raise VersionError("empty version range")
    for clause in clauses:
        m = _CLAUSE_RE.match(clause)
        if not m:
            raise VersionError(f"invalid range clause: {clause!r}")
        if not _OPS[m.group(1)](v, parse_version(m.group(2))):
            return False
    return True
