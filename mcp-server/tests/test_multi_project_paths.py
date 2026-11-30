"""Путевая валидация multi-project режима (ADR-0027 §3.2)."""

from __future__ import annotations

import pytest

from appsecgate_mcp.multiproject.errors import (
    PathOutsideAllowedRootError,
    PathValidationError,
)
from appsecgate_mcp.multiproject.paths import (
    canonicalize_path,
    is_within,
    paths_overlap,
    validate_project_path,
)


@pytest.fixture()
def root(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    return root


def test_canonicalize_rejects_empty_and_relative(tmp_path):
    with pytest.raises(PathValidationError):
        canonicalize_path("")
    with pytest.raises(PathValidationError):
        canonicalize_path("   ")
    with pytest.raises(PathValidationError):
        canonicalize_path("relative/dir")


def test_validate_ok_inside_root(root):
    project = root / "proj-a"
    project.mkdir()
    assert validate_project_path(str(project), (str(root),)) == str(project.resolve())


def test_validate_rejects_missing_and_non_directory(root):
    with pytest.raises(PathValidationError, match="does not exist"):
        validate_project_path(str(root / "missing"), (str(root),))
    file_path = root / "file.txt"
    file_path.write_text("x")
    with pytest.raises(PathValidationError, match="not a directory"):
        validate_project_path(str(file_path), (str(root),))


def test_validate_rejects_outside_root(root, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    with pytest.raises(PathOutsideAllowedRootError):
        validate_project_path(str(outside), (str(root),))


def test_validate_rejects_symlink_escape(root, tmp_path):
    target = tmp_path / "secret-target"
    target.mkdir()
    link = root / "link-out"
    link.symlink_to(target)
    with pytest.raises(PathOutsideAllowedRootError):
        validate_project_path(str(link), (str(root),))


def test_validate_allows_symlink_within_root(root):
    real = root / "real-proj"
    real.mkdir()
    link = root / "link-in"
    link.symlink_to(real)
    assert validate_project_path(str(link), (str(root),)) == str(real.resolve())


def test_validate_rejects_missing_allowed_root(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    with pytest.raises(PathValidationError, match="allowed_root is not a directory"):
        validate_project_path(str(project), (str(tmp_path / "nope"),))
    with pytest.raises(PathValidationError, match="allowed_roots is empty"):
        validate_project_path(str(project), ())


def test_is_within_and_overlap():
    assert is_within("/a/b/c", "/a/b")
    assert is_within("/a/b", "/a/b")
    assert not is_within("/a/bc", "/a/b")
    assert paths_overlap("/a/b", "/a/b/c")
    assert paths_overlap("/a/b/c", "/a/b")
    assert not paths_overlap("/a/x", "/a/y")
