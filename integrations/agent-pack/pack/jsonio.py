"""Atomic JSON IO with backup/restore for setup transactions."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


class JsonIoError(Exception):
    """Raised on unreadable or invalid JSON configuration."""


def read_json(path: Path) -> dict:
    """Read a JSON object file. Missing file returns an empty dict."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JsonIoError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise JsonIoError(f"{path}: top-level JSON value must be an object")
    return data


def _dump(data: dict) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def atomic_write_json(path: Path, data: dict) -> None:
    """Write JSON atomically: temp file in the same directory + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(_dump(data))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@dataclass
class BackupSet:
    """Backups of exactly the files a setup transaction touches."""

    backup_dir: Path
    entries: dict[str, str | None] = field(default_factory=dict)

    def capture(self, path: Path) -> None:
        key = str(path)
        if key in self.entries:
            return
        if path.exists():
            dest = self.backup_dir / f"{len(self.entries):04d}.bak"
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
            self.entries[key] = str(dest)
        else:
            self.entries[key] = None  # file did not exist before the transaction

    def restore(self) -> list[str]:
        """Restore only the captured files. Returns a list of failures."""
        failures: list[str] = []
        for key, dest in self.entries.items():
            target = Path(key)
            try:
                if dest is None:
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, target)
            except OSError as exc:
                failures.append(f"{key}: {exc}")
        return failures
