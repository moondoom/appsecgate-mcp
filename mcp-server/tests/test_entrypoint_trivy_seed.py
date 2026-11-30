"""Тесты entrypoint-материализации Trivy DB из сжатого seed-архива (IMG-1/B9).

Прогоняют реальный ``scripts/entrypoint.sh`` через bash на tmp-каталогах:
cold start, warm start, checksum mismatch (fail-soft), очистка частичной
распаковки, конкурентные первые старты (flock), upgrade по версии seed,
legacy-формат распакованного seed-каталога и наличие Java DB
(``WITH_JAVA_DB=true``).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ENTRYPOINT = (Path(__file__).resolve().parent.parent / "scripts" / "entrypoint.sh").resolve()

pytestmark = pytest.mark.skipif(not ENTRYPOINT.exists(), reason="entrypoint.sh not found")


def _make_seed(seed_dir: Path, *, with_java_db: bool = False, db_bytes: bytes = b"db-v1") -> Path:
    """Создаёт seed-каталог в формате образа: tar.gz + .sha256 + seed-version."""
    staging = seed_dir.parent / f"{seed_dir.name}-staging"
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "db").mkdir(parents=True)
    (staging / "db" / "trivy.db").write_bytes(db_bytes)
    (staging / "db" / "metadata.json").write_text(
        '{"UpdatedAt": "2026-11-01T00:00:00Z"}', encoding="utf-8"
    )
    if with_java_db:
        (staging / "java-db").mkdir(parents=True)
        (staging / "java-db" / "metadata.json").write_text("{}", encoding="utf-8")
    seed_dir.mkdir(parents=True, exist_ok=True)
    archive = seed_dir / "trivy-db.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for entry in sorted(staging.rglob("*")):
            tar.add(entry, arcname=entry.relative_to(staging))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (seed_dir / "trivy-db.tar.gz.sha256").write_text(
        f"{digest}  trivy-db.tar.gz\n", encoding="utf-8"
    )
    (seed_dir / "seed-version").write_text(f"{digest}\n", encoding="utf-8")
    return archive


def _run_entrypoint(cache_dir: Path, seed_dir: Path, *cmd: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "TRIVY_CACHE_DIR": str(cache_dir),
        "APPSECGATE_TRIVY_DB_SEED": str(seed_dir),
    }
    return subprocess.run(
        ["bash", str(ENTRYPOINT), *cmd],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_cold_start_materializes_db(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"

    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "db" / "trivy.db").read_bytes() == b"db-v1"
    assert (cache / "db" / "metadata.json").exists()
    # Маркер версии записан и равен версии seed.
    assert (cache / ".seed-version").read_bytes() == (seed / "seed-version").read_bytes()
    # Временные каталоги распаковки убраны.
    assert not list(cache.glob(".seed-extract.*"))


def test_warm_start_does_not_reextract(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"
    assert _run_entrypoint(cache, seed, "true").returncode == 0

    # Пользовательские изменения БД не затираются повторным стартом.
    (cache / "db" / "trivy.db").write_bytes(b"user-updated")
    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "db" / "trivy.db").read_bytes() == b"user-updated"


def test_checksum_mismatch_is_fail_soft(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"
    (seed / "trivy-db.tar.gz.sha256").write_text(f"{'0' * 64}  trivy-db.tar.gz\n", encoding="utf-8")

    result = _run_entrypoint(cache, seed, "true")

    # Сервер стартует несмотря на битый seed; БД не опубликована.
    assert result.returncode == 0, result.stderr
    assert "checksum mismatch" in result.stderr
    assert not (cache / "db" / "trivy.db").exists()
    assert not list(cache.glob(".seed-extract.*"))


def test_corrupt_archive_cleans_partial_extraction(tmp_path: Path):
    seed = tmp_path / "seed"
    archive = _make_seed(seed)
    cache = tmp_path / "cache"
    # Архив битый, но sha256 пересчитан под него → доходит до распаковки.
    archive.write_bytes(b"not a gzip stream")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (seed / "trivy-db.tar.gz.sha256").write_text(f"{digest}  trivy-db.tar.gz\n", encoding="utf-8")

    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert "extraction failed" in result.stderr
    assert not (cache / "db" / "trivy.db").exists()
    assert not list(cache.glob(".seed-extract.*"))


def test_concurrent_first_starts(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"

    procs = [
        subprocess.Popen(  # noqa: S603
            ["bash", str(ENTRYPOINT), "true"],
            env={
                **os.environ,
                "TRIVY_CACHE_DIR": str(cache),
                "APPSECGATE_TRIVY_DB_SEED": str(seed),
            },
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(6)
    ]
    for proc in procs:
        _, stderr = proc.communicate(timeout=120)
        assert proc.returncode == 0, stderr

    assert (cache / "db" / "trivy.db").read_bytes() == b"db-v1"
    assert not list(cache.glob(".seed-extract.*"))


def test_seed_version_upgrade_reextracts(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"
    assert _run_entrypoint(cache, seed, "true").returncode == 0

    # Новый образ: другой seed (другая версия БД) → пересев нашей копии.
    _make_seed(seed, db_bytes=b"db-v2")
    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "db" / "trivy.db").read_bytes() == b"db-v2"
    assert (cache / ".seed-version").read_bytes() == (seed / "seed-version").read_bytes()


def test_db_without_marker_is_not_overwritten(tmp_path: Path):
    """БД, засеянная не нами (нет маркера), не заменяется новым seed."""
    seed = tmp_path / "seed"
    _make_seed(seed)
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True)
    (cache / "db" / "trivy.db").write_bytes(b"online-synced")

    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "db" / "trivy.db").read_bytes() == b"online-synced"


def test_java_db_materialized_when_present(tmp_path: Path):
    seed = tmp_path / "seed"
    _make_seed(seed, with_java_db=True)
    cache = tmp_path / "cache"

    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "java-db" / "metadata.json").exists()


def test_legacy_unpacked_seed_dir_still_supported(tmp_path: Path):
    seed = tmp_path / "seed"
    (seed / "db").mkdir(parents=True)
    (seed / "db" / "trivy.db").write_bytes(b"legacy")
    cache = tmp_path / "cache"

    result = _run_entrypoint(cache, seed, "true")

    assert result.returncode == 0, result.stderr
    assert (cache / "db" / "trivy.db").read_bytes() == b"legacy"


def test_missing_seed_is_noop_and_execs(tmp_path: Path):
    cache = tmp_path / "cache"
    result = _run_entrypoint(cache, tmp_path / "nope", "sh", "-c", "echo started")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "started"
    assert not cache.exists()
