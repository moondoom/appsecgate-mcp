"""Build a deterministic Agent Pack release archive (stdlib only)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path

from pack.manifest import CompatibilityManifest

ROOT = Path(__file__).resolve().parent
EXCLUDED_DIRS = {"dist", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"}


def release_files() -> list[tuple[str, Path]]:
    packaged_license = ROOT / "LICENSE"
    license_path = packaged_license if packaged_license.is_file() else ROOT.parents[1] / "LICENSE"
    files = [("LICENSE", license_path)]
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix == ".pyc":
            continue
        relative = path.relative_to(ROOT)
        if relative.as_posix() == "LICENSE":
            continue
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        files.append((relative.as_posix(), path))
    return sorted(files)


def build_pack(output: Path, image_digest: str | None = None) -> str:
    manifest_path = ROOT / "manifest" / "compatibility.json"
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if image_digest is not None:
        manifest_data["image_digest"] = image_digest
    manifest = CompatibilityManifest.from_dict(manifest_data)
    manifest_bytes = (json.dumps(manifest_data, indent=2) + "\n").encode()
    prefix = f"agent-pack-{manifest.pack_version}"
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(output.name + ".tmp")
    with zipfile.ZipFile(tmp, "w") as archive:
        for name, source in release_files():
            info = zipfile.ZipInfo(f"{prefix}/{name}", (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            mode = 0o755 if source.stat().st_mode & stat.S_IXUSR else 0o644
            info.external_attr = mode << 16
            data = manifest_bytes if name == "manifest/compatibility.json" else source.read_bytes()
            archive.writestr(info, data)
    os.replace(tmp, output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".zip.sha256").write_text(
        f"{digest}  {output.name}\n", encoding="utf-8"
    )
    return digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-digest")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "dist" / "agent-pack-0.2.0.zip",
    )
    args = parser.parse_args()
    digest = build_pack(args.output, args.image_digest)
    print(f"{args.output}: sha256:{digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
