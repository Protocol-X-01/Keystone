#!/usr/bin/env python3
"""Build a downloadable Keystone archive for the current OS and architecture."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
TOOLS = (
    ("keystone-vault", ROOT / "worm_vault.py"),
    ("keystone-locksmith", ROOT / "locksmith.py"),
)


def target_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"linux": "linux", "darwin": "darwin", "windows": "windows"}.get(system)
    if not arch or not os_name:
        raise SystemExit(f"unsupported platform {system}/{machine}")
    return f"{os_name}-{arch}"


def exe_name(name: str) -> str:
    return f"{name}.exe" if platform.system() == "Windows" else name


def run(cmd: list[str], **kwargs) -> None:
    subprocess.run(cmd, check=True, **kwargs)


def freeze(name: str, script: Path, work: Path) -> Path:
    dist = work / "freeze"
    build = work / "build" / name
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile",
        "--name", name,
        "--distpath", str(dist),
        "--workpath", str(build),
        "--specpath", str(work / "spec"),
        "--paths", str(ROOT),
        "--hidden-import", "worm_vault",
        "--collect-all", "boto3",
        "--collect-all", "botocore",
        "--collect-all", "azure.storage.blob",
        "--collect-all", "google.cloud.storage",
        str(script),
    ]
    run(cmd)
    built = dist / exe_name(name)
    if not built.exists():
        raise SystemExit(f"missing frozen binary {built}")
    return built


def smoke(pack: Path) -> None:
    vault = pack / exe_name("keystone-vault")
    locksmith = pack / exe_name("keystone-locksmith")
    run([str(vault), "--self-test"], cwd=pack)
    run([str(locksmith), "--scenario", "early", "--skip-lantern"], cwd=pack)


def archive(pack: Path, slug: str) -> Path:
    DIST.mkdir(exist_ok=True)
    if platform.system() == "Windows":
        out = DIST / f"{pack.name}.zip"
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(pack.rglob("*")):
                zf.write(path, path.relative_to(pack.parent))
    else:
        out = DIST / f"{pack.name}.tar.gz"
        if out.exists():
            out.unlink()
        with tarfile.open(out, "w:gz") as tf:
            tf.add(pack, arcname=pack.name)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (DIST / f"{out.name}.sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    print(f"wrote {out} ({slug})")
    return out


def main() -> int:
    version = os.environ.get("RELEASE_VERSION", "dev").lstrip("v")
    slug = target_name()
    pack = DIST / f"keystone-{version}-{slug}"
    work = DIST / f"work-{slug}"
    if pack.exists():
        shutil.rmtree(pack)
    if work.exists():
        shutil.rmtree(work)
    pack.mkdir(parents=True)
    work.mkdir(parents=True)
    for name, script in TOOLS:
        built = freeze(name, script, work)
        shutil.copy2(built, pack / exe_name(name))
        if platform.system() != "Windows":
            os.chmod(pack / exe_name(name), 0o755)
    shutil.copytree(ROOT / "bastion", pack / "rampart")
    for filename in ("LICENSE", "NOTICE", "README.md", "SECURITY.md"):
        src = ROOT / filename
        if src.exists():
            shutil.copy2(src, pack / filename)
    (pack / "DOWNLOAD.txt").write_text(
        "Keystone downloadable tools\n"
        "Run keystone-vault --self-test and keystone-locksmith --scenario early --skip-lantern.\n"
        "Cloud backup and restore use KEYSTONE_* environment variables. Previous CITADEL_* names still work.\n"
        "The bundled Rampart detection pack is in rampart/.\n",
        encoding="utf-8",
    )
    smoke(pack)
    archive(pack, slug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
