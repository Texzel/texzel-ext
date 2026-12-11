"""The package: `dist/<id>-<version>.tzx` (publishing.md, build contract K8, D10, M5).

A zip with the manifest, the code, the wheels, the files the manifest names and `SHA256SUMS`. Two builds of the same source give the same bytes:
entries are sorted and carry a fixed time.
"""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import zipfile
from pathlib import Path

from . import manifest as mf

FIXED_TIME = (2026, 1, 1, 0, 0, 0)
PLATFORMS = ("manylinux2014_x86_64", "manylinux2014_aarch64")
SKIP_DIRS = {".git", ".venv", "dist", "tests", "dev", "__pycache__", ".pytest_cache", ".claude", "node_modules"}


class PackageError(ValueError):
    pass


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _project_files(root: Path, man: dict) -> dict[str, bytes]:
    out: dict[str, bytes] = {mf.FILE_NAME: (root / mf.FILE_NAME).read_bytes()}
    if man.get("kind") == "code":
        base = root / "src" if (root / "src").is_dir() else root
        for p in sorted(base.rglob("*")):
            rel = p.relative_to(base)
            if p.is_file() and not (set(rel.parts) & SKIP_DIRS) and not p.name.endswith((".pyc", ".tzx", ".minisig")) and p.suffix in (".py", ".json", ".yaml", ".txt", ".md", ".html", ".css", ".js"):
                if base == root and rel.parts[0] in ("setup.py", "conftest.py"):
                    continue
                out[f"code/{rel.as_posix()}"] = p.read_bytes()
    for group in ("templates", "workflows"):
        for rel in (man.get("contents") or {}).get(group) or []:
            out[rel] = (root / rel).read_bytes()
    if man.get("icon") and (root / man["icon"]).is_file():
        out[man["icon"]] = (root / man["icon"]).read_bytes()
    return out


def fetch_wheels(requirements: list[str], dest: Path) -> list[Path]:
    """Download the dependency wheels for Python 3.12 on both machine types. Needs the network, so it is a separate step."""
    dest.mkdir(parents=True, exist_ok=True)
    for plat in PLATFORMS:
        subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:", "--python-version", "3.12", "--platform", plat, "--no-deps", "-d", str(dest), *requirements], check=True)
    return sorted(dest.glob("*.whl"))


def build(root: Path, out_dir: Path | None = None, wheels: list[Path] | None = None) -> tuple[Path, str]:
    """Make the package. Returns (path, sha256)."""
    root = Path(root)
    man = mf.load(root)
    files = _project_files(root, man)
    for w in wheels or []:
        files[f"wheels/{w.name}"] = w.read_bytes()
    sums = "".join(f"{sha256_bytes(b)}  {name}\n" for name, b in sorted(files.items()))
    files["SHA256SUMS"] = sums.encode()
    out_dir = Path(out_dir or root / "dist")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{man['id']}-{man['version']}.tzx"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(files):
            zi = zipfile.ZipInfo(name, FIXED_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, files[name])
    path.write_bytes(buf.getvalue())
    return path, sha256_bytes(buf.getvalue())


def read(data: bytes) -> tuple[dict, dict[str, bytes]]:
    """Open a package: check its SHA256SUMS and refuse unsafe names. Returns (manifest, files). Raises PackageError with a plain message."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise PackageError("This is not a Texzel package.") from e
    files: dict[str, bytes] = {}
    for info in z.infolist():
        n = info.filename
        if n.startswith("/") or ".." in Path(n).parts or info.is_dir():
            if info.is_dir():
                continue
            raise PackageError(f"The package has an unsafe file name: {n}")
        files[n] = z.read(info)
    if mf.FILE_NAME not in files:
        raise PackageError("manifest_missing: the package has no texzel-extension.yaml.")
    if "SHA256SUMS" not in files:
        raise PackageError("The package has no SHA256SUMS.")
    listed = {}
    for line in files["SHA256SUMS"].decode().splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    for name, b in files.items():
        if name != "SHA256SUMS" and listed.get(name) != sha256_bytes(b):
            raise PackageError(f"The file {name} does not match SHA256SUMS.")
    if set(listed) != set(files) - {"SHA256SUMS"}:
        raise PackageError("SHA256SUMS does not list the same files as the package.")
    return mf.parse(files[mf.FILE_NAME].decode()), files
