"""The package: `dist/<id>-<version>.tzx` (publishing.md, build contract K8, D10, M5).

A zip with the manifest, the code, the wheels, the files the manifest names and `SHA256SUMS`. Two builds of the same source give the same bytes:
entries are sorted and carry a fixed time.
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import manifest as mf, scanmods

FIXED_TIME = (2026, 1, 1, 0, 0, 0)
PLATFORMS = ("manylinux2014_x86_64", "manylinux2014_aarch64")
PYTHONS = ("3.12", "3.13")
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


def project_files(root: Path, man: dict | None = None) -> dict[str, bytes]:
    """The files that `build` puts in the package, by package name (no wheels, no SHA256SUMS). `texzel_ext.scan` reads a project folder through this."""
    root = Path(root)
    return _project_files(root, man if man is not None else mf.load(root))


@dataclass
class WheelPlan:
    """What `fetch_wheels` found: the wheels to put in the package, and the wheels it left out because the SDK supplies them."""

    keep: list[Path] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (file name, why)
    swapped: list[tuple[str, str]] = field(default_factory=list)  # (a compiled wheel that was left out, the pure Python wheel of the same version that took its place)

    def lines(self) -> list[str]:
        out = [f"Wheels in the package ({len(self.keep)}):"]
        out += [f"  {p.name}  {p.stat().st_size / 1024:.0f} KB" for p in self.keep] or ["  none"]
        if self.skipped:
            out.append(f"Left out, because the SDK supplies them ({len(self.skipped)}):")
            out += [f"  {n}  {why}" for n, why in self.skipped]
        if self.swapped:
            out.append(f"Pure Python wheel used in place of a compiled one ({len(self.swapped)}):")
            out += [f"  {new}  instead of {old}" for old, new in self.swapped]
        return out


def _wheel_dist(path: Path) -> tuple[str, str]:
    """(normalised distribution name, version) of a wheel file name."""
    parts = path.name.removesuffix(".whl").split("-")
    return re.sub(r"[-_.]+", "-", parts[0]).lower(), parts[1] if len(parts) > 1 else ""


def _pure_twin(key: tuple[str, str], stage: Path, run, pip: list[str]) -> Path | None:
    """The pure Python wheel (`py3-none-any`) that PyPI publishes for the same library and version, or None. A library with an optional compiled part often publishes one next to
    its compiled wheels, and `pip download` picks the compiled one first. Only a wheel of the same name and version with no compiled file and no platform tag is taken."""
    from . import scan
    name, version = key
    if not version:
        return None
    try:
        run([*pip, "download", "--no-deps", "--only-binary=:all:", "--abi", "none", "--platform", "any", "--python-version", PYTHONS[0], "-d", str(stage), f"{name}=={version}"],
            check=True, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError):
        return None
    for p in sorted(stage.glob("*.whl")):
        if _wheel_dist(p) == key and not scan.wheel_compiled(p.name, p.read_bytes()):
            return p
    return None


def fetch_wheels(requirements: list[str], dest: Path, *, run=subprocess.run, pip: list[str] | None = None) -> WheelPlan:
    """Download the wheels of the requirements and of their dependencies, for Python 3.12 and 3.13 on both machine types, and say what goes in the package.
    A wheel is left out when the SDK or one of its dependencies already supplies a top level name of it (it would replace the supplied one). A wheel with compiled
    code is replaced by the pure Python wheel (`py3-none-any`) of the same library and version when PyPI publishes one. When it does not, the build stops, because Texzel
    does not load compiled code and never uses the pure part of a compiled wheel. Needs the network, so it is a separate step. `run` and `pip` are for tests."""
    from . import scan
    pip = pip or [sys.executable, "-m", "pip"]
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    found: dict[str, Path] = {}
    with tempfile.TemporaryDirectory(prefix="texzel-wheels-") as tmp:
        for py in PYTHONS:
            for plat in PLATFORMS:
                stage = Path(tmp) / f"{py}-{plat}"
                cmd = [*pip, "download", "--only-binary=:all:", "--python-version", py, "--platform", plat, "-d", str(stage), *requirements]
                try:
                    run(cmd, check=True, capture_output=True, text=True)
                except FileNotFoundError as e:
                    raise PackageError("pip is not installed. Install it with: python -m ensurepip") from e
                except subprocess.CalledProcessError as e:
                    why = ((e.stderr or "").strip().splitlines() or ["pip stopped."])[-1]
                    raise PackageError(f"Texzel could not get wheels for {' '.join(requirements)} for Python {py} on {plat}. {why}") from e
                for p in sorted(stage.glob("*.whl")):
                    found.setdefault(p.name, p)
        versions: dict[str, set[str]] = {}
        for p in found.values():
            name, version = _wheel_dist(p)
            versions.setdefault(name, set()).add(version)
        mixed = {n: v for n, v in versions.items() if len(v) > 1}
        if mixed:
            raise PackageError("These libraries need a different version for Python 3.12 and 3.13: " + ", ".join(f"{n} ({', '.join(sorted(v))})" for n, v in sorted(mixed.items()))
                               + ". Pin one version of each in the requirements.")
        plan = WheelPlan()
        refused: list[str] = []
        twins: dict[tuple[str, str], Path | None] = {}  # one try for each library: the pure wheel that PyPI may publish next to the compiled ones
        for fname, p in sorted(found.items()):
            data = p.read_bytes()
            tops = scan.wheel_import_names(data)
            supplied = sorted(tops & scanmods.SDK_SUPPLIED)
            if supplied:
                plan.skipped.append((fname, f"supplies {', '.join(supplied)}"))
                continue
            compiled = scan.wheel_compiled(fname, data)
            if compiled:
                key = _wheel_dist(p)
                if key not in twins:
                    twins[key] = _pure_twin(key, Path(tmp) / f"twin-{len(twins)}", run, pip)
                twin = twins[key]
                if twin is None:
                    refused.append(f"{fname}: {scan.compiled_wheel_text(fname, compiled)}")
                else:
                    plan.swapped.append((fname, twin.name))
                    plan.keep.append(twin)
                continue
            plan.keep.append(p)
        if refused:
            raise PackageError("; ".join(refused))
        plan.keep = sorted({q.name: q for q in plan.keep}.values(), key=lambda q: q.name)  # one file for each name
        for i, p in enumerate(plan.keep):
            shutil.copyfile(p, dest / p.name)
            plan.keep[i] = dest / p.name
    return plan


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
