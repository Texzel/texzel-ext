"""Helpers for the scan and repo tests. Every key is made fresh in a temporary folder and thrown away. No real key is used."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from texzel_ext import package, signing

MANIFEST = """schema: 1
id: {id}
name: Demo
version: {version}
summary: A test extension.
kind: code
texzel: ">=0.2"
author: {{name: Test, url: "https://github.com/test"}}
licence: Apache-2.0
source: https://github.com/test/demo
entry: demo:ext
events:
  task.confirmed: 1
{extra}permissions:
  {permissions}
"""
HEADER = "from texzel_ext import Extension\n\next = Extension()\n\n\n" "@ext.on(\"task.confirmed\")\ndef on_task(ctx, event):\n    pass\n"


def make_project(folder: Path, code: str = "", *, ext_id: str = "io.github.test.demo", version: str = "1.0.0", permissions: str = "data: [tasks:read]", extra: str = "",
                 files: dict[str, bytes] | None = None) -> Path:
    """A project folder with `src/demo/__init__.py` (the header and `code`), a manifest and the `files` (path to bytes) next to the code."""
    root = folder / f"project-{ext_id}-{version}"
    (root / "src" / "demo").mkdir(parents=True, exist_ok=True)
    (root / "texzel-extension.yaml").write_text(MANIFEST.format(id=ext_id, version=version, permissions=permissions, extra=extra))
    (root / "src" / "demo" / "__init__.py").write_text(HEADER + code)
    for name, data in (files or {}).items():
        target = root / "src" / "demo" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return root


@dataclass
class Key:
    secret: Path
    public: str


def make_key(folder: Path, name: str) -> Key:
    folder.mkdir(parents=True, exist_ok=True)
    signing.keygen(folder / f"{name}.key", folder / f"{name}.pub", "")
    return Key(folder / f"{name}.key", signing.key_text_for_index(folder / f"{name}.pub"))


def build_and_sign(root: Path, key: Key, out: Path) -> tuple[Path, Path, str]:
    """Package the project and sign it. Returns (tzx, minisig, sha256)."""
    tzx, digest = package.build(root, out)
    man = package.read(tzx.read_bytes())[0]
    sig = signing.sign_file(tzx, key.secret, "", signing.trusted_comment(man["id"], man["version"], digest))
    return tzx, sig, digest


@pytest.fixture
def keys(tmp_path) -> Path:
    return tmp_path / "keys"
