"""Make a repo with the template's own tool (`texzel-ext-repo-template/tools/build_repo.py`), with generated keys, and sign repo.json by hand for the cases the tool refuses to make."""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from conftest import Key, build_and_sign, make_key, make_project
from texzel_ext import repo as repolib, signing

TEMPLATE = Path(os.environ.get("TEXZEL_EXT_REPO_TEMPLATE") or Path(__file__).resolve().parents[2] / "texzel-ext-repo-template")
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "template_repo"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
BASE = "https://example.invalid/releases"
NOW = "2026-12-11T08:00:00Z"
EXT_ID = "io.github.test.demo"


def template_tools():
    """The template's `build_repo` and `add_version` modules, or None when the template folder is not next to this repo."""
    tools = TEMPLATE / "tools"
    if not (tools / "build_repo.py").is_file():
        return None
    sys.path.insert(0, str(tools))
    try:
        import add_version
        import build_repo
    finally:
        sys.path.remove(str(tools))
    return build_repo, add_version


def build_with_template(tmp: Path, *, versions=("1.0.0",), now: str = NOW, days: int | None = 30, previous: Path | None = None, repo_key: Key | None = None,
                        ext_key: Key | None = None, code: str = "") -> dict:
    """Build `repo.json` with the template's tool. Returns the pieces: site folder, artifacts folder, keys."""
    build_repo, add_version = template_tools()
    keys = tmp / "keys"
    repo_key = repo_key or make_key(keys, "repo")
    ext_key = ext_key or make_key(keys, "ext")
    root, artifacts = tmp / "repo", tmp / "artifacts"
    (root / "extensions").mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(exist_ok=True)
    (root / "repo.yaml").write_text(yaml.safe_dump({
        "format": 1, "name": "Test repo", "description": "A repo for tests.", "maintainer": {"name": "Test", "url": "https://github.com/test"},
        "homepage": "https://example.invalid/", "key": repo_key.public, **({"expires_days": days} if days is not None else {})}, sort_keys=False))
    for v in versions:
        project = make_project(tmp / f"p{v}", code, version=v)
        tzx, sig, _ = build_and_sign(project, ext_key, tmp / f"dist{v}")
        for f in (tzx, sig):
            shutil.copy(f, artifacts / f.name)
        add_version.add_version(root, tzx, artifact_url=f"{BASE}/{tzx.name}", signature_url=f"{BASE}/{tzx.name}.minisig", commit=COMMIT, key=ext_key.public, released="2026-12-01")
    os.environ["TEXZEL_REPO_KEY_PASSWORD"] = ""
    site = tmp / f"site-{len(list(tmp.glob('site-*')))}"
    argv = ["--root", str(root), "--out", str(site), "--artifacts", str(artifacts), "--secret-key", str(repo_key.secret), "--now", now]
    if previous:
        argv += ["--previous", str(previous)]
    rc = build_repo.main(argv)
    assert rc == 0, "the template tool could not build the repo"
    return {"site": site, "artifacts": artifacts, "repo_key": repo_key, "ext_key": ext_key, "build_repo": build_repo}


def sign_repo(folder: Path, key: Key, doc: dict, *, comment_version: int | None = None) -> tuple[bytes, str]:
    """Write `doc` as the template tool writes repo.json (2 space indent, final newline) and sign it. Returns (bytes, signature text)."""
    folder.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    path = folder / "repo.json"
    path.write_text(text, encoding="utf-8")
    raw = text.encode("utf-8")
    sig = signing.sign_file(path, key.secret, "", repolib.repo_comment(comment_version if comment_version is not None else doc["version"], repolib.sha256_hex(raw)))
    return raw, sig.read_text()


def repo_doc(key: Key, *, version: int = 1, generated: datetime | None = None, days: int | None = 30, extensions: list | None = None, revoked: list | None = None, **over) -> dict:
    generated = generated or datetime(2026, 12, 11, 8, tzinfo=timezone.utc)
    doc = {"format": 1, "name": "Test repo", "description": "A repo for tests.", "maintainer": {"name": "Test", "url": "https://github.com/test"}, "homepage": "https://example.invalid/",
           "key": key.public, "version": version, "generated": repolib.stamp(generated)}
    if days is not None:
        doc["expires"] = repolib.stamp(generated + timedelta(days=days))
    doc.update({"extensions": extensions or [], "revoked": revoked or []}, **over)
    return doc


if __name__ == "__main__":  # python tests/repo_kit.py <empty folder>: writes the committed fixture (a catalog made by the template's tool, with throwaway keys)
    import tempfile
    target = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as t:
        made = build_with_template(Path(t), versions=("1.0.0",))
        target.mkdir(parents=True, exist_ok=True)
        for name in ("repo.json", "repo.json.minisig"):
            shutil.copy(made["site"] / name, target / name)
        for f in made["artifacts"].iterdir():
            shutil.copy(f, target / f.name)
        (target / "repo.pub").write_text(made["repo_key"].public + "\n")
        (target / "ext.pub").write_text(made["ext_key"].public + "\n")
    print("wrote", target)
