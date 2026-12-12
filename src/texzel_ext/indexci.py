"""The checks of the extension index CI (docs/extensions/publishing.md, build contract M1 to M6, A7).

`check_index` reads a checkout of the index repository and the packages of a pull request, and returns a list of problems. It uses the same code that a
Texzel server runs at install, so the CI and the server never disagree. It needs no network: the CI downloads the packages first and gives the folder.

The index folder has `extensions/<id>.yaml` and, optionally, a signed `revoked.yaml` with `revoked.yaml.minisig`. The artifacts folder has each package
and its `.minisig` file, named as in the last part of the `artifact` and `signature` addresses of the index file.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import index as indexlib, manifest as mf, package, pypi, scan as scanlib, signing


def _name(url: str) -> str:
    return Path(urlsplit(url).path).name


def check_index(root: Path, artifacts: Path, *, account: str, texzel_public: str | list[str], maintainers: set[str] | None = None, base: Path | None = None,
                proven_domains: set[str] | None = None, host: str = "github", only: set[str] | None = None, now: datetime | None = None) -> list[mf.Problem]:
    """Every check of the index CI that needs no network. `base` is a checkout of the index before the pull request (it pins the key of each author).
    `only` limits the check to some extension ids (the files that the pull request changed). `now` is the time that `revoked.yaml` is checked against
    (default: the real time). `texzel_public` is one key, or a list while the Texzel key is rotated."""
    problems: list[mf.Problem] = []

    def add(where: str, p: mf.Problem | None) -> None:
        if p is not None:
            problems.append(mf.Problem(p.code, f"{where}{p.path}", p.message, p.fix, p.level) if hasattr(p, "level") else p)

    for f in sorted((root / "extensions").glob("*.yaml")):
        doc = yaml.safe_load(f.read_text()) or {}
        ext_id = doc.get("id", f.stem)
        if only is not None and ext_id not in only:
            continue
        where = f"extensions/{f.name}"
        for p in indexlib.validate_file(doc):
            add(where, p)
        if problems and any(x.path.startswith(where) for x in problems):
            continue  # a file that fails its schema is not read further
        if f.stem != ext_id:
            add(where, mf.Problem("file_name", "/id", f"The file name {f.name} is not the id {ext_id}.", f"Rename the file to {ext_id}.yaml."))
        add(where, indexlib.check_id_owner(ext_id, account, host, maintainers, proven_domains))
        previous = None
        if base is not None and (base / "extensions" / f.name).is_file():
            previous = yaml.safe_load((base / "extensions" / f.name).read_text())
        add(where, indexlib.pin_key(doc, previous))
        for entry in doc["versions"]:
            tag = f"{where} {entry['version']}"
            pkg, sig = artifacts / _name(entry["artifact"]), artifacts / _name(entry["signature"])
            if not pkg.is_file() or not sig.is_file():
                add(tag, mf.Problem("artifact_missing", "", f"The package or its signature is not in the artifacts folder: {pkg.name}.", "Download both files before the check."))
                continue
            data = pkg.read_bytes()
            try:
                indexlib.verify_artifact(data, entry, doc, sig.read_text(), texzel_public)
                man, files = package.read(data)
            except (signing.SignatureError, package.PackageError, ValueError) as e:
                add(tag, mf.Problem("artifact_invalid", "", str(e), "Build and sign the package again, and make the index file again."))
                continue
            if man.get("id") != ext_id or man.get("version") != entry["version"]:
                add(tag, mf.Problem("manifest_mismatch", "", "The manifest in the package has another id or version than the index file.", "Make the index file again with `texzel ext publish`."))
            for p in mf.validate(man):
                if p.level == "error":
                    add(tag, p)
            for p in indexlib.check_version(doc, entry, man, official=True):
                add(tag, p)
            try:
                known = pypi.published(files)
            except pypi.PyPIUnavailable as e:
                add(tag, mf.Problem("pypi_unavailable", "", str(e), "Run the check again later."))
                continue
            for p in scanlib.scan(files, man, known_wheels=known).problems(notes=False):  # undeclared access and code that the scanner cannot read: refused here as at every install
                add(tag, p)
    rv, rs = root / "revoked.yaml", root / "revoked.yaml.minisig"
    if rv.is_file():
        try:
            if not rs.is_file():
                raise signing.SignatureError("revoked.yaml has no signature file.")
            indexlib.parse_revoked(rv.read_text(), rs.read_text(), texzel_public, now=now)
        except signing.SignatureError as e:
            problems.append(mf.Problem("revoked_unsigned", "revoked.yaml", str(e), "Only a maintainer signs the list, with the Texzel key."))
        except indexlib.RevokedExpired as e:
            problems.append(mf.Problem("revoked_expired", "revoked.yaml", str(e), "A maintainer makes a new list with a later `expires` and signs it."))
        except indexlib.RevokedError as e:
            problems.append(mf.Problem("revoked_format", "revoked.yaml", str(e), "A maintainer makes the list again with `index.new_revoked` and signs it."))
    return problems
