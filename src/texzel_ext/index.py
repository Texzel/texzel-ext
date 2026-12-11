"""The extension index: the file format, its checks, the revocation list and the id rule (publishing.md, build contract A7, M1 to M6, P4, P12).

The index is a Git repository with one `extensions/<id>.yaml` for each extension and a signed `revoked.yaml`. The index CI and every Texzel server use these
functions, so a version that passes the CI passes the install, and a tampered file fails both.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

import yaml
from jsonschema import Draft202012Validator

from . import manifest as mf, risk, signing

COMMIT = re.compile(r"^[0-9a-f]{40}$")


@lru_cache(maxsize=1)
def schema() -> dict:
    return json.loads(resources.files("texzel_ext").joinpath("schemas/index.schema.json").read_text(encoding="utf-8"))


def validate_file(doc: dict) -> list[mf.Problem]:
    out = []
    for e in sorted(Draft202012Validator(schema()).iter_errors(doc), key=lambda e: list(map(str, e.absolute_path))):
        path = list(e.absolute_path)
        if e.validator == "required":
            m = re.match(r"'([^']+)'", e.message)
            path.append(m.group(1) if m else "")
        out.append(mf.Problem("index_schema", mf.pointer(path), e.message, "Fix the index file."))
    return out


def check_version(doc: dict, entry: dict, manifest: dict) -> list[mf.Problem]:
    """The checks that the CI and the server run for one version against the manifest in its package (P4, P12)."""
    out: list[mf.Problem] = []
    lv = risk.level(manifest)
    if entry.get("risk") != lv:
        out.append(mf.Problem("risk_mismatch", "/risk", "This version does not match the index.", f"The package is {lv}. The index file says {entry.get('risk')}."))
    snap = risk.permission_list(manifest)
    given = entry.get("permissions") or {}
    for key in ("data", "network", "hooks", "outward_actions"):
        if sorted(given.get(key) or []) != snap.get(key, []):
            out.append(mf.Problem("permissions_mismatch", f"/permissions/{key}", "This version does not match the index.", f"The package has {snap.get(key, [])}. The index file has {given.get(key)}."))
    if manifest.get("id") != doc.get("id") or manifest.get("version") != entry.get("version"):
        out.append(mf.Problem("id_mismatch", "/version", "The package id or version is not the one in the index file.", "Fix the index file."))
    if lv == "extreme":
        if not (doc.get("source") and entry.get("commit") and COMMIT.match(entry["commit"])):
            out.append(mf.Problem("extreme_source", "/commit", "Extreme needs a public source and a full commit.", "Add source and commit."))
        if doc.get("licence") not in mf.OPEN_LICENCES or doc.get("licence") != manifest.get("licence"):
            out.append(mf.Problem("extreme_source", "/licence", "Extreme needs an open source licence that equals the one in the manifest.", "Fix licence."))
        if manifest.get("kind") == "remote":
            out.append(mf.Problem("extreme_source", "/kind", "A remote extension is never Extreme.", "Remove the Extreme permission."))
    if manifest.get("kind") != "remote" and not entry.get("commit"):
        out.append(mf.Problem("commit_missing", "/commit", "A version that is not remote needs the commit that it was built from.", "Add commit."))
    if (manifest.get("permissions") or {}).get("credentials") and entry.get("level") != "verified":
        out.append(mf.Problem("credentials_level", "/level", "credentials.direct needs a Verified version.", "Ask for a Verified review, or remove credentials."))
    if manifest.get("tier") == "system" and entry.get("level") != "verified":
        out.append(mf.Problem("tier_level", "/level", "A System Extension needs a Verified version.", "Ask for a Verified review, or remove tier: system."))
    if manifest.get("hooks") and entry.get("level") != "verified":
        out.append(mf.Problem("hooks_level", "/level", "Hooks need a Verified version.", "Ask for a Verified review, or remove hooks."))
    return out


def check_id_owner(ext_id: str, account: str, host: str = "github", maintainers: set[str] | None = None, proven_domains: set[str] | None = None) -> mf.Problem | None:
    """M6. An id with one part is Texzel's own. `io.github.<user>` must be the account of the pull request. Another reversed name needs a proof."""
    parts = ext_id.split(".")
    if len(parts) == 1:
        return None if account in (maintainers or set()) else mf.Problem("id_owner", "/id", f"{ext_id} is a Texzel id. Only a maintainer may use it.", "Use a reversed name, such as io.github.<you>.<name>.")
    forge = {"github": "io.github", "gitea": "io.gitea", "gitlab": "io.gitlab"}.get(host, "io.github")
    if ".".join(parts[:2]) in ("io.github", "io.gitlab", "io.gitea"):
        if ".".join(parts[:2]) != forge or parts[2:3] != [account.lower()]:
            return mf.Problem("id_owner", "/id", f"The id {ext_id} belongs to {parts[2] if len(parts) > 2 else '?'}, and this pull request is from {account}.", f"Use {forge}.{account.lower()}.<name>.")
        return None
    domain = ".".join(reversed(parts[:2]))
    if proven_domains and domain in proven_domains:
        return None
    return mf.Problem("id_owner", "/id", f"Show that you own {domain}.", "Add a TXT record or a file on the domain, as SECURITY.md says.")


def pin_key(doc: dict, previous: dict | None) -> mf.Problem | None:
    """M3: an author's key is pinned at the first version. A new key needs a review."""
    if previous and previous.get("key") and doc.get("key") != previous["key"]:
        return mf.Problem("key_changed", "/key", "The key is not the one pinned at the first version.", "A change of key needs a review. Open an issue in the index.")
    return None


def verify_artifact(data: bytes, entry: dict, doc: dict, signature_text: str, texzel_public: str | None = None) -> str:
    """M5: the SHA-256 and the signature of a package, against the index file. Verified versions are signed by the Texzel key, Community versions by the pinned key."""
    from .package import sha256_bytes
    if sha256_bytes(data) != entry["sha256"]:
        raise signing.SignatureError("The package does not match the SHA-256 of the index.")
    key = texzel_public if entry.get("level") == "verified" else doc.get("key")
    if not key:
        raise signing.SignatureError("The index has no key for this version.")
    comment = signing.verify_file(data, signature_text, key)
    want = signing.trusted_comment(doc["id"], entry["version"], entry["sha256"])
    if comment != want:
        raise signing.SignatureError("The signature is for another version.")
    return comment


def parse_revoked(text: str, signature_text: str, texzel_public: str) -> list[dict]:
    """M4: the revocation list, checked against the Texzel key before anyone reads it."""
    signing.verify_file(text.encode(), signature_text, texzel_public)
    return list((yaml.safe_load(text) or {}).get("revoked") or [])


def revoked_hit(revoked: list[dict], ext_id: str, sha256: str) -> dict | None:
    return next((r for r in revoked if r.get("sha256") == sha256 and r.get("id", ext_id) == ext_id), None)


def entry_for(tzx_sha: str, manifest: dict, *, artifact: str, signature: str, commit: str = "", level: str = "community", key: str = "", released: str = "") -> dict:
    """The file that `texzel ext publish` makes (K11)."""
    ver = {"version": manifest["version"], **({"released": released} if released else {}), "texzel": manifest["texzel"], "level": level, "risk": risk.level(manifest), **({"commit": commit} if commit else {}),
           "artifact": artifact, "sha256": tzx_sha, "signature": signature, "permissions": {k: v for k, v in risk.permission_list(manifest).items() if k in ("data", "network", "hooks", "outward_actions")}}
    doc = {"id": manifest["id"], "name": manifest["name"], "kind": manifest["kind"], "author": manifest["author"], **({"source": manifest["source"]} if manifest.get("source") else {}),
           **({"licence": manifest["licence"]} if manifest.get("licence") else {}), "summary": manifest["summary"], **({"key": key} if key else {}), "versions": [ver]}
    return doc
