"""Is a dependency wheel the file that PyPI publishes? The scanner does not read wheels, so it accepts only wheels that anyone can look up.

`published(files)` gives the SHA-256 of every wheel in a package that is byte for byte a file of that name and version on PyPI. `scan.scan` refuses the others."""

from __future__ import annotations

import hashlib
import re

import httpx

URL = "https://pypi.org/pypi/{name}/{version}/json"
_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?$")
_VERSION = re.compile(r"^[A-Za-z0-9.!+_]{1,64}$")


class PyPIUnavailable(RuntimeError):
    """PyPI did not answer, so nothing is known about the wheels. Try again later. This is not a refusal of the package."""


def wheels(files: dict[str, bytes]) -> dict[str, bytes]:
    return {n: b for n, b in files.items() if n.startswith("wheels/")}


def published(files: dict[str, bytes], client: httpx.Client | None = None) -> set[str]:
    """The SHA-256 values of the wheels in `files` that PyPI lists for their name and version. Only names and versions are sent. No wheel, no request."""
    found: set[str] = set()
    todo = wheels(files)
    if not todo:
        return found
    own = client is None
    http = client or httpx.Client(timeout=20, follow_redirects=False)
    try:
        for path, data in sorted(todo.items()):
            parts = path.rsplit("/", 1)[-1].removesuffix(".whl").split("-")
            if len(parts) < 5 or not _NAME.match(parts[0]) or not _VERSION.match(parts[1]):
                continue  # not a wheel file name, so it stays unknown
            try:
                r = http.get(URL.format(name=parts[0].replace("_", "-"), version=parts[1]))
                if r.status_code == 404:
                    continue
                r.raise_for_status()
                listed = {u["digests"]["sha256"] for u in r.json()["urls"]}
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
                raise PyPIUnavailable(f"Texzel could not ask PyPI about {parts[0]} {parts[1]}. Try again later.") from e
            sha = hashlib.sha256(data).hexdigest()
            if sha in listed:
                found.add(sha)
    finally:
        if own:
            http.close()
    return found
