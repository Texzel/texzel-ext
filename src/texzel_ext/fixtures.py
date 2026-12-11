"""The sample events of the SDK (testing.md, Sample events). `names(type)` and `load(type, name)`."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources


@lru_cache(maxsize=None)
def _read(event_type: str) -> dict[str, dict]:
    res = resources.files("texzel_ext").joinpath(f"fixtures_events/{event_type}.jsonl")
    if not res.is_file():
        return {}
    out = {}
    for line in res.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            out[row["name"]] = row["event"]
    return out


def types() -> list[str]:
    root = resources.files("texzel_ext").joinpath("fixtures_events")
    return sorted(p.name.removesuffix(".jsonl") for p in root.iterdir() if p.name.endswith(".jsonl"))


def names(event_type: str) -> list[str]:
    return sorted(_read(event_type))


def load(event_type: str, name: str = "default") -> dict:
    """One sample event as a dict. Raises KeyError with the names that exist."""
    got = _read(event_type)
    if name not in got:
        raise KeyError(f"No sample named {name} for {event_type}. The names are: {', '.join(sorted(got)) or 'none'}.")
    return json.loads(json.dumps(got[name]))
