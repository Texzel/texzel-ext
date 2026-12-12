"""Which fields of an event an extension may read, and what Texzel does when it has no scope for a field.

The server cuts a field that carries the owner's words or names unless the extension has the scope for it, and lists the names in `"redacted"`. This module reads the same
table as the server (`schemas/event-scopes.json`, made from `texzel_server/eventscope.py` by `tools/ext_events.py`), so `texzel ext validate` warns about it and the test
harness and `texzel ext fire` cut the same fields. A server test keeps the file and the table equal.
"""

from __future__ import annotations

import fnmatch
import json
from functools import lru_cache
from importlib import resources

OWNER = "owner"  # no scope opens a field with this word


@lru_cache(maxsize=1)
def table() -> dict:
    return json.loads(resources.files("texzel_ext").joinpath("schemas/event-scopes.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _defs() -> dict:
    return json.loads(resources.files("texzel_ext").joinpath("schemas/events.schema.json").read_text(encoding="utf-8"))["$defs"]


def event_types() -> tuple[str, ...]:
    return tuple(sorted(t for t in _defs() if "." in t))


def row_of(typ: str) -> dict | None:
    """The first row whose glob takes this type, or None (a type nobody wrote down is hidden)."""
    return next((r for r in table()["rows"] if any(fnmatch.fnmatchcase(typ, g) for g in r["types"])), None)


def _may(scope: str, scopes) -> bool:
    return scope != OWNER and scope in scopes


def view(typ: str, entity: str, payload: dict | None, scopes, ext_id: str | None = None) -> tuple[str, dict, list] | None:
    """What a reader with `scopes` gets of an event: (entity, payload, redacted names), or None when the server would not send it at all. The same rule as the server."""
    t = table()
    row = row_of(typ)
    if row is None:
        return None
    payload = payload or {}
    if row["own"] and ext_id is not None:
        return (entity, payload, []) if f"ext:{payload.get('extension', '')}"[:64] == f"ext:{ext_id}"[:64] else None
    if row["gate"] is not None:
        return (entity, payload, []) if _may(row["gate"], scopes) else None
    out, cut = {}, []
    for k, v in payload.items():
        need = row["guard"].get(k)
        if need is None and (k in row["open"] or k in t["global_open"]):
            out[k] = v
        elif need is not None and _may(need, scopes):
            out[k] = v
        else:
            cut.append(k)
    ent_need = row["guard"].get("entity")
    if ent_need is not None and not _may(ent_need, scopes):
        entity = entity.split(":", 1)[0] + ":" if ":" in entity else ""
        cut.append("entity")
    if cut:
        if not _has_id(entity, out):
            return None
        out["redacted"] = sorted(cut)
    return entity, out, sorted(cut)


def _has_id(entity: str, payload: dict) -> bool:
    if ":" in entity and entity.split(":", 1)[1]:
        return True
    return any(k.endswith("_id") or k in ("subject", "extension", "subscriber", "hook") for k in payload)


def cut_event(event: dict, scopes, ext_id: str | None = None) -> dict | None:
    """One event as the server would send it to an extension with these data scopes, or None when the server would not send it."""
    got = view(event.get("type", ""), event.get("entity", ""), event.get("payload"), scopes, ext_id)
    return None if got is None else {**event, "entity": got[0], "payload": got[1]}


def _plain_list(names: list[str]) -> str:
    q = [f"`{n}`" for n in names]
    return q[0] if len(q) == 1 else ", ".join(q[:-1]) + " and " + q[-1]


def matching_types(key: str) -> list[str]:
    """The event types of the schema that a manifest key names (a type, or a glob such as `task.*`)."""
    return [t for t in event_types() if fnmatch.fnmatchcase(t, key)]


def warnings(manifest: dict) -> list[tuple[str, str, str]]:
    """The `event_scope` warnings of a manifest: (path, message, fix). One for each named event type that has fields that need a scope that the manifest does not have."""
    events = manifest.get("events")
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    data = set(perms.get("data") or []) if isinstance(perms.get("data"), list) else set()
    if not isinstance(events, dict):
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for key in sorted(events):
        for typ in matching_types(str(key)):
            if typ in seen:
                continue
            seen.add(typ)
            row = row_of(typ)
            if row is None or row["own"]:
                continue
            path = f"/events/{typ}"
            if row["gate"] is not None:
                if row["gate"] == OWNER:
                    out.append((path, f"`{typ}` is only for the owner. Texzel never sends it to an extension.", f"Remove `{typ}` from `events`."))
                elif row["gate"] not in data:
                    out.append((path, f"`{typ}` needs `{row['gate']}`. Without it Texzel does not send the event at all.", f"Add `{row['gate']}` to `permissions.data`, or do not name `{typ}`."))
                continue
            fields = _guarded_fields(typ, row)
            by_scope: dict[str, list[str]] = {}
            for f, scope in fields.items():
                if scope == OWNER or scope not in data:
                    by_scope.setdefault(scope, []).append(f)
            if by_scope:
                out.append((path, *_sentence(typ, by_scope)))
    return out


def _guarded_fields(typ: str, row: dict) -> dict[str, str]:
    """The fields of this type that the row guards, with the scope each needs (`entity` is not a field of the payload and is left out)."""
    names = set((_defs().get(typ) or {}).get("properties") or {})
    return {f: s for f, s in sorted(row["guard"].items()) if f in names}


def _sentence(typ: str, by_scope: dict[str, list[str]]) -> tuple[str, str]:
    cut = sorted(f for fs in by_scope.values() for f in fs)
    red = ", ".join(f'"{f}"' for f in cut)
    if len(by_scope) == 1:
        scope, fs = next(iter(by_scope.items()))
        has = f"has {_plain_list(fs)}, which " + ("needs `" + scope + "`" if scope != OWNER else "no scope opens")
        cut_what = f"Without it Texzel sends the event with {_plain_list(fs)} left out and `\"redacted\": [{red}]`." if scope != OWNER else \
            f"Texzel sends the event with {_plain_list(fs)} left out and `\"redacted\": [{red}]`."
        fix = f"Add `{scope}` to `permissions.data`, or do not read {_plain_list(fs)}." if scope != OWNER else f"Do not read {_plain_list(fs)}."
        return f"`{typ}` {has}. {cut_what} {fix}", fix
    parts = [f"{_plain_list(fs)}, which " + ("needs `" + s + "`" if s != OWNER else "no scope opens") for s, fs in sorted(by_scope.items())]
    needed = sorted(s for s in by_scope if s != OWNER)
    fix = (f"Add {_plain_list(needed)} to `permissions.data`, or " if needed else "") + f"do not read {_plain_list(cut)}."
    fix = fix[0].upper() + fix[1:]
    return f"`{typ}` has " + " and ".join(parts) + f". Without the scope Texzel sends the event with those fields left out and `\"redacted\": [{red}]`. {fix}", fix
