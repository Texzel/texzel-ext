"""The risk level of a manifest (build contract P1 and P2).

The mapping from permission to level is the `x-texzel-risk` key of manifest.schema.json, which equals the table in docs/extensions/permissions.md.
The level of an extension is the highest level of any rule that applies. The author never sets it, and nothing but a permission can raise it.
The server (`texzel_server`) and the SDK use this one file, so the two never disagree.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

LEVELS = ("safe", "moderate", "extreme")
_SETTING_HOST = re.compile(r"^\{settings\.[a-z][a-z0-9_]*\}$")


@lru_cache(maxsize=1)
def schema() -> dict:
    return json.loads(resources.files("texzel_ext").joinpath("schemas/manifest.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def table() -> dict[str, str]:
    return dict(schema()["x-texzel-risk"]["permissions"])


def rows(manifest: dict) -> list[tuple[str, str]]:
    """Every rule that applies to the manifest, as (permission, level). `level()` is the highest of them."""
    t = table()
    perms = manifest.get("permissions") or {}
    out: list[tuple[str, str]] = []
    for scope in perms.get("data") or []:
        out.append((scope, t.get(scope, "extreme")))  # a scope the table does not know is never lower than Extreme (validation refuses it anyway)
    if perms.get("unconfirmed_tasks"):
        out.append(("unconfirmed_tasks", t["unconfirmed_tasks"]))
    for host in perms.get("network") or []:
        out.append(("network:settings", t["network:settings"]) if _SETTING_HOST.match(str(host)) else ("network", t["network"]))
    if manifest.get("kind") == "remote":
        out.append(("kind:remote", t["kind:remote"]))
    if perms.get("background"):
        out.append(("background", t["background"]))
    if perms.get("notices"):
        out.append(("notices", t["notices"]))
    if perms.get("oauth_device"):
        out.append(("oauth_device", t["oauth_device"]))
    if manifest.get("hooks"):
        out.append(("hooks", t["hooks"]))
    if perms.get("network_any"):
        out.append(("network_any", t["network_any"]))
    if perms.get("credentials"):
        out.append(("credentials.direct", t["credentials.direct"]))
    if perms.get("limits"):
        out.append(("limits", t["limits"]))
    if manifest.get("tier") == "system":
        out.append(("tier:system", t["tier:system"]))
    for perm in device_permissions(manifest):
        out.append((f"device:{perm}", t[f"device:{perm}"]))
    return out


def device_permissions(manifest: dict) -> list[str]:
    """The device permissions of every Wearable App part (camera, mic, haptic, tone, background, store.large), sorted and without repeats. A collection permission (data:todos:read) has no level."""
    parts = manifest.get("parts") if isinstance(manifest.get("parts"), dict) else {}
    found: set[str] = set()
    for p in parts.get("wearable") or []:
        for perm in (p.get("permissions") or []) if isinstance(p, dict) else []:
            if isinstance(perm, str) and f"device:{perm}" in table():
                found.add(perm)
    return sorted(found)


def level(manifest: dict) -> str:
    """"safe", "moderate" or "extreme". A no-code extension with no scope is Safe."""
    best = 0
    for _, lv in rows(manifest):
        best = max(best, LEVELS.index(lv))
    return LEVELS[best]


def compare(a: str, b: str) -> int:
    """-1, 0 or 1: is level a lower than, equal to or higher than level b."""
    return (LEVELS.index(a) > LEVELS.index(b)) - (LEVELS.index(a) < LEVELS.index(b))


def permission_list(manifest: dict) -> dict:
    """The permission snapshot that an index file holds and that the install check compares (publishing.md): data, network, hooks, outward actions."""
    perms = manifest.get("permissions") or {}
    snap: dict = {"data": sorted(perms.get("data") or []), "network": sorted(perms.get("network") or []), "hooks": sorted({h["point"] for h in manifest.get("hooks") or []}),
                  "outward_actions": sorted(a["id"] for a in manifest.get("actions") or [] if a.get("effect") == "outward")}
    for k in ("unconfirmed_tasks", "background", "network_any", "notices", "oauth_device"):
        if perms.get(k):
            snap[k] = True
    if perms.get("credentials"):
        snap["credentials"] = {"direct": sorted(perms["credentials"]["direct"])}
    if perms.get("limits"):
        snap["limits"] = dict(perms["limits"])
    if manifest.get("tier") == "system":
        snap["tier"] = "system"
    if device_permissions(manifest):
        snap["device"] = device_permissions(manifest)
    if manifest.get("kind") == "remote":
        snap["remote_host"] = (manifest.get("url") or "").split("/")[2] if "//" in (manifest.get("url") or "") else ""
    return snap


def grows(old: dict, new: dict) -> bool:
    """Does an update need a new yes? True when it adds a permission or raises the level (P9). Same or fewer, and the same level or lower: False."""
    if compare(level(new), level(old)) > 0:
        return True
    a, b = permission_list(old), permission_list(new)
    for key, nv in b.items():
        ov = a.get(key)
        if isinstance(nv, list):
            if set(nv) - set(ov or []):
                return True
        elif isinstance(nv, dict):
            if nv != (ov or {}) and not _dict_not_bigger(ov or {}, nv):
                return True
        elif nv and nv != ov:
            return True
    return False


def _dict_not_bigger(old: dict, new: dict) -> bool:
    for k, v in new.items():
        if isinstance(v, list):
            if set(v) - set(old.get(k) or []):
                return False
        elif isinstance(v, (int, float)):
            if v > (old.get(k) or 0):
                return False
        elif v != old.get(k):
            return False
    return True
