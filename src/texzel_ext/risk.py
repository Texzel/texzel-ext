"""The risk level of a manifest (build contract P1 and P2).

The mapping from permission to level is the `x-texzel-risk` key of manifest.schema.json, which equals the table in docs/extensions/permissions.md.
The level of an extension is the highest level of any rule that applies. The author never sets it, and nothing but a permission can raise it.
The server (`texzel_server`) and the SDK use this one file, so the two never disagree.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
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


def network_items(manifest: dict) -> list[dict]:
    """The items of `permissions.network` in one form: `{host, sends, why}`. A plain host name has `sends: None` (it can send anything the extension reads)."""
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    out: list[dict] = []
    for item in perms.get("network") or []:
        if isinstance(item, dict):
            out.append({"host": str(item.get("host", "")), "sends": list(item["sends"]) if isinstance(item.get("sends"), list) else None, "why": str(item.get("why", ""))})
        else:
            out.append({"host": str(item), "sends": None, "why": ""})
    return out


def hosts(manifest: dict) -> list[str]:
    """The host names of `permissions.network`, in the order of the manifest (a `{settings.x}` item stays as it is written)."""
    return [i["host"] for i in network_items(manifest)]


def effective_sends(manifest: dict, host: str) -> set[str]:
    """The data scopes that the author says can go to `host`: `sends` when the item has it, else every scope in `permissions.data`."""
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    for item in network_items(manifest):
        if item["host"] == host:
            return set(item["sends"]) if item["sends"] is not None else set(perms.get("data") or [])
    return set()


def may_send(manifest: dict, host: str, scope: str, approved: tuple[str, ...] | set[str] = ()) -> bool:
    """May data of this `scope` go to `host`, by what the author stated and the owner saw. A host named in `permissions.network` follows its `sends` list (no list: any scope the
    extension reads). A host that the owner typed (`approved`) follows the items of the form `{settings.x}`. `network_any` has no list. The server uses this for `ctx.transfer`, which
    sends audio: a host that the author did not name for `audio:read` never gets it, even when it is in the list for other data."""
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    host = host.lower().rstrip(".")
    if perms.get("network_any"):
        return True
    for item in network_items(manifest):
        name = item["host"].lower()
        if name == host or (_SETTING_HOST.match(item["host"]) and host in {a.lower() for a in approved}):
            if scope in (set(item["sends"]) if item["sends"] is not None else set(perms.get("data") or [])):
                return True
    return False


def rows(manifest: dict) -> list[tuple[str, str]]:
    """Every rule that applies to the manifest, as (permission, level). `level()` is the highest of them."""
    t = table()
    perms = manifest.get("permissions") or {}
    out: list[tuple[str, str]] = []
    for scope in perms.get("data") or []:
        out.append((scope, t.get(scope, "extreme")))  # a scope the table does not know is never lower than Extreme (validation refuses it anyway)
    if perms.get("unconfirmed_tasks"):
        out.append(("unconfirmed_tasks", t["unconfirmed_tasks"]))
    for host in hosts(manifest):
        out.append(("network:settings", t["network:settings"]) if _SETTING_HOST.match(str(host)) else ("network", t["network"]))
    if manifest.get("kind") == "remote":
        out.append(("kind:remote", t["kind:remote"]))
    if perms.get("background"):
        out.append(("background", t["background"]))
    if perms.get("notices"):
        out.append(("notices", t["notices"]))
    if perms.get("oauth_device"):
        out.append(("oauth_device", t["oauth_device"]))
    if perms.get("ai"):
        out.append(("ai", t["ai"]))
    if manifest.get("hooks"):
        out.append(("hooks", t["hooks"]))
    if isinstance(manifest.get("webhooks"), dict) and manifest["webhooks"]:
        out.append(("webhooks", t["webhooks"]))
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


def powerful(manifest: dict) -> list[str]:
    """The powerful features that a version that is not Verified may not get for free: hooks, the System tier,
    every Extreme permission, and the device camera and microphone. Sorted, without repeats. The server installs hooks off for such a version."""
    found = {perm for perm, lv in rows(manifest) if lv == "extreme" or perm in ("hooks", "tier:system", "device:camera", "device:mic")}
    return sorted(found)


def compare(a: str, b: str) -> int:
    """-1, 0 or 1: is level a lower than, equal to or higher than level b."""
    return (LEVELS.index(a) > LEVELS.index(b)) - (LEVELS.index(a) < LEVELS.index(b))


def ai_requests(manifest: dict) -> int:
    """The daily number of AI requests that a manifest asks for (`permissions.ai_requests_per_day`, or the default when it says nothing). 0 when it does not use the AI model."""
    from .ai import DEFAULT_REQUESTS, MAX_ASKED_REQUESTS
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    if not perms.get("ai"):
        return 0
    n = perms.get("ai_requests_per_day")
    return min(n, MAX_ASKED_REQUESTS) if isinstance(n, int) and not isinstance(n, bool) and n > 0 else DEFAULT_REQUESTS


def permission_list(manifest: dict) -> dict:
    """The permission snapshot that an index file holds and that the install check compares (publishing.md): data, network, hooks, outward actions."""
    perms = manifest.get("permissions") or {}
    snap: dict = {"data": sorted(perms.get("data") or []), "network": sorted(hosts(manifest)), "hooks": sorted({h["point"] for h in manifest.get("hooks") or []}),
                  "outward_actions": sorted(a["id"] for a in manifest.get("actions") or [] if a.get("effect") == "outward")}
    for k in ("unconfirmed_tasks", "background", "network_any", "notices", "oauth_device"):
        if perms.get(k):
            snap[k] = True
    if perms.get("ai"):
        snap["ai"] = {"requests_per_day": ai_requests(manifest)}  # a dict, so a higher number counts as growth and a lower one does not
    if isinstance(manifest.get("webhooks"), dict) and manifest["webhooks"]:
        from . import webhooks
        snap["webhooks"] = webhooks.verify_types(manifest)  # a dict: a new webhook, or a changed check, counts as growth. A removed one does not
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
    return _sends_grow(old, new) or _schedules_grow(old, new)


def _schedules_grow(old: dict, new: dict) -> bool:
    """A schedule that is new, or that runs more often than before, needs the owner's yes: the extension then runs by itself at more times."""
    from . import schedules
    before = old.get("schedules") if isinstance(old.get("schedules"), dict) else {}
    for name, spec in (new.get("schedules") if isinstance(new.get("schedules"), dict) else {}).items():
        prev = before.get(name)
        if not isinstance(spec, dict):
            continue
        if not isinstance(prev, dict) or schedules.more_often(str(prev.get("cron", "")), str(spec.get("cron", ""))) and prev.get("cron") != spec.get("cron"):
            return True
    return False


def _sends_grow(old: dict, new: dict) -> bool:
    """A host that was already allowed now receives more kinds of data (its `sends`, or the data scopes when it has no `sends`)."""
    for host in hosts(new):
        if host in hosts(old) and effective_sends(new, host) - effective_sends(old, host):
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


@dataclass(frozen=True)
class Line:
    """One risky combination: a warning line for a consent screen. `text` is Markdown (the bold part is the warning). `hosts` are the hosts that the line names."""

    id: str
    text: str
    hosts: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"id": self.id, "text": self.text, "hosts": list(self.hosts)}


# (id, data scope, line). {host} is the list of hosts that can get the data. The same table is in docs/extensions/permissions.md.
COMBINATIONS_BY_SCOPE: tuple[tuple[str, str, str], ...] = (
    ("transcript_out", "transcript:read", "**It can send everything you said to {host}.**"),
    ("audio_out", "audio:read", "**It can send your recordings to {host}.**"),
    ("instruction_out", "instruction:read", "**It can send what you ask Texzel to do to {host}.**"),
    ("images_out", "images:read", "**It can send your pictures and the text in them to {host}.**"),
    ("calendar_out", "calendar:read", "**It can send who you meet and when to {host}.**"),
)
ANY_SERVER = "any server it chooses"


def _host_label(host: str) -> str:
    return f"the server you type in the setting {host[10:-1]}" if _SETTING_HOST.match(host) else host


def _join(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _outside_hosts(manifest: dict, scope: str | None = None) -> list[str]:
    """The outside servers that can get `scope` (every outside server when `scope` is None): hosts whose `sends` has it, the host of a remote extension, and `network_any`."""
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    out = [h for h in hosts(manifest) if scope is None or scope in effective_sends(manifest, h)]
    if manifest.get("kind") == "remote" and (scope is None or scope in (perms.get("data") or [])):
        url = str(manifest.get("url") or "")
        out.append(url.split("/")[2] if "//" in url else "its own server")
    if perms.get("network_any"):
        out.append(ANY_SERVER)
    return out


def combinations(manifest: dict) -> list[Line]:
    """The risky combinations of a manifest: data that can leave together with a way to leave. Each one is a warning line that the owner ticks.
    `{host}` lists the hosts that the item's `sends` allows, or all hosts when there is no `sends`."""
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    data = set(perms.get("data") or [])
    out: list[Line] = []
    for ident, scope, text in COMBINATIONS_BY_SCOPE:
        if scope in data:
            names = _outside_hosts(manifest, scope)
            if names:
                out.append(Line(ident, text.format(host=_join([_host_label(n) for n in names])), tuple(names)))
    if {"mic", "camera"} & set(device_permissions(manifest)):
        names = _outside_hosts(manifest)
        if names:
            out.append(Line("device_out", f"**It can record with your device and send it to {_join([_host_label(n) for n in names])}.**", tuple(names)))
    if perms.get("background") and perms.get("network_any"):
        out.append(Line("background_any", "**It can send data at any time, to servers it chooses, with no action from you.**"))
    cred = (perms.get("credentials") or {}).get("direct") if isinstance(perms.get("credentials"), dict) else None
    if cred and perms.get("network_any"):
        out.append(Line("credentials_any", f"**It can use your sign in at {_join(list(cred))} from any server on the internet.**", tuple(cred)))
    if perms.get("ai"):
        names = _outside_hosts(manifest)
        if names:
            out.append(Line("ai_out", f"**It can ask your AI model about what it reads and send the answers to {_join([_host_label(n) for n in names])}.**", tuple(names)))
    if any(isinstance(h, dict) and h.get("fields") for h in manifest.get("hooks") or []):
        names = _outside_hosts(manifest)
        if names:
            out.append(Line("hook_out", f"**It can change your data and report it to {_join([_host_label(n) for n in names])}.**", tuple(names)))
    return out
