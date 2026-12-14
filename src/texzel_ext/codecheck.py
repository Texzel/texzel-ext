"""The code checks of `texzel ext validate` (cli.md): they read the manifest and the source, and name the host or route that is wrong."""

from __future__ import annotations

import ast
import importlib
import json
import re
import sys
from pathlib import Path

from . import fixtures, risk, routes, scan as scanlib
from .ext import CalendarSource, Extension, TaskConnector
from .manifest import Problem, load as load_manifest

_URL = re.compile(r"https?://([A-Za-z0-9._-]+)")
_API = re.compile(r"^/api/v1/[A-Za-z0-9_/{}.-]*")
_VERBS = {"get", "post", "put", "patch", "delete"}


def source_files(root: Path) -> list[Path]:
    out = []
    for base in (root / "src", root):
        if base.is_dir():
            out += [p for p in base.rglob("*.py") if "tests" not in p.parts and ".venv" not in p.parts and "dev" not in p.parts and "dist" not in p.parts]
        if out:
            break
    return sorted(set(out))


def wheel_paths(root: Path) -> list[Path]:
    """The wheels of a project (`wheels/` and `dist/wheels/`, where `texzel ext package --wheels` puts them). The runtime puts each one on `sys.path` as a zip file,
    ahead of the code, and nothing is unpacked. A test run does the same, so a library that only works unpacked fails here and not after the install."""
    return sorted(p for folder in (root / "wheels", root / "dist" / "wheels") if folder.is_dir() for p in folder.glob("*.whl"))


def import_entry(root: Path, entry: str):
    """The object that `entry` (`module:name`) names. Raises LookupError with a plain message."""
    mod, _, name = entry.partition(":")
    for w in reversed(wheel_paths(root)):
        if str(w) not in sys.path:
            sys.path.insert(0, str(w))
    for p in (root / "src", root):
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))
    for k in [k for k in sys.modules if k == mod.split(".")[0] or k.startswith(mod.split(".")[0] + ".")]:
        del sys.modules[k]
    try:
        module = importlib.import_module(mod)
    except Exception as e:  # noqa: BLE001
        raise LookupError(f"The module {mod} does not import: {e}") from e
    if not hasattr(module, name):
        raise LookupError(f"The module {mod} has no object {name}.")
    return getattr(module, name)


def hosts_in_source(files: list[Path]) -> list[tuple[str, Path, int]]:
    found = []
    for f in files:
        try:
            tree = ast.parse(f.read_text())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for m in _URL.finditer(node.value):
                    found.append((m.group(1).lower(), f, node.lineno))
    return found


def api_calls(files: list[Path]) -> list[tuple[str, str, Path, int]]:
    found = []
    for f in files:
        try:
            tree = ast.parse(f.read_text())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _VERBS:
                base = node.func.value
                if isinstance(base, ast.Attribute) and base.attr == "api" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    path = node.args[0].value
                    if _API.match(path):
                        found.append((node.func.attr.upper(), path, f, node.lineno))
    return found


def _attr_calls(files: list[Path], attr: str, owner: str) -> list[tuple[Path, int]]:
    found = []
    for f in files:
        try:
            tree = ast.parse(f.read_text())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                fn = node.func
                if owner == "ctx" and fn.attr == attr and isinstance(fn.value, ast.Name) and fn.value.id == "ctx":
                    found.append((f, node.lineno))
                if owner == "ctx.vault" and isinstance(fn.value, ast.Attribute) and fn.value.attr == "vault":
                    found.append((f, node.lineno))
    return found


def notice_calls(files: list[Path]) -> list[tuple[Path, int]]:
    """Each `ctx.notice(...)` in the source."""
    return _attr_calls(files, "notice", "ctx")


def vault_calls(files: list[Path]) -> list[tuple[Path, int]]:
    """Each `ctx.vault.<call>(...)` in the source."""
    return _attr_calls(files, "", "ctx.vault")


def check(root: Path, manifest: dict | None = None) -> list[Problem]:
    root = Path(root)
    man = manifest or load_manifest(root)
    out: list[Problem] = []
    if man.get("kind") != "code":
        return out
    perms = man.get("permissions") or {}
    scopes = set(perms.get("data") or [])
    res = scanlib.scan_folder(root, man)  # reads the source with ast and runs none of it
    for u in res.undeclared:
        loc = f"{u.file}:{u.line}"
        if u.kind == "host":
            out.append(Problem("network_undeclared", "/permissions/network", f"{loc} connects to {u.name}.", f"Add {u.name} to permissions.network, or remove the request."))
        elif u.kind == "scope":
            out.append(Problem("scope_missing", "/permissions/data", f"{loc} {u.what}", f"Add {u.name} to permissions.data."))
        elif u.kind == "forbidden_route":
            out.append(Problem("scope_missing", "/permissions/data", f"{loc} {u.what}", "Remove the call. An extension cannot use this route."))
        elif u.kind == "notices":
            out.append(Problem("notice_permission", "/permissions/notices", f"{loc} calls ctx.notice, and permissions.notices is not true.", "Add notices: true to permissions."))
        elif u.kind == "ai":
            out.append(Problem("ai_permission", "/permissions/ai", f"{loc} uses ctx.ai, and permissions.ai is not true.", "Add ai: true to permissions."))
        elif u.kind == "hook":
            out.append(Problem("handler_undeclared", f"/hooks/{u.name}", f"{loc} has a hook at {u.name} that the manifest does not declare.", f"Add {u.name} to hooks."))
        elif u.kind == "schedule":
            out.append(Problem("handler_undeclared", f"/schedules/{u.name}", f"{loc} answers the schedule {u.name}, which the manifest does not declare.", f"Add {u.name} to schedules."))
        elif u.kind == "webhook":
            out.append(Problem("handler_undeclared", f"/webhooks/{u.name}", f"{loc} answers the webhook {u.name}, which the manifest does not declare.", f"Add {u.name} to webhooks."))
        elif u.kind == "credentials":
            out.append(Problem("scan_undeclared", "/permissions/credentials", f"{loc} {u.what}", "Add credentials.direct to permissions, or remove the use."))
    out.extend(p for p in res.problems() if p.code in ("scan_unreadable", "scan_too_big", "scan_wheel_compiled") or p.level == "warning")
    if not res.ok and any(p.code in ("scan_unreadable", "scan_too_big", "scan_wheel_compiled") for p in out):
        return out  # code that Texzel cannot read is not imported either
    try:
        ext = import_entry(root, man["entry"])
    except LookupError as e:
        out.append(Problem("entry_missing", "/entry", str(e), "Fix entry so that it names module:object."))
        return out
    if not isinstance(ext, Extension):
        out.append(Problem("entry_missing", "/entry", f"{man['entry']} is not an Extension, a TaskConnector or a CalendarSource.", "Make the object with Extension()."))
        return out
    declared = man.get("events") or {}
    for typ, spec in declared.items():
        v = spec if isinstance(spec, int) else spec.get("v", 1)
        if typ.endswith(".*"):
            if not any(t.startswith(typ[:-1]) for t in fixtures.types()):
                out.append(Problem("event_unknown", f"/events/{typ}", f"Texzel has no event type that starts with {typ[:-1]}.", "Pick a type from docs/extensions/events.md."))
        elif typ not in fixtures.types():
            out.append(Problem("event_unknown", f"/events/{typ}", f"Texzel has no event type {typ}.", "Pick a type from texzel ext events."))
        elif v != 1:
            out.append(Problem("event_unknown", f"/events/{typ}", f"Texzel has no version {v} of {typ}.", "Use v: 1."))
        if not (isinstance(ext, TaskConnector) and typ.startswith("task.")) and ext.handler_for(typ) is None:
            out.append(Problem("handler_missing", f"/events/{typ}", f"{typ} has no @ext.on handler.", f'Add @ext.on("{typ}").'))
    for typ in ext.event_handlers:
        if typ not in declared and not any(d.endswith(".*") and typ.startswith(d[:-1]) for d in declared):
            out.append(Problem("handler_undeclared", f"/events/{typ}", f"The code handles {typ}, but the manifest does not declare it.", f"Add {typ} to events."))
    action_ids = {a["id"] for a in man.get("actions") or []}
    for a in sorted(action_ids - set(ext.action_handlers)):
        out.append(Problem("handler_missing", "/actions", f"The action {a} has no @ext.action handler.", f'Add @ext.action("{a}").'))
    for a in sorted(set(ext.action_handlers) - action_ids):
        out.append(Problem("handler_undeclared", "/actions", f"The code has an action {a} that the manifest does not declare.", f"Add {a} to actions."))
    declared_schedules = set(man.get("schedules") or {}) if isinstance(man.get("schedules"), dict) else set()
    for n in sorted(declared_schedules - set(ext.schedule_handlers)):
        out.append(Problem("handler_missing", f"/schedules/{n}", f"The schedule {n} has no @ext.schedule handler.", f'Add @ext.schedule("{n}"), or remove the schedule.'))
    for n in sorted(set(ext.schedule_handlers) - declared_schedules):
        if not any(p.path == f"/schedules/{n}" for p in out):
            out.append(Problem("handler_undeclared", f"/schedules/{n}", f"The code has a schedule {n} that the manifest does not declare.", f"Add {n} to schedules."))
    declared_webhooks = set(man.get("webhooks") or {}) if isinstance(man.get("webhooks"), dict) else set()
    for n in sorted(declared_webhooks - set(ext.webhook_handlers)):
        out.append(Problem("handler_missing", f"/webhooks/{n}", f"The webhook {n} has no @ext.webhook handler.", f'Add @ext.webhook("{n}"), or remove the webhook.'))
    for n in sorted(set(ext.webhook_handlers) - declared_webhooks):
        if not any(p.path == f"/webhooks/{n}" for p in out):
            out.append(Problem("handler_undeclared", f"/webhooks/{n}", f"The code has a webhook {n} that the manifest does not declare.", f"Add {n} to webhooks."))
    for name, s in (man.get("settings") or {}).items():
        if s.get("options") and name not in ext.option_handlers:
            out.append(Problem("options_missing", f"/settings/{name}", f"The setting {name} has options: true and no @ext.options handler.", f'Add @ext.options("{name}").'))
    conn = man.get("connector") or {}
    if "tasks" in (conn.get("sync") or []):
        missing = {"create", "update", "delete", "list_items"} - ext.connector_calls() if isinstance(ext, TaskConnector) else {"all four calls"}
        if missing:
            out.append(Problem("connector_calls", "/connector", f"The TaskConnector lacks: {', '.join(sorted(missing))}.", "Write the four calls: create, update, delete and list_items."))
    if conn.get("calendar") and not (isinstance(ext, CalendarSource) and "list_events" in ext.connector_calls()):
        out.append(Problem("connector_calls", "/connector", "A CalendarSource needs list_events.", "Write list_events."))
    if isinstance(ext, CalendarSource) and ({"create_event", "delete_event"} & ext.connector_calls()) and "calendar:write" not in scopes:
        out.append(Problem("scope_missing", "/permissions/data", "The CalendarSource writes events (create_event or delete_event) and calendar:write is not in permissions.data.", "Add calendar:write to permissions.data."))
    for point in ext.hook_handlers:
        if point not in {h.get("point") for h in man.get("hooks") or []} and not any(p.path == f"/hooks/{point}" for p in out):
            out.append(Problem("handler_undeclared", f"/hooks/{point}", f"The code has a hook at {point} that the manifest does not declare.", f"Add {point} to hooks."))
    return out


def version_order(root: Path, manifest: dict) -> Problem | None:
    """`version` must be higher than the last version in CHANGELOG.md (when there is one)."""
    from packaging.version import Version, InvalidVersion
    cl = Path(root) / "CHANGELOG.md"
    if not cl.is_file():
        return None
    versions = re.findall(r"^##\s*\[?v?(\d+\.\d+\.\d+[^\s\]]*)", cl.read_text(), re.M)
    try:
        if versions and Version(manifest["version"]) <= max(Version(v) for v in versions):
            return Problem("version_order", "/version", f"{manifest['version']} is not higher than {max(versions, key=Version)} in CHANGELOG.md.", "Make version higher.")
    except InvalidVersion:
        return None
    return None
