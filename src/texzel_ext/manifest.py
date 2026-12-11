"""Read and check a manifest (build contract A1 to A6, P3).

`validate` is the one function. `texzel ext validate` calls it, and so does the Texzel server at install, so a manifest gets the same
errors in both places: `{code, path (JSON Pointer), message, fix}`. The codes are the table of docs/extensions/cli.md.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError as JsonSchemaError
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from . import devicecaps, risk

FILE_NAME = "texzel-extension.yaml"
OPEN_LICENCES = frozenset({
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0", "0BSD", "Zlib", "Unlicense", "CC0-1.0", "BSL-1.0", "EUPL-1.2",
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later"})
# The most time a before hook may ask for, by point (Q1). Every other point: 300 ms.
BUDGET_MAX = {"recording.before_store": 2000, "transcript.before_store": 60000}
BUDGET_DEFAULT_MAX = 300
# Fields a kind cannot have (manifest.md, `kind`).
_PERM_CODE_ONLY = ("network", "network_any", "credentials", "limits", "background")
KIND_FORBIDDEN: dict[str, list[str]] = {
    "no-code": ["entry", "url", "events", "actions", "hooks", "connector", "auth"] + [f"permissions/{p}" for p in (*_PERM_CODE_ONLY, "notices", "oauth_device")],
    "remote": ["entry", "contents", "hooks", "auth"] + [f"permissions/{p}" for p in _PERM_CODE_ONLY],
    "code": ["url", "contents"],
}
_SETTING_REF = re.compile(r"^\{settings\.([a-z][a-z0-9_]*)\}$")
# The web slots and the reply slot are for System Extensions only (plan-platform 5.3). The tray menu and the phone card are open to every extension.
SYSTEM_TARGETS = frozenset({"web.chat.attachment", "web.recording.panel", "web.memo.panel", "web.settings.section", "client.reply"})
# The API surfaces that this Texzel offers, by major version. `pipeline` and `ui` join with the System tier (WP-PF5) and the UI schema (WP-PF4).
OFFERED_API = {"events": 1, "device": 1}
# A device permission needs a device cluster that it uses. Alternatives in `requires` or `uses` count.
PERMISSION_CLUSTER = {"camera": "camera", "mic": "audio.in", "haptic": "haptic", "tone": "audio.out"}


@dataclass
class Problem:
    code: str
    path: str
    message: str
    fix: str = ""
    level: str = "error"  # error | warning

    def to_dict(self) -> dict:
        return {"code": self.code, "path": self.path, "message": self.message, "fix": self.fix}


@lru_cache(maxsize=1)
def schema() -> dict:
    return json.loads(resources.files("texzel_ext").joinpath("schemas/manifest.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    return Draft202012Validator(schema())


def pointer(parts) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def parse(text: str) -> dict:
    """The manifest text as a dict. YAML or JSON. Raises ValueError with a plain message."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"The manifest is not valid YAML: {str(e).splitlines()[0]}") from e
    if not isinstance(data, dict):
        raise ValueError("The manifest must be a mapping of fields.")
    return data


def load(path: str | Path) -> dict:
    """Read the manifest of a project folder or a file. Raises FileNotFoundError when `texzel-extension.yaml` is missing."""
    p = Path(path)
    if p.is_dir():
        p = p / FILE_NAME
    if not p.is_file():
        raise FileNotFoundError(f"There is no {FILE_NAME} in {p.parent}.")
    return parse(p.read_text(encoding="utf-8"))


def _fix(err) -> str:
    v = err.validator
    if v == "required":
        return f"Add {_missing(err)}."
    if v == "additionalProperties":
        return f"Remove {_unexpected(err)}, or check how it is spelled."
    if v == "enum":
        return "Use one of: " + ", ".join(str(x) for x in err.validator_value) + "."
    if v == "const":
        return f"Use {json.dumps(err.validator_value)}."
    if v in ("minLength", "maxLength", "minItems", "maxItems", "minimum", "maximum", "maxProperties"):
        return f"Keep it within the limit ({v} {err.validator_value})."
    if v == "pattern":
        return "Change it to match this pattern: " + str(err.validator_value)
    if v == "type":
        return f"Use a value of type {err.validator_value}."
    return "Change the value so that it matches the schema."


def _missing(err) -> str:
    m = re.match(r"'([^']+)' is a required property", err.message)
    return m.group(1) if m else "the missing field"


def _unexpected(err) -> str:
    m = re.search(r"\('([^']+)'", err.message)
    return m.group(1) if m else "the extra field"


def validate(manifest: dict, *, root: Path | None = None) -> list[Problem]:
    """Every problem of a manifest, sorted by path. Warnings have `level == "warning"`. `root` is the project folder, for the file checks."""
    out: list[Problem] = []
    if not isinstance(manifest, dict):
        return [Problem("schema", "", "The manifest must be a mapping of fields.", "Start with schema: 1.")]
    if "risk" in manifest:
        out.append(Problem("risk_set", "/risk", "The manifest has a risk field.", "Texzel computes the level. Remove risk."))
    kind = manifest.get("kind")
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    forbidden = KIND_FORBIDDEN.get(kind, [])
    for name in forbidden:
        top, _, sub = name.partition("/")
        has = (sub in perms) if sub else (top in manifest)
        if has and not (sub and perms.get(sub) in (False, None, [], {})):
            kind_name = {"no-code": "A no-code", "remote": "A remote", "code": "A code"}[kind]
            tail = " Your own server signs in to the service." if name == "auth" and kind == "remote" else ""
            out.append(Problem("kind_field", "/" + name, f"{kind_name} extension cannot have {name.replace('/', '.')}.", f"Remove {name.replace('/', '.')}.{tail}"))
    kind_reported = any(p.code == "kind_field" for p in out)
    source_needed = False
    for err in sorted(_validator().iter_errors(manifest), key=lambda e: (list(map(str, e.absolute_path)), e.message)):
        path = list(err.absolute_path)
        if err.validator == "not" and kind_reported:
            continue
        if err.validator == "additionalProperties" and path == [] and _unexpected(err) == "risk":
            continue
        if err.validator == "additionalProperties":
            name = _unexpected(err)
            out.append(Problem("schema", pointer(path + [name]), err.message, _fix(err)))
            continue
        if err.validator == "required" and not path and _missing(err) in ("source", "licence") and manifest.get("permissions"):
            source_needed = True
            continue
        if err.validator == "required":
            out.append(Problem("schema", pointer(path + [_missing(err)]), err.message, _fix(err)))
            continue
        out.append(Problem("schema", pointer(path), err.message, _fix(err)))
    lv = risk.level(manifest) if isinstance(manifest.get("permissions"), dict) or kind in ("no-code", "remote", "code") else "safe"
    if lv == "extreme" or source_needed:
        lic = manifest.get("licence")
        if not manifest.get("source"):
            out.append(Problem("extreme_source", "/source", "An Extreme permission needs source.", "Add source: the https address of your public repository."))
        if not lic or lic not in OPEN_LICENCES:
            out.append(Problem("extreme_source", "/licence", "An Extreme permission needs an open source licence.", "Add licence: an open source SPDX id such as Apache-2.0 or MIT."))
    settings = manifest.get("settings") if isinstance(manifest.get("settings"), dict) else {}
    network = list(perms.get("network") or []) if isinstance(perms.get("network"), list) else []
    for i, host in enumerate(network):
        m = _SETTING_REF.match(str(host))
        if m and (settings.get(m.group(1)) or {}).get("format") != "url":
            out.append(Problem("network_setting", f"/permissions/network/{i}", f"{host} does not name a setting with format: url.", f"Add a setting named {m.group(1)} with type: string and format: url."))
    cred = (perms.get("credentials") or {}).get("direct") if isinstance(perms.get("credentials"), dict) else None
    for i, host in enumerate(cred or []):
        if host not in network:
            out.append(Problem("credentials_host", f"/permissions/credentials/direct/{i}", f"{host} is in credentials.direct but not in network.", f"Add {host} to permissions.network."))
    auth = manifest.get("auth") if isinstance(manifest.get("auth"), dict) else {}
    inj = auth.get("inject") if isinstance(auth.get("inject"), dict) else None
    if inj and inj.get("host") and inj["host"] not in network:
        out.append(Problem("inject_host", "/auth/inject/host", f"{inj['host']} is not in permissions.network.", f"Add {inj['host']} to permissions.network."))
    if inj and _SETTING_REF.match(str(inj.get("host", ""))) and (settings.get(_SETTING_REF.match(inj["host"]).group(1)) or {}).get("format") != "url":
        out.append(Problem("network_setting", "/auth/inject/host", f"{inj['host']} does not name a setting with format: url.", "Add a setting with format: url."))
    if auth.get("type") == "oauth2_device":
        if not perms.get("oauth_device"):
            out.append(Problem("oauth_permission", "/permissions/oauth_device", "auth.type oauth2_device needs permissions.oauth_device: true.", "Add oauth_device: true to permissions."))
        if (settings.get("client_id") or {}).get("type") != "string":
            out.append(Problem("oauth_client", "/settings/client_id", "auth.type oauth2_device needs a setting client_id with type: string.", "Add a setting named client_id with type: string."))
        from .oauthdevice import host_of
        for key in ("device_url", "token_url"):
            url = str(auth.get(key, ""))
            host_part = url.split("://", 1)[-1].split("/", 1)[0]
            if "{" in host_part:
                out.append(Problem("oauth_host", f"/auth/{key}", f"The host of {key} must be fixed text.", "Put {settings.<name>} in the path only."))
            elif host_of(url) not in network:
                out.append(Problem("oauth_host", f"/auth/{key}", f"The host of {key} is not in permissions.network.", f"Add {host_of(url)} to permissions.network."))
            for name in re.findall(r"\{settings\.([a-z][a-z0-9_]*)\}", url):
                if (settings.get(name) or {}).get("type") != "string":
                    out.append(Problem("oauth_setting", f"/auth/{key}", f"{key} names the setting {name}, which is not a string setting.", f"Add a setting named {name} with type: string."))
    conn = manifest.get("connector") if isinstance(manifest.get("connector"), dict) else None
    data = set(perms.get("data") or []) if isinstance(perms.get("data"), list) else set()
    if conn:
        if "tasks" in (conn.get("sync") or []) and not {"tasks:read", "tasks:write"} <= data:
            out.append(Problem("connector_scopes", "/permissions/data", "sync: [tasks] needs tasks:read and tasks:write.", "Add tasks:read and tasks:write to permissions.data."))
        if conn.get("calendar") and "calendar:read" not in data:
            out.append(Problem("connector_scopes", "/permissions/data", "calendar: true needs calendar:read.", "Add calendar:read to permissions.data."))
    for i, h in enumerate(manifest.get("hooks") or []):
        if isinstance(h, dict):
            cap = BUDGET_MAX.get(h.get("point"), BUDGET_DEFAULT_MAX)
            if int(h.get("budget_ms", 300) or 0) > cap:
                out.append(Problem("budget_point", f"/hooks/{i}/budget_ms", f"{h.get('point')} allows at most {cap} ms.", f"Set budget_ms to {cap} or less."))
    for i, a in enumerate(manifest.get("actions") or []):
        if isinstance(a, dict):
            out.extend(_action_problems(i, a))
    if root is not None and kind == "no-code":
        for group in ("templates", "workflows"):
            for j, rel in enumerate((manifest.get("contents") or {}).get(group) or []):
                if not (root / rel).is_file():
                    out.append(Problem("contents_file", f"/contents/{group}/{j}", f"{rel} is not in the project.", f"Add the file, or remove it from contents.{group}."))
    out.extend(_contract_problems(manifest, root, kind))
    if manifest.get("hooks"):
        out.append(Problem("hook_level", "/hooks", "Only Verified extensions may have hooks. The catalog turns them off for other levels.", "Ask for a Verified review, or remove hooks.", "warning"))
    seen: set[tuple[str, str]] = set()
    unique = []
    for p in sorted(out, key=lambda p: (p.path, p.code)):
        if (p.code, p.path) not in seen:
            seen.add((p.code, p.path))
            unique.append(p)
    return unique


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _ref_problems(path: str, refs) -> list[Problem]:
    """A reference that the schema pattern lets through but that names no cluster or feature."""
    out = []
    for j, ref in enumerate(_list(refs)):
        if isinstance(ref, str) and devicecaps._REF.match(ref):
            why = devicecaps.check_ref(ref)
            if why:
                out.append(Problem("requires_unknown", f"{path}/{j}", why, "Use a cluster or a feature from docs/extensions/device-profiles.md."))
    return out


def _contract_problems(manifest: dict, root: Path | None, kind) -> list[Problem]:
    """The checks of the platform contract (WP-PF0): tier, requires and parts. The same codes in `texzel ext validate` and on the server."""
    out: list[Problem] = []
    tier = manifest.get("tier", "standard")
    req = _dict(manifest.get("requires"))
    for name, rng in _dict(req.get("api")).items():
        m = re.match(r"^\^([1-9][0-9]{0,2})$", str(rng))
        have = OFFERED_API.get(name)
        if m and have is None:
            out.append(Problem("api_unsupported", f"/requires/api/{name}", f"This Texzel does not offer the {name} API yet.", f"Remove requires.api.{name}, or wait for a Texzel that offers it."))
        elif m and int(m.group(1)) != have:
            out.append(Problem("api_unsupported", f"/requires/api/{name}", f"This Texzel offers the {name} API at version {have}. The extension needs {rng}.", f"Use ^{have}."))
    for name, spec in _dict(req.get("clients")).items():
        try:
            SpecifierSet(str(spec))
        except InvalidSpecifier:
            out.append(Problem("client_range", f"/requires/clients/{name}", f"{spec} is not a PEP 440 version specifier.", "Write it like >=0.6."))
    dev = _dict(req.get("device"))
    out += _ref_problems("/requires/device/required", dev.get("required")) + _ref_problems("/requires/device/optional", dev.get("optional"))
    for ref in set(_list(dev.get("required"))) & set(_list(dev.get("optional"))):
        out.append(Problem("requires_conflict", "/requires/device/optional", f"{ref} is in required and in optional.", "Keep it in one of them."))
    parts = _dict(manifest.get("parts"))
    seen: set[str] = set()
    for i, s in enumerate(_list(parts.get("surfaces"))):
        s = _dict(s)
        target = s.get("target")
        if target in seen:
            out.append(Problem("part_duplicate", f"/parts/surfaces/{i}/target", f"{target} is used twice.", "Use each target once."))
        seen.add(target)
        if target in SYSTEM_TARGETS and tier != "system":
            out.append(Problem("tier_required", f"/parts/surfaces/{i}/target", f"{target} is for System Extensions.", "Set tier: system, or use tray.menu or mobile.home.card."))
        if root is not None and isinstance(s.get("view"), str) and not (root / s["view"]).is_file():
            out.append(Problem("parts_file", f"/parts/surfaces/{i}/view", f"{s['view']} is not in the project.", "Add the file, or fix the path."))
    ids: set[str] = set()
    for i, p in enumerate(_list(parts.get("wearable"))):
        p = _dict(p)
        base = f"/parts/wearable/{i}"
        pid = p.get("id")
        if pid in ids:
            out.append(Problem("part_duplicate", f"{base}/id", f"The Wearable App id {pid} is used twice.", "Give each app its own id."))
        ids.add(pid)
        if isinstance(p.get("api"), int) and p["api"] > devicecaps.HOST_API:
            out.append(Problem("wearable_api", f"{base}/api", f"This Texzel knows the host API revision {devicecaps.HOST_API}. The app needs {p['api']}.", f"Use api: {devicecaps.HOST_API}."))
        out += _ref_problems(f"{base}/requires", p.get("requires")) + _ref_problems(f"{base}/uses", p.get("uses"))
        for name, cls in _dict(p.get("fields")).items():
            if cls == "secret":
                out.append(Problem("wearable_secret_field", f"{base}/fields/{name}", f"{name} is a secret field. A secret never goes to a device.", "Remove the field, or keep the secret on the server."))
        if p.get("type") == "action":
            for key in ("screens", "variants"):
                if key in p:
                    out.append(Problem("wearable_screens", f"{base}/{key}", "An action app has no screen.", f"Remove {key}, or use type: glance or app."))
        elif p.get("type") in ("glance", "app") and "screens" not in p:
            out.append(Problem("wearable_screens", f"{base}/screens", f"A {p['type']} needs screens.", "Add screens, or use type: action."))
        used = [devicecaps.split_ref(a) for r in _list(p.get("requires")) + _list(p.get("uses")) if isinstance(r, str) for a in r.split("|")]
        have = {u[0] for u in used if u}
        for perm in _list(p.get("permissions")):
            need = PERMISSION_CLUSTER.get(perm)
            if need and need not in have:
                out.append(Problem("permission_cluster", f"{base}/permissions", f"The permission {perm} needs {need} in requires or uses.", f"Add {need} to requires or uses."))
        if root is not None:
            files = [("screens", f) for f in ([p["screens"]] if isinstance(p.get("screens"), str) else list(_dict(p.get("screens")).values()))]
            files += [(f"variants/{k}", v) for k, v in _dict(p.get("variants")).items()] + ([("script", p["script"])] if isinstance(p.get("script"), str) else [])
            for key, rel in files:
                if isinstance(rel, str) and not (root / rel).is_file():
                    out.append(Problem("parts_file", f"{base}/{key}", f"{rel} is not in the project.", "Add the file, or fix the path."))
    action_ids = {a.get("id") for a in _list(manifest.get("actions")) if isinstance(a, dict)}
    dids: set[str] = set()
    for i, a in enumerate(_list(parts.get("device_actions"))):
        a = _dict(a)
        base = f"/parts/device_actions/{i}"
        if a.get("id") in dids:
            out.append(Problem("part_duplicate", f"{base}/id", f"The device action id {a.get('id')} is used twice.", "Give each device action its own id."))
        dids.add(a.get("id"))
        if kind == "no-code":
            out.append(Problem("kind_field", "/parts/device_actions", "A no-code extension cannot have device_actions. It has no actions.", "Remove parts.device_actions."))
        elif a.get("action") not in action_ids:
            out.append(Problem("device_action_unknown", f"{base}/action", f"{a.get('action')} is not in actions.", "Name an action that the manifest declares."))
        out += _ref_problems(f"{base}/requires", a.get("requires"))
    if tier == "system":
        out.append(Problem("tier_level", "/tier", "Only Verified versions may be System Extensions in the catalog. Another server lists others only in Developer mode.", "Ask for a Verified review.", "warning"))
    return out


def _action_problems(i: int, a: dict) -> list[Problem]:
    out = []
    ok = True
    for key in ("inputs", "output"):
        if key in a:
            try:
                Draft202012Validator.check_schema(a[key])
            except JsonSchemaError as e:
                ok = False
                out.append(Problem("action_schema", f"/actions/{i}/{key}", f"The {key} schema of {a.get('id')} is not valid JSON Schema: {e.message[:120]}", "Fix the schema."))
    if ok and "sample" in a and "output" in a:
        errs = list(Draft202012Validator(a["output"]).iter_errors(a["sample"]))
        if errs:
            out.append(Problem("action_schema", f"/actions/{i}/sample", f"The sample of {a.get('id')} does not match its output: {errs[0].message[:120]}", "Change sample so that it matches output."))
    return out


def check_server(manifest: dict, server_version: str) -> Problem | None:
    """A6: the server's version must be in the manifest's `texzel` range (PEP 440)."""
    try:
        spec = SpecifierSet(str(manifest.get("texzel", "")))
        ver = Version(server_version)
    except (InvalidSpecifier, InvalidVersion):
        return Problem("schema", "/texzel", "The texzel range is not a PEP 440 version specifier.", "Write it like >=0.2.")
    if not spec.contains(ver, prereleases=True):
        return Problem("server_too_old", "/texzel", f"This extension needs Texzel {manifest.get('texzel')}. This server is {server_version}.", "Update the server, or install an older version of the extension.")
    return None


def errors_only(problems: list[Problem]) -> list[Problem]:
    return [p for p in problems if p.level == "error"]


def report(problems: list[Problem]) -> dict:
    """The `--json` form of `texzel ext validate`."""
    errs = errors_only(problems)
    return {"ok": not errs, "errors": [p.to_dict() for p in errs], "warnings": [p.to_dict() for p in problems if p.level == "warning"]}
