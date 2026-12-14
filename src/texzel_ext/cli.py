"""The `texzel` command of the SDK: `texzel ext ...` and `texzel workflow validate` (docs/extensions/cli.md, build contract K1 to K12).

Exit codes: 0 worked, 1 a check failed, 2 the command or an option is wrong, 3 could not reach a server or a file, 4 the server refused.
Any other command goes to the Texzel server's own `texzel` command when it is installed (K1).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__, codecheck, eventscope, fixtures, index as indexlib, manifest as mf, package, pypi, risk, scan as scanlib, signing, template

KEY_DIR = Path(os.environ.get("TEXZEL_EXT_KEYS", Path.home() / ".config" / "texzel-ext"))


def out(args, data: dict, text: str = "") -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False))
    elif text:
        print(text)


def _root(args) -> Path:
    return Path(getattr(args, "path", None) or ".").resolve()


# ---------------------------------------------------------------- validate
def run_validate(root: Path) -> tuple[dict, int]:
    try:
        man = mf.load(root)
    except FileNotFoundError as e:
        return {"ok": False, "errors": [{"code": "manifest_missing", "path": "", "message": str(e), "fix": "Run texzel ext new, or go to the project folder."}]}, 3
    except ValueError as e:
        return {"ok": False, "errors": [{"code": "schema", "path": "", "message": str(e), "fix": "Fix the YAML."}]}, 1
    problems = mf.validate(man, root=root)
    if not any(p.level == "error" for p in problems):
        problems += codecheck.check(root, man)
        vo = codecheck.version_order(root, man)
        if vo:
            problems.append(vo)
    rep = mf.report(problems)
    rep["level"] = risk.level(man)
    if man.get("kind") == "code":
        res = scanlib.scan_folder(root, man)
        rep["derived_level"], rep["shown_level"] = res.derived, res.shown
    rep["id"], rep["version"], rep["kind"] = man.get("id"), man.get("version"), man.get("kind")
    return rep, 0 if rep["ok"] else 1


def cmd_validate(args) -> int:
    rep, code = run_validate(_root(args))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False))
    elif rep["ok"]:
        print(f"OK: {rep['id']} {rep['version']} ({rep['kind']}) Level: {rep['level'].capitalize()}")
        for w in rep["warnings"]:
            print(f"W {w['code']} {w['path']}  {w['message']}")
    else:
        for e in rep["errors"]:
            print(f"E {e['code']} {e['path']}  {e['message']} {e['fix']}")
    return code


def cmd_scan(args) -> int:
    """What the code of a project (or of a `.tzx` with --package) uses, read with ast and never run. Exit 1 for undeclared access or code that cannot be read."""
    try:
        res = scanlib.scan_package(Path(args.package).read_bytes()) if args.package else scanlib.scan_folder(_root(args))
    except package.PackageError as e:
        out(args, {"ok": False, "errors": [{"code": "package_invalid", "message": str(e)}]}, f"E {e}")
        return 1
    except pypi.PyPIUnavailable as e:
        out(args, {"ok": False, "errors": [{"code": "pypi_unavailable", "message": str(e)}]}, f"E {e}")
        return 1
    problems = res.problems()
    errors, warnings = [p.to_dict() for p in problems if p.level == "error"], [p.to_dict() for p in problems if p.level != "error"]
    lines = [f"{'OK' if res.ok else 'Stopped'}: derived {res.derived}, declared {res.declared}, shown {res.shown}. Hosts: {', '.join(res.hosts) or 'none'}. Scopes: {', '.join(res.scopes) or 'none'}."]
    lines += [f"E {p.code} {p.path}  {p.message} {p.fix}" for p in problems if p.level == "error"] + [f"W {p.code}  {p.message}" for p in problems if p.level != "error"]
    out(args, {**res.to_dict(), "errors": errors, "warnings": warnings}, "\n".join(lines))
    return 0 if res.ok else 1


# ---------------------------------------------------------------- new
def cmd_new(args) -> int:
    dest = Path(args.dir or args.name)
    if args.connector and args.kind != "code":
        msg = f"--connector {args.connector} needs a code project; a {args.kind} project has no connector code."
        out(args, {"ok": False, "errors": [{"code": "connector_kind", "path": "--connector", "message": msg, "fix": "Drop --connector, or use --kind code."}]}, msg)
        return 2
    try:
        events = [e for e in (args.events or "").split(",") if e]
        made = template.write(dest, name=args.name, kind=args.kind, connector=args.connector, ext_id=args.id or _default_id(args.name), events=events or None)
    except FileExistsError as e:
        out(args, {"ok": False, "errors": [{"code": "not_empty", "path": str(dest), "message": str(e), "fix": "Choose an empty folder."}]}, str(e))
        return 1
    out(args, {"ok": True, "dir": str(dest), "files": made}, f"Made {dest}/ with {len(made)} files.")
    return 0


def _default_id(name: str) -> str:
    try:
        user = subprocess.run(["git", "config", "user.name"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        user = ""
    return f"io.github.{template.slug(user) if user else 'you'}.{template.slug(name)}"


# ---------------------------------------------------------------- test
def cmd_test(args) -> int:
    root = _root(args)
    results: dict = {}
    rep, code = run_validate(root)
    results["validate"] = rep
    if code:
        out(args, {"ok": False, **results}, "validate failed:\n" + "\n".join(f"E {e['code']} {e['path']}  {e['message']}" for e in rep["errors"]))
        return 1
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"] + (["-k", args.k] if args.k else [])
    wheel_zips = [str(w) for w in codecheck.wheel_paths(root)]  # as the runtime does: zip files on the path, ahead of the code, nothing unpacked
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([*wheel_zips, str(root / "src"), str(root), os.environ.get("PYTHONPATH", "")])}
    r = subprocess.run(cmd, cwd=root, capture_output=True, text=True, env=env)
    results["pytest"] = {"ok": r.returncode == 0, "output": (r.stdout + r.stderr)[-4000:]}
    if wheel_zips and r.returncode != 0:  # a library that reads its own files from the disk fails here, so the author learns why before the owner does
        results["wheels_note"] = (f"This test loads each wheel as a zip file, as Texzel does ({', '.join(Path(w).name for w in wheel_zips)}). A library that opens its own data files with open() "
                                  "and a path cannot work from a zip file. Read them with importlib.resources, or choose another library.")
    if not args.json:
        print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()[-300:])
        if results.get("wheels_note"):
            print("W", results["wheels_note"])
    contract = _contract(root)
    results["contract"] = contract
    closed = _closed_run(root)
    results["closed_run"] = closed
    ok = results["pytest"]["ok"] and contract["ok"] and closed["ok"]
    if not args.json:
        for c in (contract, closed):
            for e in c["errors"]:
                print("E", e)
        print("OK" if ok else "Failed")
    else:
        print(json.dumps({"ok": ok, **results}))
    return 0 if ok else 1


def _contract(root: Path) -> dict:
    """Every action sample matches its output schema, and every event of `events` has a sample that validates."""
    errs = []
    man = mf.load(root)
    for p in mf.validate(man, root=root):
        if p.code == "action_schema":
            errs.append(p.message)
    for typ in (man.get("events") or {}):
        if not typ.endswith(".*") and not fixtures.names(typ):
            errs.append(f"No sample event for {typ}.")
    return {"ok": not errs, "errors": errs}


def _closed_run(root: Path) -> dict:
    """Fire one sample of each declared event with every host closed that `network` does not name. A request to another host fails and names the host."""
    from .testing import Harness
    from .errors import BlockedHost
    man = mf.load(root)
    if man.get("kind") != "code":
        return {"ok": True, "errors": []}
    errs = []
    ext = codecheck.import_entry(root, man["entry"])
    for typ in (man.get("events") or {}):
        if typ.endswith(".*"):
            continue
        h = Harness(ext, manifest=man, root=root)
        try:
            h.fire(typ)
        except BlockedHost as e:
            errs.append(str(e))
        except Exception:  # noqa: BLE001 - an unanswered fake request is not a closed-run failure
            pass
    return {"ok": not errs, "errors": errs}


# ---------------------------------------------------------------- dev, fire, call, logs
def _kv(items) -> dict:
    return dict(i.split("=", 1) for i in items or [])


def cmd_dev(args) -> int:
    from .devserver import Dev
    d = Dev(_root(args), settings=_kv(args.setting), secrets=_kv(args.secret), routes_=_kv(args.route), port=args.port or 0)
    d.start()
    d.run_forever()
    return 0


def cmd_fire(args) -> int:
    from .devserver import send
    ev = fixtures.load(args.type, args.fixture or "default") if not args.payload else {**fixtures.load(args.type), "payload": json.loads(Path(args.payload).read_text())}
    scopes = set(((mf.load(_root(args)).get("permissions") or {}).get("data")) or [])
    ev = eventscope.cut_event(ev, scopes, ev.get("payload", {}).get("extension"))  # the dev server stands in for Texzel: it sends what Texzel would send
    if ev is None:
        out(args, {"ok": False, "errors": [{"code": "not_sent", "message": "Texzel would not send this event: the extension has no scope for it."}]}, "Texzel would not send this event: the extension has no scope for it.")
        return 1
    try:
        results = [send(_root(args), "/events", ev) for _ in range(2 if args.twice else 1)]
    except ConnectionError as e:
        out(args, {"ok": False, "errors": [{"code": "not_running", "message": str(e)}]}, str(e))
        return 3
    ok = all(c < 300 for c, _ in results)
    out(args, {"ok": ok, "results": [{"status": c, "body": b} for c, b in results]}, "\n".join(f"{c} {json.dumps(b)}" for c, b in results))
    return 0 if ok else 1


def cmd_call(args) -> int:
    from .devserver import send
    what = args.what
    if what == "action":
        path, body = f"/actions/{args.name}", {"action": args.name, "inputs": json.loads(Path(args.input).read_text()) if args.input else {}}
    elif what == "options":
        path, body = f"/options/{args.name}", {}
    elif what == "list_items":
        path, body = "/tasks/list", {}
    else:
        path, body = "/test", {}
    try:
        code, data = send(_root(args), path, body)
    except ConnectionError as e:
        out(args, {"ok": False, "errors": [{"code": "not_running", "message": str(e)}]}, str(e))
        return 3
    out(args, {"ok": code < 300, "status": code, "body": data}, f"{code} {json.dumps(data)}")
    return 0 if code < 300 else 1


def cmd_logs(args) -> int:
    f = _root(args) / ".texzel-dev" / "logs.jsonl"
    lines = [json.loads(x) for x in f.read_text().splitlines()] if f.is_file() else []
    out(args, {"ok": True, "lines": lines}, "\n".join(f"{x['level']} {x['text']}" for x in lines))
    return 0


# ---------------------------------------------------------------- events, schema
def cmd_events(args) -> int:
    root_schema = json.loads((Path(__file__).parent / "schemas" / "events.schema.json").read_text())["$defs"]
    if not args.type:
        data = {"ok": True, "events": [{"type": t, "v": 1, "samples": fixtures.names(t)} for t in fixtures.types()]}
        out(args, data, "\n".join(f"{e['type']}  v1  {', '.join(e['samples'])}" for e in data["events"]))
        return 0
    if args.type not in fixtures.types():
        out(args, {"ok": False, "errors": [{"code": "event_unknown", "message": f"No event type {args.type}."}]}, f"No event type {args.type}.")
        return 1
    if args.schema:
        print(json.dumps(root_schema.get(args.type, {}), indent=None if args.json else 2))
    elif args.fixtures:
        for n in fixtures.names(args.type):
            print(n if not args.json else json.dumps(fixtures.load(args.type, n)))
    else:
        print(json.dumps(fixtures.load(args.type), indent=2))
    return 0


def cmd_schema(args) -> int:
    files = {"manifest": "manifest.schema.json", "events": "events.schema.json", "index": "index.schema.json"}
    if args.name == "workflow":
        try:
            from texzel_server import wfschema  # noqa: F401
            print(json.dumps(wfschema.SCHEMA if hasattr(wfschema, "SCHEMA") else {}))
            return 0
        except ImportError:
            print("The workflow schema comes with the Texzel server: GET /api/v1/schema/workflow.json.", file=sys.stderr)
            return 3
    print((Path(__file__).parent / "schemas" / files[args.name]).read_text())
    return 0


# ---------------------------------------------------------------- package, keys, sign, verify
def cmd_package(args) -> int:
    root = _root(args)
    if not args.skip_tests:
        ns = argparse.Namespace(path=str(root), json=False, k=None)
        if cmd_test(ns):
            return 1
    else:
        rep, code = run_validate(root)
        if code:
            out(args, rep, "validate failed")
            return 1
    wheels: list[Path] = []
    plan = None
    man = mf.load(root)
    if man.get("kind") == "code" and args.wheels:
        try:
            plan = package.fetch_wheels(args.wheels, root / "dist" / "wheels")
        except package.PackageError as e:
            out(args, {"ok": False, "errors": [{"code": "wheels_invalid", "message": str(e)}]}, f"E {e}")
            return 1
        wheels = plan.keep
        if not args.json:
            print("\n".join(plan.lines()))
    path, digest = package.build(root, Path(args.out) if args.out else None, wheels)
    result = {"ok": True, "path": str(path), "sha256": digest}
    if plan:
        result |= {"wheels": [p.name for p in plan.keep], "skipped": [{"file": n, "why": why} for n, why in plan.skipped]}
    out(args, result, f"{path}\nsha256 {digest}")
    return 0


def _password(args) -> str:
    return os.environ.get("TEXZEL_EXT_KEY_PASSWORD") if os.environ.get("TEXZEL_EXT_KEY_PASSWORD") is not None else getpass.getpass("Password for the secret key: ")


def cmd_keygen(args) -> int:
    try:
        key_id = signing.keygen(KEY_DIR / "minisign.key", KEY_DIR / "minisign.pub", _password(args), force=args.force)
    except FileExistsError as e:
        out(args, {"ok": False, "errors": [{"code": "key_exists", "message": str(e)}]}, str(e))
        return 1
    out(args, {"ok": True, "key_id": key_id, "public_key": signing.key_text_for_index(KEY_DIR / "minisign.pub")}, f"Made {KEY_DIR / 'minisign.key'} and minisign.pub (key {key_id}). Keep a copy of the secret key somewhere safe.")
    return 0


def cmd_sign(args) -> int:
    f = Path(args.file)
    base = f.name.removesuffix(".tzx")
    man, _ = package.read(f.read_bytes())
    digest = package.sha256_bytes(f.read_bytes())
    key = Path(args.key) if args.key else KEY_DIR / "minisign.key"
    try:
        sig = signing.sign_file(f, key, _password(args), signing.trusted_comment(man["id"], man["version"], digest))
    except (signing.SignatureError, FileNotFoundError) as e:
        out(args, {"ok": False, "errors": [{"code": "sign_failed", "message": str(e)}]}, str(e))
        return 1
    out(args, {"ok": True, "signature": str(sig)}, f"Wrote {sig}")
    return 0


def cmd_verify(args) -> int:
    f = Path(args.file)
    sig = Path(str(f) + ".minisig")
    pub = Path(args.pub) if args.pub else KEY_DIR / "minisign.pub"
    try:
        data = f.read_bytes()
        man, _ = package.read(data)
        comment = signing.verify_file(data, sig.read_text(), pub)
        want = signing.trusted_comment(man["id"], man["version"], package.sha256_bytes(data))
        if comment != want:
            raise signing.SignatureError("The signature is for another version.")
    except (signing.SignatureError, package.PackageError) as e:
        out(args, {"ok": False, "errors": [{"code": "bad_signature", "message": str(e)}]}, f"E {e}")
        return 1
    except FileNotFoundError as e:
        out(args, {"ok": False, "errors": [{"code": "file_missing", "message": str(e)}]}, str(e))
        return 3
    out(args, {"ok": True, "trusted_comment": comment}, "OK: the signature and SHA256SUMS match.")
    return 0


def cmd_index_check(args) -> int:
    """The checks of the index CI on a checkout of the index (`--path`), with the packages in `--artifacts`. Exit 0 when there is no problem."""
    from . import indexci
    pub = [signing.key_text_for_index(Path(k)) if Path(k).is_file() else k for k in args.texzel_key]
    found = indexci.check_index(_root(args), Path(args.artifacts), account=args.account, texzel_public=pub, maintainers=set(filter(None, (args.maintainers or "").split(","))),
                                base=Path(args.base) if args.base else None, only=set(args.only) if args.only else None)
    errors = [p for p in found if p.level == "error"]
    out(args, {"ok": not errors, "errors": [p.to_dict() for p in errors]}, "OK: the index passes every check." if not errors else "\n".join(f"E {p.path}: {p.message} {p.fix}" for p in errors))
    return 1 if errors else 0


# ---------------------------------------------------------------- install, publish
def cmd_install(args) -> int:
    import httpx
    token = args.token or os.environ.get("TEXZEL_TOKEN", "")
    src = args.source
    try:
        files = {"package": (Path(src).name, Path(src).read_bytes())} if not src.startswith("https://") else None
        r = httpx.post(args.server.rstrip("/") + "/api/v1/extensions", headers={"authorization": f"Bearer {token}"}, files=files, data={} if files else {"url": src}, timeout=60)
    except (OSError, httpx.HTTPError) as e:
        out(args, {"ok": False, "errors": [{"code": "unreachable", "message": str(e)}]}, f"Could not reach the server: {e}")
        return 3
    if r.status_code in (401, 403):
        out(args, {"ok": False, "errors": [{"code": "refused", "message": r.text[:300]}]}, "The server refused the token. Use a full access token.")
        return 4
    if r.status_code >= 400:
        out(args, {"ok": False, "errors": [{"code": "install_failed", "message": r.text[:300]}]}, f"E {r.text[:300]}")
        return 1
    body = r.json()
    out(args, {"ok": True, **body}, f"Waiting for you: open Settings > Extensions on {args.server} to confirm.")
    return 0


def cmd_push(args) -> int:
    """Send a built package to a server's incoming slot for its extension. It only stages the file: the owner looks at it and presses Update on the server."""
    import httpx
    token = args.token or os.environ.get("TEXZEL_TOKEN", "")
    f = Path(args.file)
    try:
        data = f.read_bytes()
        man, files = package.read(data)
    except (OSError, package.PackageError) as e:
        out(args, {"ok": False, "errors": [{"code": "package_invalid", "message": str(e)}]}, f"E {e}")
        return 1
    res = scanlib.scan(files, man)  # the server refuses what the scanner refuses, so say it here first
    if not res.ok:
        errors = [p for p in res.problems(notes=False)]
        out(args, {"ok": False, "errors": [p.to_dict() for p in errors]}, "\n".join(f"E {p.code} {p.path}  {p.message} {p.fix}" for p in errors))
        return 1
    sig = Path(args.signature) if args.signature else Path(str(f) + ".minisig")
    upload = {"package": (f.name, data)}
    if sig.is_file():
        upload["signature"] = (sig.name, sig.read_bytes())
    try:
        r = httpx.post(args.server.rstrip("/") + f"/api/v1/extensions/{man['id']}/incoming", headers={"authorization": f"Bearer {token}"}, files=upload, timeout=60)
    except (OSError, httpx.HTTPError) as e:
        out(args, {"ok": False, "errors": [{"code": "unreachable", "message": str(e)}]}, f"Could not reach the server: {e}")
        return 3
    if r.status_code in (401, 403):
        out(args, {"ok": False, "errors": [{"code": "refused", "message": r.text[:300]}]}, "The server refused the token. It needs the extensions:push scope, which the owner makes on the extension's page.")
        return 4
    if r.status_code >= 400:
        out(args, {"ok": False, "errors": [{"code": "push_failed", "message": r.text[:300]}]}, f"E {r.text[:300]}")
        return 1
    out(args, {"ok": True, "id": man["id"], "version": man["version"], "signed": "signature" in upload}, f"Sent {man['id']} {man['version']}{'' if 'signature' in upload else ' (no signature file)'}. "
        f"Nothing is installed yet: the owner opens the extension on {args.server} and presses Update.")
    return 0


def cmd_egress(args) -> int:
    """What each extension on a server may reach now (the effective egress policy). Reads GET /api/v1/data-boundary/extensions, which needs a token with boundary:read."""
    import httpx
    token = args.token or os.environ.get("TEXZEL_TOKEN", "")
    url = args.server.rstrip("/") + "/api/v1/data-boundary/extensions" + (f"/{args.id}" if args.id else "")
    try:
        r = httpx.get(url, headers={"authorization": f"Bearer {token}"}, timeout=20)
    except (OSError, httpx.HTTPError) as e:
        out(args, {"ok": False, "errors": [{"code": "unreachable", "message": str(e)}]}, f"Could not reach the server: {e}")
        return 3
    if r.status_code in (401, 403):
        out(args, {"ok": False, "errors": [{"code": "refused", "message": r.text[:300]}]}, "The server refused the token. It needs the boundary:read scope.")
        return 4
    if r.status_code >= 400:
        out(args, {"ok": False, "errors": [{"code": "failed", "message": r.text[:300]}]}, f"E {r.text[:300]}")
        return 1
    body = r.json()
    lines = [f"Level {body.get('level')}. Firewall: {body.get('firewall')}. " + ("Enforced by the runtime." if body.get("enforced") else (body.get("note") or "Not enforced yet."))]
    for e in body.get("extensions", []):
        lines.append(f"{e['ext_id']}: proxy {'open' if e['proxy'] else 'closed'}" + (", may reach any host" if e.get("network_any_open") else ""))
        lines += [f"  {'allow' if h['allowed'] else 'deny '} {h['host']}" + ("" if h["allowed"] else f"  ({h['reason']})") for h in e["hosts"]]
    out(args, {"ok": True, **body}, "\n".join(lines))
    return 0


def cmd_publish(args) -> int:
    root = _root(args)
    man = mf.load(root)
    digest = ""
    pkg = next(iter(sorted((root / "dist").glob("*.tzx"))), None)
    if pkg:
        digest = package.sha256_bytes(pkg.read_bytes())
    key = signing.key_text_for_index(KEY_DIR / "minisign.pub") if (KEY_DIR / "minisign.pub").is_file() else ""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()
    doc = indexlib.entry_for(digest or "0" * 64, man, artifact=args.artifact_url, signature=args.artifact_url + ".minisig", commit=commit if len(commit) == 40 else "", key=key)
    problems = indexlib.validate_file(doc)
    if args.dry_run:
        import yaml
        print(json.dumps(doc) if args.json else yaml.safe_dump(doc, sort_keys=False))
        return 1 if problems else 0
    if problems or not args.index:
        out(args, {"ok": False, "errors": [p.to_dict() for p in problems] or [{"code": "index_missing", "message": "Give --index <git address>."}]}, "Give --index <git address>, or use --dry-run.")
        return 1 if problems else 2
    return _open_pull_request(args, root, doc)


def _open_pull_request(args, root: Path, doc: dict) -> int:
    import tempfile
    import yaml
    with tempfile.TemporaryDirectory() as tmp:
        steps = [["git", "clone", "--depth", "1", args.index, tmp]]
        for s in steps:
            if subprocess.run(s, capture_output=True).returncode:
                print("Could not clone the index.", file=sys.stderr)
                return 3
        branch = f"{doc['id']}-{doc['versions'][0]['version']}"
        f = Path(tmp) / "extensions" / f"{doc['id']}.yaml"
        f.parent.mkdir(exist_ok=True)
        if f.exists():
            old = yaml.safe_load(f.read_text())
            doc["versions"] = doc["versions"] + [v for v in old.get("versions", []) if v["version"] != doc["versions"][0]["version"]]
            doc.setdefault("key", old.get("key", ""))
        f.write_text(yaml.safe_dump(doc, sort_keys=False))
        for s in (["git", "checkout", "-b", branch], ["git", "add", "."], ["git", "commit", "-m", f"{doc['id']} {doc['versions'][0]['version']}"], ["git", "push", "origin", branch]):
            if subprocess.run(s, cwd=tmp, capture_output=True).returncode:
                print(f"Could not run: {' '.join(s)}", file=sys.stderr)
                return 3
    print(f"Pushed the branch {branch}. Open the pull request on your code host.")
    return 0


# ---------------------------------------------------------------- mcp, workflow
def cmd_mcp(args) -> int:
    from . import mcp
    return mcp.serve(_root(args))


def cmd_workflow(args) -> int:
    try:
        from texzel_server import cli_workflow
    except ImportError:
        print("texzel workflow validate needs the Texzel server package in this environment. A running server serves the schema at GET /api/v1/schema/workflow.json.", file=sys.stderr)
        return 3
    return cli_workflow.main(["validate", args.file] + (["--json"] if args.json else []))


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="texzel")
    top = ap.add_subparsers(dest="top")
    ext = top.add_parser("ext", help="build, test, sign and publish extensions")
    ext.add_argument("--version", action="store_true")
    sub = ext.add_subparsers(dest="cmd")

    def add(name, fn, help_):
        p = sub.add_parser(name, help=help_)
        p.add_argument("--json", action="store_true", help="print one JSON object")
        p.add_argument("--path", help="the project folder (default: here)")
        p.set_defaults(fn=fn)
        return p

    p = add("new", cmd_new, "make a new project")
    p.add_argument("name")
    p.add_argument("--kind", choices=["code", "remote", "no-code"], default="code")
    p.add_argument("--connector", choices=["tasks", "calendar"])
    p.add_argument("--id")
    p.add_argument("--events")
    p.add_argument("--dir")
    add("validate", cmd_validate, "check the manifest and the code")
    p = add("scan", cmd_scan, "read the code and say what it uses, without running it (a project, or a .tzx with --package)")
    p.add_argument("--package", help="scan this .tzx instead of the project folder")
    p = add("test", cmd_test, "validate, run the tests, check the contract and run with the network closed")
    p.add_argument("-k")
    p = add("dev", cmd_dev, "run your extension on your computer")
    for o in ("--setting", "--secret", "--route"):
        p.add_argument(o, action="append")
    p.add_argument("--port", type=int)
    p.add_argument("--server")
    p.add_argument("--token")
    p.add_argument("--url")
    p = add("fire", cmd_fire, "send one sample event to texzel ext dev")
    p.add_argument("type")
    p.add_argument("--fixture")
    p.add_argument("--payload")
    p.add_argument("--v", type=int, default=1)
    p.add_argument("--twice", action="store_true")
    p = add("call", cmd_call, "call one handler of texzel ext dev")
    p.add_argument("what", choices=["test", "list_items", "options", "action"])
    p.add_argument("name", nargs="?")
    p.add_argument("--input")
    p = add("logs", cmd_logs, "print the lines of ctx.log")
    p.add_argument("--follow", action="store_true")
    p = add("events", cmd_events, "list event types, schemas and samples")
    p.add_argument("type", nargs="?")
    p.add_argument("--schema", action="store_true")
    p.add_argument("--fixtures", action="store_true")
    p = add("schema", cmd_schema, "print a schema")
    p.add_argument("name", choices=["manifest", "events", "workflow", "index"])
    p = add("package", cmd_package, "build dist/<id>-<version>.tzx")
    p.add_argument("--out")
    p.add_argument("--skip-tests", action="store_true")
    p.add_argument("--wheels", nargs="*", help="libraries to put in the package as wheels. Their dependencies come too, for Python 3.12 and 3.13, except what the SDK supplies. Prints the list (needs the network)")
    p = add("keygen", cmd_keygen, "make your minisign key pair")
    p.add_argument("--force", action="store_true")
    p = add("sign", cmd_sign, "sign a package")
    p.add_argument("file")
    p.add_argument("--key")
    p = add("verify", cmd_verify, "check a package's signature and SHA256SUMS")
    p.add_argument("file")
    p.add_argument("--pub")
    p.add_argument("--index", action="store_true")
    p = add("index-check", cmd_index_check, "run the index CI checks on a checkout of the index (--path)")
    p.add_argument("--artifacts", required=True, help="the folder with the packages and their .minisig files")
    p.add_argument("--account", required=True, help="the account of the pull request")
    p.add_argument("--texzel-key", required=True, action="append", help="the Texzel public key: the base64 line, or the .pub file (repeat it while the key is rotated)")
    p.add_argument("--maintainers", help="comma separated accounts that may use a Texzel id")
    p.add_argument("--base", help="a checkout of the index before the pull request, to pin the key of each author")
    p.add_argument("--only", nargs="*", help="check only these extension ids")
    p = add("install", cmd_install, "send a package to a Texzel server")
    p.add_argument("source")
    p.add_argument("--server", required=True)
    p.add_argument("--token")
    p = add("push", cmd_push, "send a built package to the incoming slot of its extension on a server (the owner presses Update)")
    p.add_argument("file")
    p.add_argument("--server", required=True)
    p.add_argument("--token", help="a token with the extensions:push scope (or set TEXZEL_TOKEN)")
    p.add_argument("--signature", help="the .minisig file (default: the file next to the package, when there is one)")
    p = add("egress", cmd_egress, "show what each extension on a server may reach now (its manifest and your data level)")
    p.add_argument("--server", required=True)
    p.add_argument("--token")
    p.add_argument("--id", help="one extension (default: all)")
    p = add("publish", cmd_publish, "make your file in the extension index")
    p.add_argument("--artifact-url", required=True)
    p.add_argument("--index")
    p.add_argument("--dry-run", action="store_true")
    add("mcp", cmd_mcp, "start the development MCP server on standard input and output")
    wf = top.add_parser("workflow", help="check workflow files")
    wfs = wf.add_subparsers(dest="wcmd", required=True)
    v = wfs.add_parser("validate")
    v.add_argument("file")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_workflow)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] not in ("ext", "workflow", "-h", "--help"):
        try:
            from texzel_server import cli as server_cli
        except ImportError:
            print("This command is part of the Texzel server. Use texzel ext ... for extensions.", file=sys.stderr)
            return 2
        return server_cli.texzel(argv)
    ap = build_parser()
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0) if e.code in (0, None) else 2
    if getattr(args, "version", False):
        print(f"texzel-ext {__version__}")
        return 0
    fn = getattr(args, "fn", None)
    if fn is None:
        ap.print_help()
        return 2
    try:
        return fn(args)
    except FileNotFoundError as e:
        out(args, {"ok": False, "errors": [{"code": "manifest_missing", "message": str(e)}]}, str(e))
        return 3


if __name__ == "__main__":
    sys.exit(main())
