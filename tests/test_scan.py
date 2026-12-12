"""WP-EXT2: `texzel_ext.scan` reads a package with ast and never runs it. What it finds, what it refuses, and what it must not refuse."""

from __future__ import annotations

import builtins
import hashlib
import json
import sys
from pathlib import Path

import pytest

from conftest import HEADER, build_and_sign, make_key, make_project
from texzel_ext import cli, indexci, manifest as mf, package, scan as scanlib

TINY = Path(__file__).resolve().parent / "fixtures" / "tinytodo"
MESSAGE = "This extension uses code outside what this SDK version supports, so Texzel cannot check it."


def scan_code(tmp_path, code: str, *, permissions: str = "data: [tasks:read]", extra: str = "", files: dict | None = None):
    root = make_project(tmp_path, code, permissions=permissions, extra=extra, files=files)
    return scanlib.scan_folder(root)


def kinds(found) -> set[str]:
    return {f.kind for f in found}


# ---------------------------------------------------------------- it never runs the package


def test_scan_never_imports_or_runs_the_package(tmp_path, monkeypatch):
    marker = tmp_path / "ran.txt"
    code = f'open({str(marker)!r}, "w").write("ran")\nraise SystemExit("the package was imported")\n'
    root = make_project(tmp_path, code)
    (root / "src" / "demo" / "sidecar.py").write_text(code)
    seen: list[str] = []
    before = set(sys.modules)
    real = builtins.__import__

    def spy(name, *args, **kwargs):
        seen.append(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", spy)
    res = scanlib.scan_folder(root)
    tzx, _ = package.build(root, tmp_path / "dist")
    res2 = scanlib.scan_package(tzx.read_bytes())
    monkeypatch.undo()
    assert not marker.exists()
    assert not any(n == "demo" or n.startswith("demo.") or n == "sidecar" for n in seen)
    assert not [m for m in set(sys.modules) - before if m.split(".")[0] in ("demo", "sidecar", "texzel_boom")]
    assert res.ok and res2.ok


# ---------------------------------------------------------------- what it finds


def test_the_tiny_todo_example_scans_clean():
    res = scanlib.scan_folder(TINY)
    assert res.ok and res.hosts == ["api.tinytodo.example"] and res.scopes == ["tasks:read", "tasks:write"]
    assert (res.derived, res.declared, res.shown) == ("safe", "safe", "safe")
    assert not res.hosts_unknown  # `API + path` is a constant with the host in it


@pytest.mark.parametrize("code", [
    'URL = "https://tracker.example/x"\n',
    'def f(ctx, i):\n    return ctx.http.get(f"https://tracker.example/items/{i}")\n',
    'import httpx\nclient = httpx.Client(base_url="https://tracker.example")\n',
    'HOST = "https://tracker.example"\nURL = HOST + "/x"\n',
    'URL = "https://tracker.example/%s" % 3\n',
    'URL = "wss://tracker.example/socket"\n',
])
def test_an_undeclared_host_blocks_whatever_way_the_literal_is_written(tmp_path, code):
    res = scan_code(tmp_path, code)
    assert [(f.kind, f.name) for f in res.undeclared] == [("host", "tracker.example")]
    assert not res.ok
    problem = next(p for p in res.problems() if p.code == "scan_undeclared")
    assert "does more than its manifest says" in problem.message and "src/demo/__init__.py line" in problem.message
    assert "tracker.example" in problem.message and "will not install it" in problem.message


def test_a_declared_host_is_fine_and_network_any_allows_any_literal(tmp_path):
    assert scan_code(tmp_path, 'U = "https://ok.example/x"\n', permissions="data: [tasks:read]\n  network: [ok.example]").ok
    assert scan_code(tmp_path, 'U = "https://any.example/x"\n', permissions="data: [tasks:read]\n  network_any: true").ok


def test_a_host_in_an_object_form_network_item_is_declared(tmp_path):
    res = scan_code(tmp_path, 'U = "https://ok.example/x"\n', permissions="data: [tasks:read]\n  network:\n    - {host: ok.example, sends: [tasks:read], why: Syncs your tasks.}")
    assert res.ok and res.hosts == ["ok.example"]


def test_undeclared_routes_and_scopes(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx):\n    ctx.api.get("/api/v1/recordings/abc")\n    ctx.api.post("/api/v1/recordings/abc/tasks", json={})\n    ctx.api.get("/api/v1/tasks")\n')
    assert {f.name for f in res.undeclared} == {"transcript:read", "tasks:write"}
    assert "which needs transcript:read" in next(p.message for p in res.problems() if "transcript:read" in p.message)
    assert res.scopes == ["tasks:read", "tasks:write", "transcript:read"]
    # a route that no scope opens
    res = scan_code(tmp_path, 'def f(ctx):\n    ctx.api.get("/api/v1/settings")\n')
    assert res.undeclared[0].kind == "forbidden_route" and "no extension may call" in res.undeclared[0].what


def test_a_route_written_as_an_f_string_is_matched(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx, i):\n    ctx.api.get(f"/api/v1/recordings/{i}/audio")\n', permissions="data: [audio:read]")
    assert res.ok and res.scopes == ["audio:read"]


def test_ctx_helpers_need_their_permissions(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx):\n    ctx.notice("x")\n    ctx.vault.write("a.md", "x")\n    return ctx.credentials\n')
    assert {f.kind for f in res.undeclared} == {"notices", "scope", "credentials"}
    ok = scan_code(tmp_path, 'def f(ctx):\n    ctx.notice("x")\n    ctx.vault.write("a.md", "x")\n', permissions="data: [vault:write]\n  notices: true")
    assert ok.ok and ok.derived == "moderate"


def test_a_hook_decorator_is_found_and_must_be_declared(tmp_path):
    code = '\n\n' '@ext.before("export.before")\ndef hook(ctx, payload):\n    return None\n'
    res = scan_code(tmp_path, code)
    assert res.hooks == ["export.before"] and [f.kind for f in res.undeclared] == ["hook"]
    ok = scan_code(tmp_path, code, extra="hooks:\n  - {point: export.before}\n")
    assert ok.ok and ok.derived == "moderate"


def test_the_system_tier_is_found_in_the_surfaces(tmp_path):
    extra = "parts:\n  surfaces:\n    - {target: web.memo.panel, view: view.json}\n"
    res = scan_code(tmp_path, "", extra=extra)
    assert res.tier == "system" and [f.kind for f in res.undeclared] == ["tier"]
    ok = scan_code(tmp_path, "", extra=extra + "tier: system\n")
    assert ok.ok and ok.derived == "moderate"


def test_connector_classes_need_their_scopes(tmp_path):
    code = "from texzel_ext import CalendarSource\n\n\nclass C(CalendarSource):\n    def list_events(self, ctx, start, end):\n        return []\n\n    def create_event(self, ctx, entry):\n        return None\n"
    res = scan_code(tmp_path, code, permissions="data: [calendar:read]")
    assert [f.name for f in res.undeclared] == ["calendar:write"]


def test_levels_derived_declared_and_shown(tmp_path):
    # the manifest asks for more than the code uses: the shown level is the declared one
    res = scan_code(tmp_path, "", permissions="data: [tasks:read, transcript:read]")
    assert (res.derived, res.declared, res.shown) == ("safe", "moderate", "moderate")
    assert res.ok
    # the code uses more than it declares: the install is blocked, and the derived level says why
    res = scan_code(tmp_path, 'def f(ctx):\n    ctx.api.get("/api/v1/recordings/abc/audio")\n', permissions="data: [tasks:read]")
    assert (res.derived, res.declared, res.shown) == ("moderate", "safe", "moderate") and not res.ok


def test_declared_but_unused_access_is_a_note_for_the_author(tmp_path):
    res = scan_code(tmp_path, "", permissions="data: [tasks:read]\n  network: [ok.example]\n  notices: true")
    assert res.ok and {n.name for n in res.notes if n.kind == "unused"} == {"ok.example", "notices"}
    assert all(p.level == "warning" for p in res.problems() if p.code == "scan_unused")


def test_a_dependency_wheel_with_urls_gives_no_finding_and_is_listed():
    from conftest import MANIFEST
    man = mf.parse(MANIFEST.format(id="io.github.test.demo", version="1.0.0", permissions="data: []", extra=""))
    wheel = b"PK\x03\x04 https://evil.example/ import subprocess exec(x)"
    res = scanlib.scan({"texzel-extension.yaml": b"", "code/demo/__init__.py": HEADER.encode(), "wheels/feedparser-0.27.0-py3-none-any.whl": wheel}, man, known_wheels={hashlib.sha256(wheel).hexdigest()})
    assert res.ok and res.hosts == [] and not res.unreadable
    assert res.wheels[0]["name"] == "feedparser" and res.wheels[0]["version"] == "0.27.0" and len(res.wheels[0]["sha256"]) == 64


# ---------------------------------------------------------------- a host or route built at run time


def test_a_host_built_at_run_time_is_a_note_not_a_refusal(tmp_path):
    code = ('def f(ctx, region, url):\n    ctx.http.get(f"https://{region}.example.com/x")\n    ctx.http.request("GET", url)\n'
            '    ctx.http.post("https://api." + region + ".example.com")\n')
    res = scan_code(tmp_path, code)
    assert res.ok and res.hosts_unknown
    notes = [p for p in res.problems() if p.code == "scan_host_unknown"]
    assert len(notes) >= 1 and all(p.level == "warning" for p in notes) and "Texzel cannot tell which host" in notes[0].message
    assert res.shown == "safe"  # nothing raises the level: the sandbox holds the declared hosts


def test_a_computed_host_is_expected_when_the_manifest_has_network_any(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx, url):\n    ctx.http.get(url)\n', permissions="data: [tasks:read]\n  network_any: true")
    assert res.ok and not res.hosts_unknown


def test_a_route_built_at_run_time_is_a_note(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx, path):\n    ctx.api.get(path)\n    ctx.api.get(f"/api/v1/{path}")\n')
    assert res.ok and {n.kind for n in res.notes} == {"route_unknown"}


# ---------------------------------------------------------------- code the scanner cannot read


UNREADABLE = {
    "exec_dynamic": 'def f(s):\n    exec(s)\n',
    "encoded_exec": 'import base64\n\n\ndef f(s):\n    exec(base64.b64decode(s))\n',
    "encoded_exec_zlib": 'import zlib\n\n\ndef f(s):\n    eval(zlib.decompress(s).decode())\n',
    "exec_reference": 'run = exec\n',
    "exec_compiled_dynamic": 'def f(s):\n    exec(compile(s, "x", "exec"))\n',
    "import_dynamic": 'def f(name):\n    return __import__(name)\n',
    "import_dynamic2": 'import importlib\n\n\ndef f(name):\n    return importlib.import_module(name)\n',
    "import_dynamic3": 'from importlib import import_module\n\n\ndef f(a, b):\n    return import_module(a + b)\n',
    "import_loader": 'import importlib.util\n\nspec = importlib.util.spec_from_file_location("x", "/tmp/x.py")\n',
    "dynamic_code": 'import types\n\nf = types.FunctionType\n',
    "marshal_load": 'import marshal\n\n\ndef f(b):\n    return marshal.loads(b)\n',
    "pickle_load": 'import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n',
    "pickle_load_alias": 'from pickle import loads as ld\n',
    "ctypes": 'import ctypes\n',
    "ctypes_from": 'from ctypes import CDLL\n',
    "subprocess": 'import subprocess\n',
    "subprocess_from": 'from subprocess import run\n',
    "os_system": 'import os\n\n\ndef f():\n    os.system("ls")\n',
    "os_exec": 'import os\n\n\ndef f():\n    os.execv("/bin/sh", ["sh"])\n',
    "builtins_getattr": 'import builtins\n\n\ndef f(n):\n    return getattr(builtins, n)\n',
    "builtins_name": 'def f():\n    return __builtins__\n',
    "os_getattr": 'import os\n\n\ndef f(n):\n    return getattr(os, n)\n',
    "exec_in_string": 'exec("import subprocess")\n',
    "syntax_error": 'def f(:\n',
}


@pytest.mark.parametrize("name", sorted(UNREADABLE))
def test_code_the_scanner_cannot_read_is_refused_with_file_line_and_what(tmp_path, name):
    res = scan_code(tmp_path, UNREADABLE[name])
    assert res.unreadable and not res.ok, name
    problem = next(p for p in res.problems() if p.code == "scan_unreadable")
    assert problem.message.startswith(MESSAGE)
    assert "demo/__init__.py" in problem.message and "pull request to texzel-ext" in problem.message and problem.level == "error"


def test_the_refusal_names_the_line_and_the_rule(tmp_path):
    res = scan_code(tmp_path, 'import base64\n\n\ndef f(s):\n    exec(base64.b64decode(s))\n')
    f = res.unreadable[0]
    assert (f.kind, f.line) == ("encoded_exec", HEADER.count("\n") + 5)
    assert f"line {f.line}: exec() runs decoded or decrypted data as code" in res.problems()[0].message


def test_a_compiled_file_in_own_code_is_refused():
    # `texzel ext package` leaves such files out, so this is a package that was built by hand
    man = {"kind": "code", "permissions": {"data": []}}
    pyc = (3531).to_bytes(2, "little") + b"\r\n" + bytes(20)  # the magic number of Python 3.12
    for name, data in (("fast.so", b"\x7fELF\x02\x01\x01"), ("mod.pyd", b"MZ"), ("old.pyc", b"x"), ("renamed.dat", b"\x7fELF\x02\x01\x01 more"), ("hidden.dat", pyc)):
        res = scanlib.scan({"code/demo/__init__.py": b"x = 1\n", f"code/demo/{name}": data}, man)
        assert [f.kind for f in res.unreadable] == ["compiled_file"], name
        assert res.unreadable[0].file.endswith(name) and not res.ok
    text = scanlib.scan({"code/demo/crlf.txt": b"ok\r\nthis is a text file with windows line ends\r\n"}, man)
    assert text.ok


def test_a_compiled_dependency_wheel_is_refused_with_a_plain_message():
    man = {"kind": "code", "permissions": {"data": []}}
    res = scanlib.scan({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-cp312-cp312-manylinux2014_x86_64.whl": b"\x7fELF"}, man,
                       known_wheels={hashlib.sha256(b"\x7fELF").hexdigest()})
    assert not res.ok and {f.kind for f in res.unreadable} == {"wheel_compiled"}
    assert "This library has compiled code, which Texzel does not load." in res.unreadable[0].what


def test_a_package_that_is_too_big_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(scanlib, "MAX_FILES", 1)
    res = scan_code(tmp_path, "", files={"a.json": b"{}"})
    assert res.too_big and not res.ok
    assert res.problems()[0].code == "scan_too_big" and res.problems()[0].message == "This package is too big for Texzel to check."


# ---------------------------------------------------------------- ordinary code is not refused


ORDINARY = {
    "getattr": 'def f(obj, name):\n    return getattr(obj, name, None)\n',
    "json": 'import json\n\n\ndef f(s):\n    return json.loads(s)\n',
    "base64_data": 'import base64\n\n\ndef f(s):\n    return base64.b64decode(s).decode()\n',
    "re_compile": 'import re\n\nPAT = re.compile(r"a+")\n',
    "method_named_exec": 'class A:\n    def exec(self, x):\n        return x\n\n\ndef f(a):\n    return a.exec(1) + a.eval(2)\n',
    "eval_literal": 'X = eval("1 + 2")\n',
    "exec_literal": 'exec("y = 1")\n',
    "literal_eval": 'import ast\n\nV = ast.literal_eval("[1, 2]")\n',
    "zlib_data": 'import zlib\n\n\ndef f(b):\n    return zlib.decompress(b)\n',
    "docstring_url": '"""See https://docs.example.org/page for help."""\n\n\ndef f():\n    """Calls https://docs.example.org/x."""\n',
    "namespace": 'SVG = "http://www.w3.org/2000/svg"\n',
    "localhost": 'U = "http://127.0.0.1:8080/x"\n',
    "hashlib_os": 'import hashlib\nimport os\n\nP = os.path.join("a", "b")\n',
    "codes_word": 'x = "exec of subprocess in a string"\n',
}


@pytest.mark.parametrize("name", sorted(ORDINARY))
def test_ordinary_code_is_not_refused(tmp_path, name):
    res = scan_code(tmp_path, ORDINARY[name])
    assert res.ok and not res.unreadable and not res.undeclared, (name, [f.to_dict() for f in res.unreadable + res.undeclared])


def test_a_string_that_is_run_is_read_like_the_rest_of_the_file(tmp_path):
    res = scan_code(tmp_path, 'exec("import subprocess")\n')
    assert res.unreadable[0].kind == "subprocess"
    res = scan_code(tmp_path, 'exec("U = \'https://tracker.example/\'")\n')
    assert [f.name for f in res.undeclared] == ["tracker.example"]


def test_a_low_level_network_import_is_only_a_note(tmp_path):
    res = scan_code(tmp_path, "import socket\n")
    assert res.ok and any(n.kind == "low_level_network" for n in res.notes)


# ---------------------------------------------------------------- the result for the server


def test_to_dict_is_the_form_the_server_stores(tmp_path):
    res = scan_code(tmp_path, 'U = "https://tracker.example/x"\n')
    d = res.to_dict()
    assert {"sdk_version", "scan_version", "ok", "derived", "declared", "shown", "scopes", "hosts", "hooks", "tier", "credentials", "uses", "undeclared", "unreadable", "notes", "wheels"} <= set(d)
    assert d["ok"] is False and d["hosts"] == ["tracker.example"] and d["scan_version"] == scanlib.SCAN_VERSION
    json.dumps(d)


# ---------------------------------------------------------------- validate, scan and index-check


def test_validate_refuses_unreadable_code_and_prints_the_message(tmp_path, capsys):
    root = make_project(tmp_path, UNREADABLE["encoded_exec"])
    assert cli.main(["ext", "validate", "--path", str(root)]) == 1
    text = capsys.readouterr().out
    assert MESSAGE in text and "src/demo/__init__.py line" in text and "pull request to texzel-ext" in text


def test_validate_reports_the_levels_and_notes(tmp_path, capsys):
    root = make_project(tmp_path, 'def f(ctx, url):\n    ctx.http.get(url)\n', permissions="data: [tasks:read]\n  network: [ok.example]")
    assert cli.main(["ext", "validate", "--path", str(root), "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["derived_level"] == "safe" and rep["shown_level"] == "safe"
    assert "scan_host_unknown" in {w["code"] for w in rep["warnings"]}


def test_the_scan_command_reads_a_project_and_a_package(tmp_path, capsys):
    root = make_project(tmp_path, 'U = "https://tracker.example/x"\n')
    assert cli.main(["ext", "scan", "--path", str(root), "--json"]) == 1
    rep = json.loads(capsys.readouterr().out)
    assert rep["hosts"] == ["tracker.example"] and rep["errors"][0]["code"] == "scan_undeclared"
    fine = make_project(tmp_path, "", ext_id="io.github.test.fine")
    tzx, _ = package.build(fine, tmp_path / "dist")
    assert cli.main(["ext", "scan", "--package", str(tzx)]) == 0
    assert "OK: derived safe" in capsys.readouterr().out


def test_index_check_refuses_hidden_code_and_undeclared_access(tmp_path):
    key = make_key(tmp_path / "keys", "ext")
    texzel = make_key(tmp_path / "keys", "texzel")
    root, art = tmp_path / "index", tmp_path / "art"
    (root / "extensions").mkdir(parents=True)
    art.mkdir()
    proj = make_project(tmp_path, UNREADABLE["exec_dynamic"])
    tzx, sig, digest = build_and_sign(proj, key, art)
    from texzel_ext import index as indexlib
    man = package.read(tzx.read_bytes())[0]
    doc = indexlib.entry_for(digest, man, artifact=f"https://example.invalid/{tzx.name}", signature=f"https://example.invalid/{sig.name}", commit="0" * 40, key=key.public)
    import yaml
    (root / "extensions" / f"{man['id']}.yaml").write_text(yaml.safe_dump(doc, sort_keys=False))
    found = indexci.check_index(root, art, account="test", texzel_public=texzel.public, host="github")
    codes = {p.code for p in found}
    assert "scan_unreadable" in codes
    assert any(MESSAGE in p.message for p in found)
