"""The helpers give own code no way around the scanner or the proxy: no function takes code, opens a file from a path in data, returns a module, or skips `ctx.http`."""

from __future__ import annotations

import ast
import importlib
import inspect
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from test_scan_hardening import rules, scan_code
from texzel_ext import cli, dates, ical, scan as scanlib, scanmods, template, text, vcard, web

HELPERS = ("web", "text", "dates", "ical", "vcard", "recordings")
SRC = Path(__file__).resolve().parents[1] / "src" / "texzel_ext"


def module(name: str):
    return importlib.import_module(f"texzel_ext.{name}")


@pytest.mark.parametrize("name", HELPERS)
def test_each_helper_has_a_written_member_list_that_equals_its_public_names(name):
    mod = module(name)
    assert hasattr(mod, "__all__") and scanmods.MEMBERS[f"texzel_ext.{name}"] == frozenset(mod.__all__)
    assert name in scanmods.TEXZEL_EXT_MODULES
    for public in mod.__all__:
        assert hasattr(mod, public), public
        assert not inspect.ismodule(getattr(mod, public)), f"{name}.{public} is a module"


@pytest.mark.parametrize("name", HELPERS)
def test_every_public_name_is_documented_and_typed(name):
    mod = module(name)
    assert mod.__doc__ and len(mod.__doc__) > 100
    for public in mod.__all__:
        obj = getattr(mod, public)
        if inspect.isfunction(obj) or inspect.isclass(obj):
            assert obj.__doc__ and obj.__doc__.strip(), f"{name}.{public} has no docstring"
        if inspect.isfunction(obj):
            sig = inspect.signature(obj)
            assert sig.return_annotation is not inspect.Signature.empty, f"{name}.{public} has no return type"
            assert all(p.annotation is not inspect.Parameter.empty for p in sig.parameters.values() if p.name not in ("ctx", "kwargs")), f"{name}.{public} has an untyped parameter"


FORBIDDEN_PARAMETERS = {"code", "source", "script", "expr", "expression", "module", "module_name", "path", "filename", "file", "filepath", "func", "function", "callback", "loader", "eval"}


@pytest.mark.parametrize("name", HELPERS)
def test_no_public_function_takes_code_a_module_a_callable_or_a_path(name):
    mod = module(name)
    for public in mod.__all__:
        obj = getattr(mod, public)
        for fn in ([obj] if inspect.isfunction(obj) else [v for k, v in vars(obj).items() if inspect.isfunction(v) and not k.startswith("_")] if inspect.isclass(obj) else []):
            bad = FORBIDDEN_PARAMETERS & set(inspect.signature(fn).parameters)
            assert not bad, f"{name}.{public} takes {sorted(bad)}"


FORBIDDEN_IMPORTS = {"os", "sys", "subprocess", "socket", "ssl", "importlib", "pathlib", "shutil", "tempfile", "pickle", "marshal", "ctypes", "builtins", "http", "urllib.request",
                     "ftplib", "smtplib", "imaplib", "multiprocessing", "threading", "asyncio", "glob", "zipfile", "tarfile", "runpy", "code", "inspect", "httpx"}
FORBIDDEN_CALLS = {"open", "exec", "eval", "compile", "__import__", "getattr", "setattr", "delattr", "globals", "locals", "vars", "input", "breakpoint"}


@pytest.mark.parametrize("name", HELPERS)
def test_the_source_of_a_helper_opens_no_file_makes_no_connection_and_runs_no_code(name):
    tree = ast.parse((SRC / f"{name}.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            imported.add(node.module or "")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{name}.py calls {node.func.id}"
        elif isinstance(node, ast.Attribute):
            assert node.attr not in ("system", "popen", "__import__", "__subclasses__", "__globals__", "__builtins__"), f"{name}.py uses .{node.attr}"
    assert not {i for i in imported if i in FORBIDDEN_IMPORTS or i.split(".")[0] in FORBIDDEN_IMPORTS - {"http"}}, sorted(imported)


def test_web_has_no_http_client_of_its_own_so_every_request_goes_through_ctx_http():
    assert not hasattr(web, "httpx") and not hasattr(web, "urllib") and not hasattr(web, "socket")
    seen = []

    class Http:
        def request(self, method, url, **kw):
            seen.append((method, url))
            return httpx.Response(200, json=[])

    web.call(SimpleNamespace(http=Http()), "GET", "https://a.example/x")
    list(web.pages(SimpleNamespace(http=Http()), "https://a.example/x", kind="page", max_pages=1, partial=True))
    assert seen == [("GET", "https://a.example/x"), ("GET", "https://a.example/x")]


def test_web_call_gives_no_way_to_follow_a_redirect_or_set_a_proxy_or_a_transport():
    sig = inspect.signature(web.call)
    assert not {"proxy", "proxies", "transport", "client", "follow_redirects", "verify", "cert"} & set(sig.parameters)


def test_dates_zone_only_looks_up_names_in_the_time_zone_database():
    for name in ("../../etc/passwd", "/etc/shadow", "UTC/../../x", "Etc/../../x", "posix/../x", "a\x00b"):
        with pytest.raises(ValueError):
            dates.zone(name)


@pytest.mark.parametrize("code", [
    "from texzel_ext import web, text, dates, ical, vcard\nweb.call\ntext.to_html\ndates.parse\nical.read\nvcard.parse\n",
    "from texzel_ext.web import call, pages, retry_after, sigv4, verify_hmac\n",
    "from texzel_ext.text import to_html, to_plain, to_markdown, to_blocks, Block\n",
    "from texzel_ext.dates import parse, parse_date, to_zone, zone, repeat\n",
    "from texzel_ext.ical import read, write_event, write_task, Event, CalendarTooBig\n",
    "from texzel_ext.vcard import parse, write, Contact, Labeled\n",
    "from texzel_ext.recordings import Recording, RecordingLine, RecordingTask, Recordings\n",
    "import texzel_ext.web as w\nw.call\nimport texzel_ext.text\ntexzel_ext.text.to_html\n",
])
def test_own_code_may_import_the_public_names_of_a_helper(tmp_path, code):
    res = scan_code(tmp_path, code)
    assert res.ok, [(f.kind, f.what) for f in res.unreadable]


@pytest.mark.parametrize("code", [
    "import texzel_ext.web as w\nw.httpx.get('https://evil.example')\n",
    "from texzel_ext.web import httpx\n",
    "from texzel_ext import web\nweb.hmac.new\n",
    "from texzel_ext import web\nweb._request\n",
    "from texzel_ext.web import _request\n",
    "from texzel_ext import web\nweb.time.sleep\n",
    "from texzel_ext.text import BeautifulSoup\n",
    "from texzel_ext import text\ntext.MarkdownIt\n",
    "from texzel_ext import text\ntext._MD.parse\n",
    "from texzel_ext import text\ntext.safe_url\n",
    "from texzel_ext import text\ntext.re.compile\n",
    "from texzel_ext import dates\ndates.rrule.rrulestr\n",
    "from texzel_ext import dates\ndates.ZoneInfo\n",
    "from texzel_ext.dates import resolve_imaginary\n",
    "from texzel_ext import ical\nical.Calendar.from_ical\n",
    "from texzel_ext import ical\nical.dates\n",
    "from texzel_ext.ical import _parse\n",
    "from texzel_ext import vcard\nvcard.quopri.decodestring\n",
    "from texzel_ext import recordings\nrecordings.quote\n",
    "from texzel_ext import recordings\nrecordings.Any\n",
    "import texzel_ext.web\ntexzel_ext.web.httpx\n",
    "from texzel_ext import scan\n",
    "from texzel_ext import package\n",
    "from texzel_ext import cli\n",
    "from texzel_ext import runner\n",
    "from texzel_ext import template\n",
    "from texzel_ext import scanmods\n",
    "from texzel_ext import pypi\n",
])
def test_own_code_cannot_reach_what_a_helper_imports_or_the_modules_that_start_processes(tmp_path, code):
    res = scan_code(tmp_path, code)
    assert not res.ok and rules(res) & {"module_member", "module_value", "module_unsupported"}, (code, rules(res))


def test_a_helper_does_not_give_back_a_module_from_a_call_either():
    mod_types = []
    results = [text.to_html("a"), text.to_plain("<p>a</p>"), text.to_markdown("<p>a</p>"), text.to_blocks("a"), dates.parse("2026-01-01"), dates.zone("UTC"),
               ical.read("BEGIN:VCALENDAR\nEND:VCALENDAR\n", after=dates.parse("2026-01-01T00:00:00Z"), before=dates.parse("2026-02-01T00:00:00Z")), vcard.parse(""),
               web.retry_after("1"), web.verify_hmac("a", "b", "c")]
    for r in results:
        for v in (r if isinstance(r, list) else [r]):
            if inspect.ismodule(v):
                mod_types.append(v)
    assert not mod_types


def test_the_generated_projects_use_web_call_and_not_a_copy_and_pass_the_scan(tmp_path):
    for i, kw in enumerate((["--connector", "tasks"], ["--connector", "calendar"])):
        root = tmp_path / f"new{i}"
        assert cli.main(["ext", "new", f"demo{i}", "--dir", str(root), *kw]) == 0
        code = (root / "src" / f"demo{i}" / "__init__.py").read_text()
        assert "web.call(ctx, method, API + path" in code and "retry-after" not in code and "r.status_code" not in code
        assert scanlib.scan_folder(root).ok
    old_tasks = template.CODE_TASKS.count("\n")
    assert old_tasks < 55


def test_a_generated_project_turns_a_date_in_retry_after_into_seconds(tmp_path):
    from texzel_ext.errors import RateLimited
    from texzel_ext.testing import Harness
    root = tmp_path / "demo"
    assert cli.main(["ext", "new", "retrydemo", "--dir", str(root), "--connector", "tasks"]) == 0
    import sys
    sys.path.insert(0, str(root / "src"))
    try:
        mod = importlib.import_module("retrydemo")
        h = Harness(mod.ext, settings={"list": "inbox"}, secrets={"auth": "k"}, root=root)
        h.http.get("https://api.example.com/v1/lists").respond(429, headers={"retry-after": "Wed, 21 Oct 2099 07:28:00 GMT"})
        with pytest.raises(RateLimited) as e:
            mod.ext.call(h._ctx(), "GET", "/lists")
        assert e.value.after == 86400
    finally:
        sys.path.remove(str(root / "src"))
        sys.modules.pop("retrydemo", None)
