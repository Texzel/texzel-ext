"""The packages that the SDK supplies (dateutil, icalendar, markdown_it, bs4), the rule against a wheel that replaces one, compiled wheels, and `fetch_wheels`.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import zipfile
from importlib import metadata
from io import BytesIO
from pathlib import Path

import pytest

from conftest import make_project
from test_scan_hardening import MAN, rules, scan_code
from texzel_ext import cli, codecheck, package, scan as scanlib, scanmods

ROOT = Path(__file__).resolve().parents[1]

ACCEPTED = {
    "dateutil_modules": "from dateutil import parser, relativedelta, rrule, tz, utils\n",
    "dateutil_parse": "from dateutil.parser import parse, isoparse\nparse('2026-01-02')\nisoparse('2026-01-02T03:04:05Z')\n",
    "dateutil_relativedelta": "from dateutil.relativedelta import relativedelta, MO\nrelativedelta(months=1, weekday=MO(1))\n",
    "dateutil_rrule": "from dateutil.rrule import rrule, rruleset, rrulestr, DAILY, WEEKLY\nlist(rrulestr('FREQ=DAILY;COUNT=3', dtstart=None))\n",
    "dateutil_tz": "from dateutil import tz\nfrom dateutil.tz import gettz, tzutc, tzoffset, tzlocal, UTC\ntz.gettz('Europe/Paris')\n",
    "dateutil_attr": "import dateutil.tz\nimport dateutil.parser\ndateutil.tz.gettz('UTC')\ndateutil.parser.parse('1')\n",
    "dateutil_utils": "from dateutil.utils import today\ntoday()\n",
    "icalendar": "from icalendar import Calendar, Event, vRecur, vDatetime\nCalendar.from_ical('x')\n",
    "icalendar_module": "import icalendar\nicalendar.Calendar()\n",
    "icalendar_submodule": "from icalendar.prop import vText\n",
    "markdown_it": "from markdown_it import MarkdownIt\nMarkdownIt('js-default').render('# a')\n",
    "markdown_it_token": "from markdown_it.token import Token\nimport markdown_it.token\n",
    "markdown_it_attr": "import markdown_it\nmarkdown_it.MarkdownIt('commonmark').parse('a')\n",
    "bs4": "from bs4 import BeautifulSoup, Tag, NavigableString, Comment\nBeautifulSoup('<p>a</p>', 'html.parser').get_text()\n",
    "bs4_element": "from bs4.element import Tag, NavigableString, Comment\n",
    "bs4_attr": "import bs4\nbs4.BeautifulSoup('<p>a</p>', 'html.parser')\n",
}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_each_allowed_name_of_a_supplied_package_passes(tmp_path, name):
    res = scan_code(tmp_path, ACCEPTED[name])
    assert res.ok, (name, [(f.kind, f.line, f.what) for f in res.unreadable])


REFUSED = {
    # python-dateutil: five modules, and not the Windows ones
    "dateutil_tz_win": ("from dateutil.tz import win\n", {"module_member"}),
    "dateutil_tz_win_import": ("import dateutil.tz.win\n", {"module_unsupported"}),
    "dateutil_tz_win_attr": ("from dateutil import tz\ntz.win\n", {"module_member"}),
    "dateutil_tz_win_attr_chain": ("import dateutil.tz\ndateutil.tz.win.tzres\n", {"module_member"}),
    "dateutil_tzwin_class": ("from dateutil.tz import tzwin\n", {"module_member"}),
    "dateutil_tzwinlocal": ("import dateutil.tz\ndateutil.tz.tzwinlocal()\n", {"module_member"}),
    "dateutil_tzwin_module": ("import dateutil.tzwin\n", {"module_unsupported"}),
    "dateutil_zoneinfo": ("import dateutil.zoneinfo\n", {"module_unsupported"}),
    "dateutil_zoneinfo_from": ("from dateutil import zoneinfo\n", {"module_member"}),
    "dateutil_zoneinfo_attr": ("import dateutil\ndateutil.zoneinfo.get_zonefile_instance()\n", {"module_member"}),
    "dateutil_easter": ("from dateutil import easter\n", {"module_member"}),
    "dateutil_easter_module": ("import dateutil.easter\n", {"module_unsupported"}),
    "dateutil_private": ("from dateutil.parser import _parser\n", {"module_member"}),
    "dateutil_private_module": ("import dateutil.parser._parser\n", {"module_unsupported"}),
    "dateutil_reach_ctypes": ("import dateutil.tz\ndateutil.tz.ctypes\n", {"module_value", "module_member"}),
    "dateutil_reach_os": ("from dateutil import tz\ntz.os.system('id')\n", {"module_value", "module_member"}),
    "dateutil_tz_impl_module": ("import dateutil.tz\ndateutil.tz.tz\n", {"module_member"}),
    "dateutil_as_value": ("import dateutil\nx = dateutil\n", {"module_value"}),
    # icalendar and its dependency
    "icalendar_typing_extensions": ("from icalendar import typing_extensions\n", {"module_member"}),
    "icalendar_typing_extensions_attr": ("import icalendar\nicalendar.typing_extensions.get_type_hints\n", {"module_value"}),
    "typing_extensions_import": ("import typing_extensions\n", {"module_unsupported"}),
    "typing_extensions_from": ("from typing_extensions import get_type_hints, Self\n", {"module_unsupported"}),
    "typing_extensions_submodule": ("import typing_extensions as t\nt.evaluate_forward_ref\n", {"module_unsupported"}),
    "icalendar_reach_os": ("import icalendar\nicalendar.os\n", {"module_value"}),
    "icalendar_value": ("import icalendar\nx = icalendar\n", {"module_value"}),
    # markdown-it-py: the parser and the tokens
    "markdown_it_renderer": ("import markdown_it.renderer\n", {"module_unsupported"}),
    "markdown_it_renderer_from": ("from markdown_it.renderer import RendererHTML\n", {"module_unsupported"}),
    "markdown_it_presets": ("from markdown_it import presets\n", {"module_member"}),
    "markdown_it_utils": ("import markdown_it.utils\n", {"module_unsupported"}),
    "markdown_it_attr": ("import markdown_it\nmarkdown_it.renderer\n", {"module_member"}),
    "markdown_it_private": ("from markdown_it.token import _x\n", {"module_member"}),
    "mdurl": ("import mdurl\n", {"module_unsupported"}),
    "mdurl_from": ("from mdurl import encode\n", {"module_unsupported"}),
    # beautifulsoup4: four names
    "bs4_builder": ("import bs4.builder\n", {"module_unsupported"}),
    "bs4_builder_from": ("from bs4.builder import HTMLParserTreeBuilder\n", {"module_unsupported"}),
    "bs4_dammit": ("from bs4 import UnicodeDammit\n", {"module_member"}),
    "bs4_diagnose": ("import bs4.diagnose\n", {"module_unsupported"}),
    "bs4_attr": ("import bs4\nbs4.diagnose\n", {"module_member"}),
    "bs4_element_private": ("from bs4.element import PageElement, _x\n", {"module_member"}),
    "bs4_reach_re": ("import bs4\nbs4.re.compile\n", {"module_value", "module_member"}),
    "soupsieve": ("import soupsieve\nsoupsieve.compile('a')\n", {"module_unsupported"}),
    "soupsieve_from": ("from soupsieve import select\n", {"module_unsupported"}),
    "lxml": ("import lxml.etree\n", {"module_unsupported"}),
    "tzdata": ("import tzdata\n", {"module_unsupported"}),
    "tzdata_zoneinfo": ("import tzdata.zoneinfo\n", {"module_unsupported"}),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_each_refused_part_of_a_supplied_package_fails(tmp_path, name):
    code, expected = REFUSED[name]
    res = scan_code(tmp_path, code)
    assert not res.ok and rules(res) & expected, (name, rules(res), [f.what for f in res.unreadable])


def test_the_allowed_names_exist_in_the_installed_packages():
    import bs4
    import dateutil.tz
    import markdown_it
    for n in scanmods.MEMBERS["dateutil.tz"]:
        assert hasattr(dateutil.tz, n), n
    for n in scanmods.MEMBERS["dateutil"]:
        __import__(f"dateutil.{n}")
    assert {"win", "tzwin", "zoneinfo"}.isdisjoint(scanmods.MEMBERS["dateutil"] | scanmods.MEMBERS["dateutil.tz"])
    assert "tzwinlocal" not in scanmods.MEMBERS["dateutil.tz"] and "tzwin" not in scanmods.MEMBERS["dateutil.tz"]
    for n in scanmods.MEMBERS["bs4"] | scanmods.MEMBERS["markdown_it"]:
        assert hasattr(bs4, n) or hasattr(markdown_it, n) or n in ("element", "token"), n


def test_the_supplied_packages_are_pure_python_and_their_ranges_are_in_pyproject():
    deps = (ROOT / "pyproject.toml").read_text()
    for spec in ('"httpx>=0.27,<1"', '"python-dateutil>=4.0,<5"', '"icalendar>=7.1.3,<8"', '"markdown-it-py>=4.3,<5"', '"beautifulsoup4>=4.15,<5"', '"tzdata>=2026.6"'):
        assert spec in deps, spec
    for dist in ("python-dateutil", "icalendar", "markdown-it-py", "beautifulsoup4", "tzdata", "mdurl", "soupsieve"):
        d = metadata.distribution(dist)
        assert not [f for f in d.files if str(f).endswith((".so", ".pyd", ".dll", ".dylib"))], dist


# ---------------------------------------------------------------- a wheel may not replace what the SDK supplies

def wheel(name: str, members: dict[str, str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, text in members.items():
            z.writestr(n, text)
    return buf.getvalue()


def known(files: dict[str, bytes]):
    return scanlib.scan(files, MAN, known_wheels={hashlib.sha256(b).hexdigest() for n, b in files.items() if n.startswith("wheels/")})


@pytest.mark.parametrize("top", ["dateutil", "icalendar", "markdown_it", "bs4", "typing_extensions", "tzdata", "mdurl", "soupsieve", "httpx", "yaml", "idna", "cryptography"])
def test_a_wheel_that_ships_a_supplied_top_level_name_is_refused(top):
    whl = wheel("lib-1.0-py3-none-any.whl", {f"{top}/__init__.py": "x = 1\n", "lib-1.0.dist-info/METADATA": "Name: lib\n"})
    res = known({"code/demo/__init__.py": f"import {top}\n".encode(), "wheels/lib-1.0-py3-none-any.whl": whl})
    assert not res.ok and "wheel_shadow" in {f.kind for f in res.unreadable}
    assert top in " ".join(f.what for f in res.unreadable)


def test_a_wheel_that_ships_a_single_file_module_with_a_supplied_name_is_refused():
    whl = wheel("lib-1.0-py3-none-any.whl", {"typing_extensions.py": "x = 1\n"})
    assert "wheel_shadow" in {f.kind for f in known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py3-none-any.whl": whl}).unreadable}


def test_a_wheel_with_a_supplied_name_in_top_level_txt_is_refused():
    whl = wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "", "lib-1.0.dist-info/top_level.txt": "lib\ndateutil\n"})
    assert "wheel_shadow" in {f.kind for f in known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py3-none-any.whl": whl}).unreadable}


def test_a_shadow_wheel_does_not_make_the_supplied_name_importable_as_a_wheel_name():
    whl = wheel("lib-1.0-py3-none-any.whl", {"typing_extensions/__init__.py": "x = 1\n"})
    res = known({"code/demo/__init__.py": b"import typing_extensions\n", "wheels/lib-1.0-py3-none-any.whl": whl})
    assert {"wheel_shadow", "module_unsupported"} <= {f.kind for f in res.unreadable}


def test_a_wheel_with_its_own_name_still_passes():
    whl = wheel("feedparser-6.0-py3-none-any.whl", {"feedparser/__init__.py": "x = 1\n", "feedparser-6.0.dist-info/top_level.txt": "feedparser\n"})
    res = known({"code/demo/__init__.py": b"import feedparser\nfrom feedparser import x\n", "wheels/feedparser-6.0-py3-none-any.whl": whl})
    assert res.ok, [f.what for f in res.unreadable]


def test_the_shadow_list_holds_every_top_level_name_of_the_dependencies_of_the_sdk():
    seen: set[str] = set()
    todo = ["texzel-ext"]
    names: set[str] = set()
    while todo:
        n = todo.pop()
        key = re.sub(r"[-_.]+", "-", n).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            d = metadata.distribution(n)
        except metadata.PackageNotFoundError:
            continue
        for r in d.requires or []:
            marker = r.split(";", 1)[1] if ";" in r else ""
            if "extra ==" not in marker:
                todo.append(re.match(r"[A-Za-z0-9._-]+", r).group(0))
        for f in d.files or []:
            first = f.parts[0]
            if first.endswith((".dist-info", ".egg-info")) or first in ("__pycache__", "..") or first.endswith(".pth"):
                continue
            names.add(first[:-3] if first.endswith(".py") else first.split(".")[0])
    names -= {"_distutils_hack"}
    assert names <= scanmods.SDK_SUPPLIED, sorted(names - scanmods.SDK_SUPPLIED)


# ---------------------------------------------------------------- a wheel with compiled files

def test_a_wheel_with_a_shared_library_is_refused_with_the_plain_message():
    whl = wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "", "lib/_speed.cpython-312-x86_64-linux-gnu.so": "ELF"})
    res = known({"code/demo/__init__.py": b"import lib\n", "wheels/lib-1.0-py3-none-any.whl": whl})
    assert not res.ok and "wheel_compiled" in {f.kind for f in res.unreadable}
    assert "This library has compiled code, which Texzel does not load." in [f.what for f in res.unreadable if f.kind == "wheel_compiled"][0]
    assert any("This library has compiled code, which Texzel does not load." in p.message for p in res.problems())


@pytest.mark.parametrize("member", ["lib/x.pyd", "lib/x.dll", "lib/libx.dylib", "lib.libs/libffi.so.8", "lib/x.SO"])
def test_each_kind_of_compiled_file_in_a_wheel_is_refused(member):
    whl = wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "", member: "x"})
    assert "wheel_compiled" in {f.kind for f in known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py3-none-any.whl": whl}).unreadable}


def test_a_wheel_with_a_platform_tag_is_refused_even_when_the_zip_looks_pure():
    whl = wheel("lib-1.0-cp312-cp312-manylinux2014_x86_64.whl", {"lib/__init__.py": ""})
    assert "wheel_compiled" in {f.kind for f in known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-cp312-cp312-manylinux2014_x86_64.whl": whl}).unreadable}


def test_a_pure_python_wheel_is_not_refused_as_compiled():
    whl = wheel("lib-1.0-py2.py3-none-any.whl", {"lib/__init__.py": "", "lib-1.0.dist-info/METADATA": "x"})
    assert "wheel_compiled" not in {f.kind for f in known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py2.py3-none-any.whl": whl}).unreadable}


def test_a_project_folder_with_a_compiled_or_shadow_wheel_is_refused_before_the_package(tmp_path):
    root = make_project(tmp_path, "")
    (root / "wheels").mkdir()
    (root / "wheels" / "lib-1.0-py3-none-any.whl").write_bytes(wheel("lib-1.0-py3-none-any.whl", {"dateutil/__init__.py": "", "lib/x.so": "x"}))
    kinds = {f.kind for f in scanlib.scan_folder(root).unreadable}
    assert {"wheel_shadow", "wheel_compiled"} <= kinds


# ---------------------------------------------------------------- texzel ext test loads wheels as zip files

def test_texzel_ext_test_loads_a_wheel_as_a_zip_file_like_the_runtime(tmp_path):
    from texzel_ext import template
    dest = tmp_path / "demo"
    for rel, text in template.files("demo").items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_text(text)
    code = dest / "src" / "demo" / "__init__.py"
    code.write_text("import tinylib\n" + code.read_text().replace("ext = Extension()", "ext = Extension()\nGREETING = tinylib.hello()"))
    (dest / "tests" / "test_demo.py").write_text("import demo\nimport tinylib\n\n\ndef test_the_wheel_is_a_zip_on_the_path():\n    assert demo.GREETING == 'hi'\n"
                                                  "    assert '.whl' in tinylib.__file__ and tinylib.__file__.endswith('tinylib/__init__.py')\n")
    (dest / "dist" / "wheels").mkdir(parents=True)
    (dest / "dist" / "wheels" / "tinylib-1.0-py3-none-any.whl").write_bytes(wheel("tinylib-1.0-py3-none-any.whl", {"tinylib/__init__.py": "def hello():\n    return 'hi'\n"}))
    assert [w.name for w in codecheck.wheel_paths(dest)] == ["tinylib-1.0-py3-none-any.whl"]
    assert cli.main(["ext", "test", "--path", str(dest)]) == 0


# ---------------------------------------------------------------- texzel ext package --wheels

class FakePip:
    """Stands for `pip download`. `catalog` says which wheels each call writes, by Python version."""

    def __init__(self, catalog: dict[str, dict[str, dict[str, str]]]):
        self.catalog, self.calls = catalog, []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        stage = Path(cmd[cmd.index("-d") + 1])
        stage.mkdir(parents=True, exist_ok=True)
        py = cmd[cmd.index("--python-version") + 1]
        for fname, members in self.catalog[py].items():
            (stage / fname).write_bytes(wheel(fname, members))
        return subprocess.CompletedProcess(cmd, 0, "", "")


def pure(name: str) -> dict[str, str]:
    return {f"{name}/__init__.py": "x = 1\n", f"{name}-1.0.dist-info/top_level.txt": f"{name}\n"}


def test_package_wheels_resolves_dependencies_for_both_pythons_and_skips_what_the_sdk_supplies(tmp_path):
    both = {"feedparser-6.0-py3-none-any.whl": pure("feedparser"), "sgmllib3k-1.0-py3-none-any.whl": pure("sgmllib"),
            "python_dateutil-4.0.0-py3-none-any.whl": pure("dateutil"), "typing_extensions-4.16.0-py3-none-any.whl": {"typing_extensions.py": "x = 1\n"}}
    pip = FakePip({"3.12": both, "3.13": both})
    plan = package.fetch_wheels(["feedparser"], tmp_path / "wheels", run=pip, pip=["pip"])
    assert [p.name for p in plan.keep] == ["feedparser-6.0-py3-none-any.whl", "sgmllib3k-1.0-py3-none-any.whl"]
    assert sorted(n for n, _ in plan.skipped) == ["python_dateutil-4.0.0-py3-none-any.whl", "typing_extensions-4.16.0-py3-none-any.whl"]
    assert {c[c.index("--python-version") + 1] for c in pip.calls} == {"3.12", "3.13"}
    assert {c[c.index("--platform") + 1] for c in pip.calls} == set(package.PLATFORMS)
    assert not any("--no-deps" in c for c in pip.calls)
    assert sorted(p.name for p in (tmp_path / "wheels").glob("*.whl")) == [p.name for p in plan.keep]
    text = "\n".join(plan.lines())
    assert "Wheels in the package (2)" in text and "feedparser-6.0" in text and "Left out, because the SDK supplies them (2)" in text and "supplies dateutil" in text


def test_package_wheels_stops_for_a_library_with_compiled_code(tmp_path):
    catalog = {"feedparser-6.0-py3-none-any.whl": pure("feedparser"), "speedy-1.0-py3-none-any.whl": {"speedy/__init__.py": "", "speedy/_c.cpython-312-x86_64-linux-gnu.so": "x"}}
    with pytest.raises(package.PackageError) as e:
        package.fetch_wheels(["speedy"], tmp_path / "wheels", run=FakePip({"3.12": catalog, "3.13": catalog}), pip=["pip"])
    assert "speedy-1.0-py3-none-any.whl: This library has compiled code, which Texzel does not load." in str(e.value)
    assert not list((tmp_path / "wheels").glob("*.whl"))


def test_package_wheels_stops_when_the_pythons_need_different_versions(tmp_path):
    a = {"feedparser-6.0-py3-none-any.whl": pure("feedparser")}
    b = {"feedparser-6.1-py3-none-any.whl": pure("feedparser")}
    with pytest.raises(package.PackageError) as e:
        package.fetch_wheels(["feedparser"], tmp_path / "wheels", run=FakePip({"3.12": a, "3.13": b}), pip=["pip"])
    assert "feedparser (6.0, 6.1)" in str(e.value) and "Pin one version" in str(e.value)


def test_package_wheels_says_what_pip_said_when_it_fails(tmp_path):
    def run(cmd, **kw):
        raise subprocess.CalledProcessError(1, cmd, "", "ERROR: No matching distribution found for nothing-here")
    with pytest.raises(package.PackageError) as e:
        package.fetch_wheels(["nothing-here"], tmp_path / "wheels", run=run, pip=["pip"])
    assert "No matching distribution found for nothing-here" in str(e.value) and "Python 3.12" in str(e.value)


def test_the_package_command_prints_the_list_and_puts_only_the_kept_wheels_in_the_package(tmp_path, monkeypatch, capsys):
    from texzel_ext import template
    dest = tmp_path / "demo"
    for rel, text in template.files("demo").items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_text(text)
    catalog = {"feedparser-6.0-py3-none-any.whl": pure("feedparser"), "python_dateutil-4.0.0-py3-none-any.whl": pure("dateutil")}
    pip = FakePip({"3.12": catalog, "3.13": catalog})
    real = package.fetch_wheels
    monkeypatch.setattr(package, "fetch_wheels", lambda reqs, d: real(reqs, d, run=pip, pip=["pip"]))
    assert cli.main(["ext", "package", "--path", str(dest), "--skip-tests", "--wheels", "feedparser"]) == 0
    printed = capsys.readouterr().out
    assert "Wheels in the package (1)" in printed and "feedparser-6.0-py3-none-any.whl" in printed and "Left out, because the SDK supplies them (1)" in printed
    tzx = next((dest / "dist").glob("*.tzx"))
    _, files = package.read(tzx.read_bytes())
    assert [n for n in files if n.startswith("wheels/")] == ["wheels/feedparser-6.0-py3-none-any.whl"]


def test_a_real_pip_download_with_a_local_index_gets_the_dependencies(tmp_path):
    if subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True).returncode != 0:
        pytest.skip("pip is not installed in this environment")
    index = tmp_path / "index"
    index.mkdir()
    (index / "toplib-1.0-py3-none-any.whl").write_bytes(wheel("toplib-1.0-py3-none-any.whl", {"toplib/__init__.py": "", "toplib-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: toplib\nVersion: 1.0\nRequires-Dist: deplib\n",
                                                                                                "toplib-1.0.dist-info/WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}))
    (index / "deplib-2.0-py3-none-any.whl").write_bytes(wheel("deplib-2.0-py3-none-any.whl", {"deplib/__init__.py": "", "deplib-2.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: deplib\nVersion: 2.0\n",
                                                                                                "deplib-2.0.dist-info/WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}))
    plan = package.fetch_wheels(["toplib"], tmp_path / "out", pip=[sys.executable, "-m", "pip", "--no-input"], run=lambda cmd, **kw: subprocess.run([*cmd, "--no-index", "--find-links", str(index)], **kw))
    assert sorted(p.name for p in plan.keep) == ["deplib-2.0-py3-none-any.whl", "toplib-1.0-py3-none-any.whl"]


@pytest.mark.parametrize("dist", ["python-dateutil", "icalendar", "markdown-it-py", "mdurl", "beautifulsoup4", "soupsieve", "tzdata"])
def test_notice_holds_the_copyright_lines_of_the_licence_files_of_each_package(dist):
    """The licence text is read from the files that the package holds, not from its metadata (which is wrong or empty for some of them)."""
    notice = (ROOT / "NOTICE").read_text()
    credits = (ROOT / "CREDITS.md").read_text()
    d = metadata.distribution(dist)
    files = [f for f in d.files if ".dist-info" in str(f) and re.search(r"^LICEN[CS]E(\.md|\.rst|\.markdown-it)?$", f.name)]
    assert files, dist
    lines = [re.sub(r"[ ]*<[^<>@ ]+@[^<> ]+>", "", ln).strip() for f in files for ln in f.read_text().splitlines() if ln.strip().startswith("Copyright")]
    assert lines, dist
    for ln in lines:
        assert ln in notice, (dist, ln)
    assert dist in credits and dist in notice


def test_the_readme_and_the_rule_name_the_compiled_message():
    assert "wheel_compiled" in scanlib.RULES and scanlib.RULES["wheel_compiled"] == "This library has compiled code, which Texzel does not load."
    assert "wheel_shadow" in scanlib.RULES
