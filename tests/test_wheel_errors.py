"""Clear errors for wheels (module coverage 4.14): a wheel with compiled code is refused in plain words that name the library and say what the author can do, by `texzel ext validate`,
by the scanner and by `texzel ext package --wheels`. A wheel with an optional compiled part is replaced by its pure twin when PyPI publishes one, and refused when it does not.
`texzel ext test` loads wheels as zip files, so a library that reads its own files from the disk fails at the author's desk.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from conftest import make_project
from test_scan_hardening import MAN
from test_scan_wheels import FakePip, known, pure, wheel
from texzel_ext import cli, package, scan as scanlib

SENTENCE = "This library has compiled code, which Texzel does not load."


def test_the_message_names_the_library_the_file_what_was_found_and_the_ways_out():
    text = scanlib.compiled_wheel_text("wheels/speedy-1.2.3-cp312-cp312-manylinux2014_x86_64.whl", ["the wheel tag cp312-cp312-manylinux2014_x86_64", "speedy/_c.so"])
    assert text.startswith(SENTENCE)
    assert "Library: speedy 1.2.3." in text and "File: speedy-1.2.3-cp312-cp312-manylinux2014_x86_64.whl." in text and "Found: speedy/_c.so and 1 more." in text
    assert "pure Python wheel" in text and "py3-none-any" in text and "ctx.http" in text
    assert "never uses the pure part of a compiled wheel" in text


def test_the_server_can_name_its_own_product():
    assert scanlib.compiled_wheel_text("a-1.0-py3-none-any.whl", ["a/x.so"], product="Acme").startswith("This library has compiled code, which Acme does not load.")


@pytest.mark.parametrize("member", ["lib/x.so", "lib/x.pyd", "lib/x.dll", "lib/libx.dylib", "lib.libs/libffi.so.8"])
def test_the_scanner_refuses_each_kind_of_compiled_file_with_the_library_name(member):
    res = known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py3-none-any.whl": wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "", member: "x"})})
    problem = next(p for p in res.problems() if p.code == "scan_wheel_compiled")
    assert problem.message.startswith(SENTENCE) and "Library: lib 1.0." in problem.message and member in problem.message
    assert "pull request" not in problem.message and "pure Python wheel" in problem.fix


def test_validate_refuses_a_project_with_a_compiled_wheel_in_plain_words(tmp_path, capsys):
    root = make_project(tmp_path, "")
    (root / "wheels").mkdir()
    (root / "wheels" / "speedy-2.0-cp312-cp312-manylinux2014_x86_64.whl").write_bytes(wheel("speedy-2.0-cp312-cp312-manylinux2014_x86_64.whl", {"speedy/__init__.py": ""}))
    rep, code = cli.run_validate(root)
    assert code == 1 and not rep["ok"]
    got = [e for e in rep["errors"] if e["code"] == "scan_wheel_compiled"]
    assert got and got[0]["message"].startswith(SENTENCE) and "speedy 2.0" in got[0]["message"] and "cp312-cp312-manylinux2014_x86_64" in got[0]["message"]
    assert not [e for e in rep["errors"] if e["code"] == "scan_unreadable" and "compiled" in e["message"]]


def test_a_pure_wheel_with_a_data_file_inside_is_not_called_compiled():
    res = known({"code/demo/__init__.py": b"x = 1\n", "wheels/lib-1.0-py3-none-any.whl": wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "", "lib/data/libsound.txt": "so"})})
    assert "wheel_compiled" not in {f.kind for f in res.unreadable}


# ---------------------------------------------------------------- an optional compiled part, and a pure twin

class TwinPip(FakePip):
    """`pip download` that has a pure twin: the call with `--abi none --platform any` writes it. `twin` None means that PyPI publishes no pure wheel."""

    def __init__(self, catalog, twin: dict[str, dict[str, str]] | None):
        super().__init__(catalog)
        self.twin, self.twin_calls = twin, []

    def __call__(self, cmd, **kw):
        if "--abi" in cmd:
            self.twin_calls.append(cmd)
            stage = Path(cmd[cmd.index("-d") + 1])
            stage.mkdir(parents=True, exist_ok=True)
            if self.twin is None:
                raise subprocess.CalledProcessError(1, cmd, "", "ERROR: No matching distribution found")
            for fname, members in self.twin.items():
                (stage / fname).write_bytes(wheel(fname, members))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return super().__call__(cmd, **kw)


COMPILED = {"msgcodec-3.4.0-cp312-cp312-manylinux2014_x86_64.whl": {"msgcodec/__init__.py": "", "msgcodec/md.cpython-312-x86_64-linux-gnu.so": "ELF"}}
PURE_TWIN = {"msgcodec-3.4.0-py3-none-any.whl": pure("msgcodec")}


def test_a_compiled_wheel_is_replaced_by_the_pure_twin_of_the_same_version(tmp_path):
    pip = TwinPip({"3.12": COMPILED, "3.13": COMPILED}, PURE_TWIN)
    plan = package.fetch_wheels(["msgcodec"], tmp_path / "wheels", run=pip, pip=["pip"])
    assert [p.name for p in plan.keep] == ["msgcodec-3.4.0-py3-none-any.whl"]
    assert [p.name for p in (tmp_path / "wheels").glob("*.whl")] == ["msgcodec-3.4.0-py3-none-any.whl"]
    assert len(pip.twin_calls) == 1  # one try for each library, not one for each Python and machine type
    assert "--no-deps" in pip.twin_calls[0] and pip.twin_calls[0][pip.twin_calls[0].index("--platform") + 1] == "any" and "msgcodec==3.4.0" in pip.twin_calls[0]
    text = "\n".join(plan.lines())
    assert "Pure Python wheel used in place of a compiled one (1)" in text and "msgcodec-3.4.0-py3-none-any.whl  instead of msgcodec-3.4.0-cp312" in text


def test_without_a_pure_twin_the_build_stops_and_names_the_library_and_the_ways_out(tmp_path):
    pip = TwinPip({"3.12": COMPILED, "3.13": COMPILED}, None)
    with pytest.raises(package.PackageError) as e:
        package.fetch_wheels(["msgcodec"], tmp_path / "wheels", run=pip, pip=["pip"])
    text = str(e.value)
    assert SENTENCE in text and "Library: msgcodec 3.4.0." in text and "pure Python wheel" in text
    assert not list((tmp_path / "wheels").glob("*.whl"))


def test_a_twin_that_has_compiled_code_too_is_not_taken(tmp_path):
    bad = {"msgcodec-3.4.0-py3-none-any.whl": {"msgcodec/__init__.py": "", "msgcodec/x.so": "ELF"}}
    with pytest.raises(package.PackageError) as e:
        package.fetch_wheels(["msgcodec"], tmp_path / "wheels", run=TwinPip({"3.12": COMPILED, "3.13": COMPILED}, bad), pip=["pip"])
    assert SENTENCE in str(e.value)


def test_a_twin_of_another_version_is_not_taken(tmp_path):
    other = {"msgcodec-3.3.0-py3-none-any.whl": pure("msgcodec")}
    with pytest.raises(package.PackageError):
        package.fetch_wheels(["msgcodec"], tmp_path / "wheels", run=TwinPip({"3.12": COMPILED, "3.13": COMPILED}, other), pip=["pip"])


def test_a_wheel_that_is_pure_never_asks_for_a_twin(tmp_path):
    both = {"feedparser-6.0-py3-none-any.whl": pure("feedparser")}
    pip = TwinPip({"3.12": both, "3.13": both}, None)
    package.fetch_wheels(["feedparser"], tmp_path / "wheels", run=pip, pip=["pip"])
    assert pip.twin_calls == []


def test_a_wheel_in_the_project_that_has_both_parts_is_still_refused_by_the_scanner():
    """The decision: a platform wheel is refused even when it holds pure Python files too. Texzel does not guess which part Python would load."""
    res = known({"code/demo/__init__.py": b"x = 1\n", "wheels/msgcodec-3.4.0-cp312-cp312-manylinux2014_x86_64.whl":
                 wheel("msgcodec-3.4.0-cp312-cp312-manylinux2014_x86_64.whl", {"msgcodec/__init__.py": "x = 1\n", "msgcodec/md.py": "y = 2\n"})})
    assert "wheel_compiled" in {f.kind for f in res.unreadable}


# ---------------------------------------------------------------- texzel ext test loads wheels as zip files

def _project(tmp_path: Path, lib_code: str, test_code: str) -> Path:
    from texzel_ext import template
    dest = tmp_path / "demo"
    for rel, text in template.files("demo").items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_text(text)
    (dest / "tests" / "test_demo.py").write_text(test_code)
    (dest / "dist" / "wheels").mkdir(parents=True)
    name = "diskreader-1.0-py3-none-any.whl"
    (dest / "dist" / "wheels" / name).write_bytes(wheel(name, {"diskreader/__init__.py": lib_code, "diskreader/words.txt": "hello\n"}))
    return dest


READS_DISK = "import os\n\n\ndef words():\n    with open(os.path.join(os.path.dirname(__file__), 'words.txt')) as f:\n        return f.read()\n"
READS_RESOURCES = "from importlib import resources\n\n\ndef words():\n    return resources.files('diskreader').joinpath('words.txt').read_text()\n"
TEST = "import diskreader\n\n\ndef test_words():\n    assert diskreader.words().strip() == 'hello'\n"


def test_texzel_ext_test_fails_for_a_library_that_reads_its_own_files_from_the_disk(tmp_path):
    dest = _project(tmp_path, READS_DISK, TEST)
    assert cli.main(["ext", "test", "--path", str(dest)]) == 1


def test_texzel_ext_test_passes_for_a_library_that_reads_its_files_through_importlib_resources(tmp_path):
    dest = _project(tmp_path, READS_RESOURCES, TEST)
    assert cli.main(["ext", "test", "--path", str(dest)]) == 0


def test_the_failure_at_the_desk_says_the_wheel_is_a_zip_file(tmp_path, capsys):
    dest = _project(tmp_path, READS_DISK, TEST)
    cli.main(["ext", "test", "--path", str(dest), "--json"])
    import json
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert not out["ok"] and ".whl" in out["pytest"]["output"]
    assert "zip" in out["wheels_note"] and "diskreader-1.0-py3-none-any.whl" in out["wheels_note"]
