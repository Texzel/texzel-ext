"""The built wheel works alone: in a clean venv with no Texzel server, `texzel ext new`, `test` and `package` run, and a server command fails with a plain message."""

import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
UV = shutil.which("uv")


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    if UV is None:
        pytest.skip("uv is not installed")
    base = tmp_path_factory.mktemp("clean")
    built = subprocess.run([UV, "build", "--quiet", "--wheel", "--out-dir", str(base / "dist"), str(ROOT)], capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    wheel = next((base / "dist").glob("texzel_ext-*.whl"))
    # texzel-proto is not on PyPI while it is private, so the wheel of the vendored copy goes into the venv next to the SDK wheel.
    built = subprocess.run([UV, "build", "--quiet", "--wheel", "--out-dir", str(base / "dist"), str(ROOT / "vendor" / "texzel-proto")], capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    proto = next((base / "dist").glob("texzel_proto-*.whl"))
    venv.create(base / "venv", with_pip=False)
    py = base / "venv" / "bin" / "python"
    got = subprocess.run([UV, "pip", "install", "--quiet", "--python", str(py), str(wheel), str(proto)], capture_output=True, text=True)
    assert got.returncode == 0, got.stderr
    return base, py


def run(py, *args, cwd):
    return subprocess.run([str(py), "-I", "-m", "texzel_ext", *args], cwd=cwd, capture_output=True, text=True)


def test_the_server_is_not_installed_in_the_clean_venv(clean):
    _, py = clean
    assert subprocess.run([str(py), "-I", "-c", "import texzel_server"], capture_output=True).returncode != 0


def test_new_test_and_package_work_with_no_server(clean):
    base, py = clean
    dest = base / "demo"
    assert run(py, "ext", "new", "demo", "--connector", "tasks", "--dir", str(dest), "--id", "io.github.alice.demo", cwd=base).returncode == 0
    tested = run(py, "ext", "test", "--path", str(dest), cwd=base)
    assert tested.returncode == 0, tested.stdout + tested.stderr
    packed = run(py, "ext", "package", "--path", str(dest), "--skip-tests", cwd=base)
    assert packed.returncode == 0, packed.stdout + packed.stderr
    assert list((dest / "dist").glob("*.tzx"))


@pytest.mark.parametrize("args", [["update", "--help"], ["voice", "--help"]])
def test_a_server_command_says_what_is_missing_and_prints_no_traceback(clean, args):
    base, py = clean
    out = run(py, *args, cwd=base)
    assert out.returncode == 2
    assert "part of the Texzel server" in out.stderr and "Traceback" not in out.stderr


def test_workflow_validate_says_what_is_missing(clean):
    base, py = clean
    (base / "wf.yaml").write_text("steps: []\n")
    out = run(py, "workflow", "validate", str(base / "wf.yaml"), cwd=base)
    assert out.returncode == 3
    assert "needs the Texzel server package" in out.stderr and "Traceback" not in out.stderr
