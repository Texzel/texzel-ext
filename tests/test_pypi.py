"""A wheel that PyPI does not publish is refused, because the scanner does not read wheels."""

from __future__ import annotations

import hashlib

import httpx
import pytest

from texzel_ext import pypi, scan

MAN = {"id": "io.github.me.demo", "kind": "code", "entry": "demo:ext", "permissions": {}}
WHEEL, NAME = b"a library", "wheels/some_lib-1.2-py3-none-any.whl"
SHA = hashlib.sha256(WHEEL).hexdigest()
CODE = {"code/demo/__init__.py": b"import some_lib\n"}


def client(status: int = 200, sha: str = SHA, seen: list | None = None) -> httpx.Client:
    def answer(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(req.url))
        return httpx.Response(status, json={"urls": [{"digests": {"sha256": sha}}]})
    return httpx.Client(transport=httpx.MockTransport(answer))


def test_the_published_file_is_known_and_the_scan_accepts_it():
    seen: list[str] = []
    known = pypi.published({**CODE, NAME: WHEEL}, client(seen=seen))
    assert known == {SHA} and seen == ["https://pypi.org/pypi/some-lib/1.2/json"]
    assert scan.scan({**CODE, NAME: WHEEL}, MAN, known_wheels=known).ok


@pytest.mark.parametrize("c", [client(404), client(sha="0" * 64)], ids=["no such release", "other bytes"])
def test_another_file_under_a_known_name_is_refused(c):
    files = {**CODE, NAME: WHEEL}
    res = scan.scan(files, MAN, known_wheels=pypi.published(files, c))
    assert not res.ok and [f.kind for f in res.unreadable] == ["wheel_unknown"]


def test_a_scan_with_no_answer_about_the_wheels_refuses_them():
    assert not scan.scan({**CODE, NAME: WHEEL}, MAN).ok


def test_a_file_in_wheels_that_is_no_wheel_is_refused():
    files = {"code/demo/__init__.py": b"x = 1\n", "wheels/payload.py": b"import os"}
    assert [f.kind for f in scan.scan(files, MAN, known_wheels=pypi.published(files, client())).unreadable] == ["wheel_unknown"]


def test_pypi_that_does_not_answer_is_not_a_verdict():
    with pytest.raises(pypi.PyPIUnavailable):
        pypi.published({NAME: WHEEL}, client(503))


@pytest.mark.parametrize("name", ["wheels/../x-1-py3-none-any.whl", "wheels/a?b-1-py3-none-any.whl", "wheels/lib.whl"])
def test_odd_names_are_never_sent(name):
    seen: list[str] = []
    pypi.published({name: WHEEL}, client(seen=seen))
    assert set(seen) <= {"https://pypi.org/pypi/x/1/json"}  # the folder part is dropped, and a name with other characters is not looked up


def test_no_wheel_means_no_request():
    seen: list[str] = []
    assert pypi.published(CODE, client(seen=seen)) == set() and seen == []
