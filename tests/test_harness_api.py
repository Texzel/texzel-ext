"""0.8.1: `h.api` takes a path as well as a full address, and an unanswered request names the fake that it belongs to."""

import pytest

from conftest import MANIFEST
from texzel_ext import manifest as mf
from texzel_ext.errors import UnexpectedRequest
from texzel_ext.ext import Extension
from texzel_ext.testing import Harness


def harness() -> Harness:
    man = mf.parse(MANIFEST.format(id="io.github.test.demo", version="1.0.0", permissions="data: [transcript:read]\n  network: [api.example.com]", extra=""))
    return Harness(Extension(), manifest=man)


def test_h_api_takes_a_path():
    h = harness()
    h.api.get("/api/v1/recordings/rec_1").respond(200, json={"id": "rec_1"})
    assert h._ctx().api.get("/api/v1/recordings/rec_1").json() == {"id": "rec_1"}


def test_h_api_takes_a_path_with_a_query_and_ignores_another_query_when_the_route_has_none():
    h = harness()
    h.api.get("/api/v1/recordings/rec_1?lines=1").respond(200, json={"with": "query"})
    h.api.get("/api/v1/recordings/rec_2").respond(200, json={"plain": True})
    ctx = h._ctx()
    assert ctx.api.get("/api/v1/recordings/rec_1", params={"lines": 1}).json() == {"with": "query"}
    assert ctx.api.get("/api/v1/recordings/rec_2", params={"lines": 1}).json() == {"plain": True}


def test_h_api_still_takes_a_full_address():
    h = harness()
    h.api.get("https://texzel.test/api/v1/recordings/rec_1").respond(200, json={"id": "rec_1"})
    assert h._ctx().api.get("/api/v1/recordings/rec_1").json() == {"id": "rec_1"}


def test_the_message_for_an_unanswered_api_request_says_h_api():
    with pytest.raises(UnexpectedRequest) as e:
        harness()._ctx().api.get("/api/v1/recordings/rec_9")
    assert "Add h.api.get('/api/v1/recordings/rec_9')" in str(e.value)


def test_the_message_for_an_unanswered_http_request_says_h_http():
    with pytest.raises(UnexpectedRequest) as e:
        harness()._ctx().http.post("https://api.example.com/v1/x")
    assert "Add h.http.post('https://api.example.com/v1/x')" in str(e.value)
