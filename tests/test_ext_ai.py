"""`ctx.ai`: the `ai` permission, the scanner, the risk table, the sizes and the fake model of the harness. No model is ever called."""

from __future__ import annotations

import json

import pytest

from conftest import make_project
from texzel_ext import Extension, manifest as mf, risk, scan as scanlib
from texzel_ext import ai as ailib
from texzel_ext.errors import AiBadAnswer, AiLimitReached, AiModelOff, AiNotAllowed, AiTimeout, AiTooLong, Refused, TryAgain, UnexpectedRequest
from texzel_ext.testing import Harness

PERMS_AI = {"data": ["tasks:read"], "ai": True}


def manifest(**perms):
    return {"schema": 1, "id": "io.github.test.ai", "name": "Ai", "version": "1.0.0", "summary": "x", "kind": "code", "texzel": ">=0.2", "author": {"name": "T", "url": "https://github.com/t"},
            "licence": "Apache-2.0", "source": "https://github.com/t/ai", "entry": "ai:ext", "events": {"task.confirmed": 1}, "permissions": {"data": ["tasks:read"], **perms}}


def harness(**perms):
    ext = Extension()
    seen = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        seen["answer"] = ctx.ai.ask(seen.get("prompt", "hello"), **seen.get("kw", {}))

    h = Harness(ext, manifest=manifest(**perms))
    h.seen = seen
    return h


def run(h, prompt="hello", **kw):
    h.seen.clear()
    h.seen.update(prompt=prompt, kw=kw)
    return h.fire("task.confirmed")


# ---- the manifest and the risk table
def test_ai_is_moderate_and_valid():
    m = manifest(ai=True)
    assert not [p for p in mf.validate(m) if p.level == "error"]
    assert risk.level(m) == "moderate"
    assert risk.table()["ai"] == "moderate"
    assert risk.level(manifest()) == "safe"


def test_ai_is_for_code_extensions_only():
    for kind in ("no-code", "remote"):
        m = manifest(ai=True)
        m["kind"] = kind
        assert any(p.code == "kind_field" and "ai" in p.path for p in mf.validate(m)), kind


def test_the_request_number_needs_ai_and_has_a_top():
    assert any(p.code == "ai_limit" for p in mf.validate(manifest(ai_requests_per_day=5)))
    assert any(p.code == "schema" for p in mf.validate(manifest(ai=True, ai_requests_per_day=501)))
    assert any(p.code == "schema" for p in mf.validate(manifest(ai=True, ai_requests_per_day=0)))
    assert not [p for p in mf.validate(manifest(ai=True, ai_requests_per_day=500)) if p.level == "error"]


def test_an_update_that_adds_ai_or_raises_its_limit_grows():
    base = manifest()
    assert risk.grows(base, manifest(ai=True))
    assert risk.grows(manifest(ai=True), manifest(ai=True, ai_requests_per_day=21))  # the default is 20
    assert not risk.grows(manifest(ai=True, ai_requests_per_day=50), manifest(ai=True, ai_requests_per_day=10))
    assert not risk.grows(manifest(ai=True, ai_requests_per_day=50), manifest(ai=True, ai_requests_per_day=50))
    assert not risk.grows(manifest(ai=True), manifest())


def test_ai_with_an_outside_host_is_a_risky_combination():
    assert not [c for c in risk.combinations(manifest(ai=True)) if c.id == "ai_out"]
    lines = [c for c in risk.combinations(manifest(ai=True, network=["api.example.com"])) if c.id == "ai_out"]
    assert lines and "api.example.com" in lines[0].text
    assert [c for c in risk.combinations(manifest(ai=True, network_any=True)) if c.id == "ai_out"]


# ---- the scanner
def scan_code(tmp_path, code, permissions="data: [tasks:read]"):
    return scanlib.scan_folder(make_project(tmp_path, code, permissions=permissions))


def test_the_scanner_refuses_undeclared_use(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx):\n    return ctx.ai.ask("hi")\n')
    assert [u.kind for u in res.undeclared] == ["ai"] and not res.ok
    assert "ai: true" in " ".join(p.fix for p in res.problems())


def test_the_scanner_accepts_declared_use_and_shows_moderate(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx):\n    return ctx.ai.ask("hi")\n', permissions="data: [tasks:read]\n  ai: true")
    assert res.ok and res.derived == "moderate"


def test_a_direct_call_to_the_route_counts_as_use(tmp_path):
    code = 'def f(ctx):\n    return ctx.api.post("/api/v1/ext-ai/ask", json={"prompt": "x"})\n'
    assert [u.kind for u in scan_code(tmp_path, code).undeclared] == ["ai"]
    assert scan_code(tmp_path, code, permissions="data: [tasks:read]\n  ai: true").ok


def test_a_declared_but_unused_ai_is_a_note(tmp_path):
    res = scan_code(tmp_path, "", permissions="data: [tasks:read]\n  ai: true")
    assert res.ok and any(n.name == "ai" for n in res.notes)


def test_an_alias_of_ctx_is_still_seen(tmp_path):
    res = scan_code(tmp_path, 'def f(ctx):\n    c = ctx\n    return c.ai.ask("x")\n')
    assert [u.kind for u in res.undeclared] == ["ai"]


# ---- the sizes
def test_sizes_are_checked_before_the_call():
    h = harness(ai=True)
    assert run(h, "x" * (ailib.MAX_PROMPT_CHARS + 1)).error == "refused"
    assert run(h, "hi", max_tokens=ailib.MAX_ANSWER_TOKENS + 1).error == "refused"
    assert run(h, "hi", system="x" * (ailib.MAX_SYSTEM_CHARS + 1)).error == "refused"
    assert h.ai.calls == []  # nothing reached the server


def test_the_error_classes_are_the_ones_in_the_text():
    with pytest.raises(AiTooLong):
        ailib.check_request("x" * (ailib.MAX_PROMPT_CHARS + 1))
    with pytest.raises(Refused):
        ailib.check_request("")
    with pytest.raises(Refused):
        ailib.check_request("hi", max_tokens=True)


@pytest.mark.parametrize("schema", [
    {"$ref": "#"}, {"type": "string", "pattern": "(a+)+$"}, {"anyOf": [{"type": "string"}]}, {"type": "wat"}, {"type": "object", "properties": {"a": []}},
    {"type": "object", "additionalProperties": {"type": "string"}}, {"enum": []}, {"type": "array", "minItems": -1}, "string", ["x"],
])
def test_a_schema_with_a_keyword_that_is_not_allowed_is_refused(schema):
    with pytest.raises(ValueError):
        ailib.check_schema(schema)


def test_a_schema_bomb_is_refused():
    deep = {"type": "string"}
    for _ in range(ailib.SCHEMA_MAX_DEPTH + 2):
        deep = {"type": "array", "items": deep}
    wide = {"type": "object", "properties": {f"k{i}": {"type": "string"} for i in range(ailib.SCHEMA_MAX_PROPERTIES + 1)}}
    big = {"type": "string", "description": "x" * ailib.MAX_SCHEMA_CHARS}
    many = {"type": "object", "properties": {f"a{i}": {"type": "object", "properties": {f"b{j}": {"type": "string"} for j in range(40)}} for i in range(40)}}
    for s in (deep, wide, big, many):
        with pytest.raises(ValueError):
            ailib.check_schema(s)
    ailib.check_schema({"type": "object", "properties": {"names": {"type": "array", "items": {"type": "string", "maxLength": 50}}}, "required": ["names"]})


# ---- the fake model of the harness
def test_text_and_data_answers():
    h = harness(ai=True)
    h.ai.answer("A title")
    assert run(h, "Name it").ok and h.seen["answer"] == "A title"
    assert h.ai.calls[0].prompt == "Name it" and h.ai.calls[0].max_tokens == 512
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}
    h2 = harness(ai=True)
    h2.ai.answer({"n": 3})
    assert run(h2, "count", schema=schema).ok and h2.seen["answer"] == {"n": 3}


def test_an_answer_that_does_not_match_the_schema_is_a_bad_answer():
    h = harness(ai=True)
    h.ai.answer({"n": "three"})
    out = run(h, "count", schema={"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]})
    assert out.error == "try_again"
    with pytest.raises(AiBadAnswer):
        _ask(h, "count", schema={"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]})


def _ask(h, prompt, **kw):
    ctx = h._ctx()
    return ctx.ai.ask(prompt, **kw)


def test_no_permission_is_not_allowed():
    h = harness()  # no ai in the manifest
    h.ai.answer("x")
    with pytest.raises(AiNotAllowed):
        _ask(h, "hi")
    assert run(h).error == "refused"
    assert h.ai.calls == []


def test_a_paused_extension_is_not_allowed():
    h = harness(ai=True)
    h.ai.answer("x")
    h.ai.paused = True
    with pytest.raises(AiNotAllowed):
        _ask(h, "hi")


def test_the_daily_limit_and_the_new_day():
    h = harness(ai=True, ai_requests_per_day=2)
    h.ai.answer("x")
    _ask(h, "a")
    _ask(h, "b")
    with pytest.raises(AiLimitReached) as e:
        _ask(h, "c")
    assert e.value.resets_at and e.value.after > 0
    assert run(h).error == "rate_limited"
    h.ai.next_day()
    assert _ask(h, "d") == "x"


def test_the_daily_token_limit():
    h = harness(ai=True)
    h.ai.answer("x")
    h.ai.tokens_per_day = 600
    _ask(h, "a")  # 512 answer tokens are reserved
    with pytest.raises(AiLimitReached):
        _ask(h, "b")


@pytest.mark.parametrize("what,exc", [("model_off", AiModelOff), ("busy", AiModelOff), ("timeout", AiTimeout), ("limit", AiLimitReached), ("not_allowed", AiNotAllowed), ("bad_answer", AiBadAnswer)])
def test_each_failure_has_its_own_error(what, exc):
    h = harness(ai=True)
    h.ai.answer("x").fail(what)
    with pytest.raises(exc) as e:
        _ask(h, "hi")
    assert str(e.value.message) and "key" not in e.value.message.lower()


def test_no_answer_set_is_a_loud_error():
    h = harness(ai=True)
    with pytest.raises(UnexpectedRequest):
        _ask(h, "hi")


def test_a_limit_answer_is_not_retried():
    """The 429 of a daily limit carries `X-Texzel-Limit`, so `ctx.api` returns it at once instead of waiting three times."""
    import httpx
    from texzel_ext.runner import RetryTransport

    calls = []

    class Inner(httpx.BaseTransport):
        def handle_request(self, request):
            calls.append(1)
            return httpx.Response(429, json={"error": "limit_requests"}, headers={"x-texzel-limit": "daily"})

    t = RetryTransport(Inner(), sleep=lambda s: None)
    assert t.handle_request(httpx.Request("POST", "http://x/")).status_code == 429 and len(calls) == 1


def test_the_request_body_has_only_what_the_extension_gave():
    h = harness(ai=True)
    h.ai.answer("x")
    _ask(h, "p", system="s", max_tokens=9)
    body = json.loads(h.api.calls[-1].content)
    assert body == {"prompt": "p", "max_tokens": 9, "system": "s"}
    assert "authorization" not in {k.lower() for k in h.api.calls[-1].headers}
