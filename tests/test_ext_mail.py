"""`ctx.mail.send`: the `mail:send` scope, the scanner, the risk table, the sizes, the typed errors and the fake mail route of the harness. No mail is ever sent."""

from __future__ import annotations

import json

import httpx
import pytest

from conftest import make_project
from texzel_ext import Extension, manifest as mf, risk, routes, scan as scanlib
from texzel_ext import mail as maillib
from texzel_ext.errors import (KINDS, MailDataLevel, MailLimitReached, MailNotAllowed, MailNotSetUp, MailTooBig, MailTryAgain, Refused, RateLimited, TryAgain)
from texzel_ext.testing import Harness


def manifest(data=("tasks:read", "mail:send"), kind="code"):
    return {"schema": 1, "id": "io.github.test.mailer", "name": "Mailer", "version": "1.0.0", "summary": "x", "kind": kind, "texzel": ">=0.2", "author": {"name": "T", "url": "https://github.com/t"},
            "licence": "Apache-2.0", "source": "https://github.com/t/mailer", "entry": "mailer:ext", "events": {"task.confirmed": 1}, "permissions": {"data": list(data)}}


def harness(data=("tasks:read", "mail:send")):
    ext = Extension()
    seen: dict = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        try:
            seen["id"] = ctx.mail.send(*seen["args"], **seen.get("kw", {}))
        except Exception as e:  # the test reads the typed error
            seen["error"] = e
            raise

    h = Harness(ext, manifest=manifest(data))
    h.seen = seen
    return h


def run(h, *args, **kw):
    h.seen.clear()
    h.seen.update(args=args or ("Subject", "Body"), kw=kw)
    out = h.fire("task.confirmed")
    out.error_object = h.seen.get("error")
    return out


# ---- the manifest, the risk table and the scanner
def test_mail_send_is_moderate_and_valid():
    m = manifest()
    assert not [p for p in mf.validate(m) if p.level == "error"]
    assert risk.level(m) == "moderate"
    assert risk.table()["mail:send"] == "moderate"
    assert risk.level(manifest(data=("tasks:read",))) == "safe"


def test_mail_send_is_for_code_extensions_only():
    for kind in ("no-code", "remote"):
        assert any(p.code == "kind_field" and "mail:send" in p.message for p in mf.validate(manifest(kind=kind))), kind


def test_an_update_that_adds_mail_send_needs_a_new_yes():
    assert risk.grows(manifest(data=("tasks:read",)), manifest())
    assert not risk.grows(manifest(), manifest(data=("tasks:read",)))
    assert not risk.grows(manifest(), manifest())


def test_the_route_needs_the_scope():
    assert ("POST", r"/api/v1/ext-mail/send", "mail:send") in routes.ROUTES


def scan_code(tmp_path, code, permissions="data: [tasks:read]"):
    return scanlib.scan_folder(make_project(tmp_path, code, permissions=permissions))


def test_the_scanner_derives_mail_send_from_ctx_mail(tmp_path):
    code = "def go(ctx):\n    ctx.mail.send('a', 'b')\n"
    assert [u.name for u in scan_code(tmp_path, code).undeclared] == ["mail:send"]
    assert scan_code(tmp_path / "ok", code, permissions="data: [tasks:read, mail:send]").ok


def test_the_scanner_derives_it_from_the_route_too(tmp_path):
    code = "def go(ctx):\n    ctx.api.post('/api/v1/ext-mail/send', json={'subject': 'a', 'text': 'b'})\n"
    assert [u.name for u in scan_code(tmp_path, code).undeclared] == ["mail:send"]


def test_an_unused_scope_is_reported(tmp_path):
    res = scan_code(tmp_path, "", permissions="data: [mail:send]")
    assert res.ok and any(n.name == "mail:send" for n in res.notes)


# ---- the request
def test_send_returns_an_id_and_sends_only_the_three_fields():
    h = harness()
    result = run(h, "Standup ready", "Plain text", markdown="**Bold**")
    assert result.ok
    assert h.seen["id"] == "fake-mail-1"
    assert (h.mail.last.subject, h.mail.last.text, h.mail.last.markdown) == ("Standup ready", "Plain text", "**Bold**")


def test_the_request_body_holds_only_the_three_fields():
    sent = []

    class Api:
        def post(self, route, json=None, **k):
            sent.append((route, json))
            return httpx.Response(200, json={"id": "m1", "state": "queued"})

    assert maillib.Mail(Api()).send("S", "T") == "m1"
    assert maillib.Mail(Api()).send("S", "T", markdown="**x**") == "m1"
    assert sent == [("/api/v1/ext-mail/send", {"subject": "S", "text": "T"}), ("/api/v1/ext-mail/send", {"subject": "S", "text": "T", "markdown": "**x**"})]


def test_there_is_no_receiver_copy_or_header_parameter():
    h = harness()
    for kw in ({"to": "x@example.com"}, {"cc": "x@example.com"}, {"bcc": "x@example.com"}, {"reply_to": "x@example.com"}, {"headers": {"X": "1"}}, {"attachments": []}, {"sender": "a@b.c"}):
        r = run(h, "S", "B", **kw)
        assert not r.ok and isinstance(r.error_object, TypeError) and "unexpected keyword" in str(r.error_object), kw
    assert h.mail.sent == []


def test_the_fake_route_refuses_a_smuggled_key():
    h = harness()
    resp = h.mail.respond(httpx.Request("POST", "http://x/api/v1/ext-mail/send", json={"subject": "S", "text": "B", "bcc": "x@example.com"}))
    assert resp.status_code == 422 and h.mail.sent == []


@pytest.mark.parametrize("subject,text,markdown", [("", "b", None), ("   ", "b", None), ("s", "", None), (5, "b", None), ("s", None, None), ("s", "b", 7)])
def test_bad_values_are_refused(subject, text, markdown):
    with pytest.raises(Refused):
        maillib.check_request(subject, text, markdown)


def test_sizes():
    maillib.check_request("s" * maillib.MAX_SUBJECT_CHARS, "t" * maillib.MAX_TEXT_CHARS, "m" * maillib.MAX_MARKDOWN_CHARS)
    for args in (("s" * (maillib.MAX_SUBJECT_CHARS + 1), "t"), ("s", "t" * (maillib.MAX_TEXT_CHARS + 1)), ("s", "t", "m" * (maillib.MAX_MARKDOWN_CHARS + 1))):
        with pytest.raises(MailTooBig):
            maillib.check_request(*args)


def test_a_subject_with_a_line_break_is_not_an_error_in_the_sdk():
    maillib.check_request("a\r\nBcc: x@example.com", "b")  # the server cleans it into one line


# ---- the typed errors
@pytest.mark.parametrize("what,error", [("not_allowed", MailNotAllowed), ("paused", MailNotAllowed), ("not_set_up", MailNotSetUp), ("data_level", MailDataLevel), ("busy", MailTryAgain),
                                        ("limit", MailLimitReached), ("too_big", MailTooBig)])
def test_each_failure_is_a_typed_error(what, error):
    h = harness()
    h.mail.fail(what)
    r = run(h)
    assert not r.ok
    assert isinstance(r.error_object, error), (what, r.error_object)


def test_the_limit_error_has_resets_at_and_is_a_rate_limit():
    h = harness()
    h.mail.fail("limit")
    e = run(h).error_object
    assert isinstance(e, RateLimited) and e.resets_at.startswith("2026-") and e.after == 3600


def test_error_kinds_for_workflows():
    assert KINDS["MailLimitReached"] == "rate_limited"
    assert KINDS["MailNotAllowed"] == "invalid" and KINDS["MailTooBig"] == "invalid"
    assert KINDS["MailNotSetUp"] == "transient" and KINDS["MailDataLevel"] == "transient" and KINDS["MailTryAgain"] == "transient"
    assert issubclass(MailNotSetUp, TryAgain) and issubclass(MailTryAgain, TryAgain) and issubclass(MailNotAllowed, Refused)


def test_a_manifest_without_the_scope_gets_not_allowed_from_the_fake():
    h = harness(data=("tasks:read",))
    assert isinstance(run(h).error_object, MailNotAllowed)  # the scanner refuses first in real use; the fake answers like the server
    assert h.mail.sent == []


def test_daily_limit_pause_and_set_up():
    h = harness()
    h.mail.per_day = 2
    assert run(h).ok and run(h).ok
    e = run(h).error_object
    assert isinstance(e, MailLimitReached)
    h.mail.next_day()
    assert run(h).ok
    h.mail.paused = True
    assert isinstance(run(h).error_object, MailNotAllowed)
    h.mail.paused = False
    h.mail.set_up = False
    assert isinstance(run(h).error_object, MailNotSetUp)


def test_a_server_answer_that_is_not_json_is_try_again():
    class Api:
        def post(self, *a, **k):
            return httpx.Response(200, content=b"nope")

    with pytest.raises(TryAgain):
        maillib.Mail(Api()).send("s", "b")


def test_a_five_hundred_answer_is_try_again_and_the_text_is_cut():
    class Api:
        def post(self, *a, **k):
            return httpx.Response(500, json={"error": "x", "message": "m" * 5000})

    with pytest.raises(TryAgain):
        maillib.Mail(Api()).send("s", "b")


def test_the_words_of_an_error_are_cut_to_300_characters():
    class Api:
        def post(self, *a, **k):
            return httpx.Response(403, json={"error": "not_allowed", "message": "m" * 5000})

    with pytest.raises(MailNotAllowed) as e:
        maillib.Mail(Api()).send("s", "b")
    assert len(e.value.message) == 300
