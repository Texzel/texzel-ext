"""The owner's limits have no top, and 0 means no limit (the AI model, email and files). The harness fakes follow the same rule, and the names of the old tops are gone."""

from __future__ import annotations

import pytest

from texzel_ext import Extension, manifest as mf, risk
from texzel_ext import ai as ailib
from texzel_ext import files as fileslib
from texzel_ext import limits as limitslib
from texzel_ext import mail as maillib
from texzel_ext.errors import AiLimitReached, FileFull, FileLimitReached, MailLimitReached
from texzel_ext.testing import Harness


def manifest(**perms):
    data = perms.pop("data", ["tasks:read", "mail:send", "files:offer"])
    return {"schema": 1, "id": "io.github.test.limits", "name": "Limits", "version": "1.0.0", "summary": "x", "kind": "code", "texzel": ">=0.2", "author": {"name": "T", "url": "https://github.com/t"},
            "licence": "Apache-2.0", "source": "https://github.com/t/limits", "entry": "limits:ext", "events": {"task.confirmed": 1}, "permissions": {"data": data, **perms}}


def harness(**perms):
    ext = Extension()
    seen: dict = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        try:
            seen["out"] = seen["call"](ctx)
        except Exception as e:  # the test reads the typed error
            seen["exc"] = e
            raise

    h = Harness(ext, manifest=manifest(**perms))
    h.seen = seen
    return h


def run(h, call):
    h.seen.clear()
    h.seen["call"] = call
    return h.fire("task.confirmed")


# ---- the old tops are gone, and the names that say what is left are there
def test_the_names_of_the_old_tops_are_gone():
    assert not hasattr(maillib, "MAX_PER_DAY")
    for name in ("KEEP_MAX_DAYS", "KEEP_MIN_DAYS", "FILES_PER_DAY", "SPACE_BYTES"):
        assert not hasattr(fileslib, name), name
    for name in ("MAX_REQUESTS", "MAX_TOKENS"):
        assert not hasattr(ailib, name), name
    assert ailib.MAX_ASKED_REQUESTS == 500 and ailib.MAX_ASKED_TOKENS == 1_000_000
    assert fileslib.DEFAULT_FILES_PER_DAY == 20 and fileslib.DEFAULT_SPACE_BYTES == 200 * 1024 * 1024 and fileslib.KEEP_DEFAULT_DAYS == 30
    assert maillib.DEFAULT_PER_DAY == 10 and ailib.DEFAULT_REQUESTS == 20 and ailib.DEFAULT_TOKENS == 40_000


# ---- what a number may be
def test_a_limit_is_a_whole_number_from_0_to_what_json_holds():
    assert limitslib.LIMIT_MAX == 2**53 - 1
    for good in (0, 1, 500, 2**31, 2**53 - 1):
        assert limitslib.check_limit(good, "Mails a day") == good
    for bad in (-1, 2**53, 10**400, 1.5, 3.0, "5", "", None, True, False, [1], {"a": 1}):
        with pytest.raises(ValueError) as e:
            limitslib.check_limit(bad, "Mails a day")
        text = str(e.value)
        assert "Mails a day" in text and "0 means no limit" in text and "Pause" in text, text
        assert "—" not in text and " - " not in text


def test_the_empty_field_is_never_zero():
    with pytest.raises(ValueError) as e:
        limitslib.check_limit("", "Requests a day")
    assert "empty" in str(e.value).lower() or "number" in str(e.value).lower()


# ---- what a manifest asks for keeps its top, and never reaches 0
def test_a_manifest_asks_for_one_to_500_and_never_for_zero():
    assert not [p for p in mf.validate(manifest(ai=True, ai_requests_per_day=500)) if p.level == "error"]
    for n in (0, 501, -1, True, 1.5, "20"):
        assert any(p.code == "schema" for p in mf.validate(manifest(ai=True, ai_requests_per_day=n))), n
    assert risk.ai_requests(manifest(ai=True, ai_requests_per_day=500)) == 500
    assert risk.ai_requests(manifest(ai=True, ai_requests_per_day=10**9)) == 500  # a value that slipped past the schema is cut, never passed on
    assert risk.ai_requests(manifest(ai=True, ai_requests_per_day=0)) == ailib.DEFAULT_REQUESTS
    assert risk.ai_requests(manifest(ai=True, ai_requests_per_day=-5)) == ailib.DEFAULT_REQUESTS
    assert risk.ai_requests(manifest(ai=True, ai_requests_per_day=True)) == ailib.DEFAULT_REQUESTS
    assert ailib.default_tokens(500) == 1_000_000 and ailib.default_tokens(1) == 40_000


# ---- the AI model
def test_the_fake_model_with_no_limit_counts_and_goes_on():
    h = harness(ai=True)
    h.ai.answer("ok")
    h.ai.requests_per_day = 0
    h.ai.tokens_per_day = 0
    for _ in range(ailib.DEFAULT_REQUESTS + 5):
        assert run(h, lambda ctx: ctx.ai.ask("hello", max_tokens=4000)).ok
    assert h.ai.used_requests == ailib.DEFAULT_REQUESTS + 5 and h.ai.used_tokens > ailib.DEFAULT_TOKENS


def test_the_fake_model_stops_at_a_limit_and_a_number_after_zero_holds():
    h = harness(ai=True)
    h.ai.answer("ok")
    h.ai.requests_per_day = 0
    for _ in range(3):
        assert run(h, lambda ctx: ctx.ai.ask("hi")).ok
    h.ai.requests_per_day = 3  # from no limit back to a number: 3 are used already
    run(h, lambda ctx: ctx.ai.ask("hi"))
    assert type(h.seen.get("exc")) is AiLimitReached
    h.ai.tokens_per_day = 1
    h.ai.requests_per_day = 0
    h.seen.clear()
    run(h, lambda ctx: ctx.ai.ask("hi"))
    assert type(h.seen.get("exc")) is AiLimitReached  # only the requests were freed


# ---- email
def test_the_fake_mail_with_no_limit_counts_and_goes_on():
    h = harness()
    h.mail.per_day = 0
    for _ in range(maillib.DEFAULT_PER_DAY + 5):
        assert run(h, lambda ctx: ctx.mail.send("s", "t")).ok
    assert len(h.mail.sent) == maillib.DEFAULT_PER_DAY + 5
    h.mail.per_day = 3  # a number again: 15 were sent today, so the next call is over it
    run(h, lambda ctx: ctx.mail.send("s", "t"))
    assert type(h.seen.get("exc")) is MailLimitReached
    h.mail.next_day()
    assert run(h, lambda ctx: ctx.mail.send("s", "t")).ok


# ---- files
def test_the_fake_files_with_no_limit_count_and_go_on():
    h = harness()
    h.files.files_per_day = 0
    h.files.space_bytes = 0
    for i in range(fileslib.DEFAULT_FILES_PER_DAY + 5):
        assert run(h, lambda ctx, i=i: ctx.files.offer(f"n{i}.txt", "x" * 50)).ok
    assert len(h.files.offered) == fileslib.DEFAULT_FILES_PER_DAY + 5
    h.files.files_per_day = 2
    run(h, lambda ctx: ctx.files.offer("z.txt", "x"))
    assert type(h.seen.get("exc")) is FileLimitReached
    h.files.files_per_day = 0
    h.files.space_bytes = 10
    h.seen.clear()
    run(h, lambda ctx: ctx.files.offer("y.txt", "x"))
    assert type(h.seen.get("exc")) is FileFull


def test_days_to_keep_zero_gives_a_file_with_no_end():
    h = harness()
    assert h.files.keep_days == fileslib.KEEP_DEFAULT_DAYS
    run(h, lambda ctx: ctx.files.offer("a.txt", "x"))
    assert isinstance(h.seen["out"].expires_at, str) and h.seen["out"].expires_at
    h.files.keep_days = 0
    run(h, lambda ctx: ctx.files.offer("b.txt", "x"))
    assert h.seen["out"].expires_at is None
    h.files.keep_days = 10**6  # no top: a very long time is still a date
    run(h, lambda ctx: ctx.files.offer("c.txt", "x"))
    assert isinstance(h.seen["out"].expires_at, str)


def test_offered_expires_at_may_be_empty():
    assert fileslib.Offered("i", "n", "text/plain", 1, None).expires_at is None
