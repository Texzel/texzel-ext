"""Incoming webhooks in the SDK: the manifest rules, the check of each method and profile, the handshakes, the size, the time, replays, the headers, the scanner, the harness and the
protocol. The senders are fakes that sign with a test secret. No service is called."""

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone

import pytest

from texzel_ext import Webhook, manifest as mf, risk, scan as scanlib
from texzel_ext import webhooks as wh
from texzel_ext.ext import Extension
from texzel_ext.protocol import dispatch, make_ctx_factory
from texzel_ext.testing import FakeSender, Harness

UTC = timezone.utc
NOW = datetime(2026, 11, 27, 9, 0, tzinfo=UTC).timestamp()
SECRET = "test-secret-1"
SETTINGS = {"signing_key": {"type": "string", "title": "Signing key", "secret": True, "required": True}}


def man(**hooks):
    return {"schema": 1, "id": "io.github.alice.booker", "name": "Booker", "version": "1.0.0", "summary": "Takes bookings.", "kind": "code", "texzel": ">=0.2",
            "author": {"name": "Alice"}, "entry": "main:ext", "permissions": {"data": []}, "settings": dict(SETTINGS), "webhooks": hooks}


def hook(verify=None, **extra):
    return {"title": "New booking", "verify": verify or {"type": "hmac_sha256", "header": "X-Signature", "secret": "signing_key"}, **extra}


def codes(manifest):
    return sorted((p.code, p.path) for p in mf.validate(manifest) if p.level == "error")


def send(spec, body=b'{"a":1}', **kw):
    s = FakeSender(spec, SECRET).sign(body, at=kw.pop("at", NOW), **kw)
    return s


def check(spec, signed, secret=SECRET, now=NOW, method="POST", headers=None):
    return wh.check(spec, secret, method=method, headers={**{k.lower(): v for k, v in signed.headers.items()}, **(headers or {})}, body=signed.body, query=signed.query, now=now)


SPECS = {
    "hmac": hook(),
    "hmac_b64": hook({"type": "hmac_sha256", "header": "X-Sig", "secret": "signing_key", "encoding": "base64", "prefix": "v1="}),
    "hmac_time": hook({"type": "hmac_sha256", "header": "X-Sig", "secret": "signing_key", "timestamp_header": "X-Time", "tolerance": 60}),
    "token": hook({"type": "token", "header": "X-Token", "secret": "signing_key"}),
    "slack": hook({"type": "slack", "secret": "signing_key"}),
    "github": hook({"type": "github", "secret": "signing_key"}),
    "stripe": hook({"type": "stripe", "secret": "signing_key"}),
    "graph": hook({"type": "microsoft_graph", "secret": "signing_key"}),
}


# ---------------------------------------------------------------- the manifest
@pytest.mark.parametrize("name", sorted(SPECS))
def test_every_check_in_the_list_is_a_valid_manifest(name):
    assert codes(man(booking=SPECS[name])) == []


def test_a_webhook_with_no_check_is_refused():
    for bad in ({"title": "New booking"}, {"title": "x", "verify": {}}, {"title": "x", "verify": {"type": "none", "secret": "signing_key"}}, {"title": "x", "verify": {"type": "code", "secret": "signing_key"}}):
        m = man(booking=bad)
        assert any(c in ("webhook_verify", "schema") or c.startswith("schema") for c, _ in codes(m)) or codes(m), bad
        assert codes(m)


def test_the_secret_must_be_a_sealed_string_setting():
    assert ("webhook_secret", "/webhooks/booking/verify/secret") in codes({**man(booking=hook({"type": "slack", "secret": "nope"}))})
    m = man(booking=hook({"type": "slack", "secret": "plain"}))
    m["settings"]["plain"] = {"type": "string", "title": "Plain"}
    assert ("webhook_secret", "/webhooks/booking/verify/secret") in codes(m)


def test_at_most_five_webhooks():
    five = {f"h{i}": hook() for i in range(5)}
    assert codes(man(**five)) == []
    assert ("webhook_count", "/webhooks") in codes(man(**five, h5=hook()))


def test_a_check_needs_its_own_fields_and_no_others():
    assert ("webhook_field", "/webhooks/booking/verify/header") in codes(man(booking=hook({"type": "token", "secret": "signing_key"})))
    assert ("webhook_field", "/webhooks/booking/verify/header") in codes(man(booking=hook({"type": "hmac_sha256", "secret": "signing_key"})))
    assert ("webhook_field", "/webhooks/booking/verify/header") in codes(man(booking=hook({"type": "slack", "secret": "signing_key", "header": "X-A"})))
    assert ("webhook_field", "/webhooks/booking/verify/prefix") in codes(man(booking=hook({"type": "github", "secret": "signing_key", "prefix": "x="})))
    assert ("webhook_field", "/webhooks/booking/verify/tolerance") in codes(man(booking=hook({"type": "hmac_sha256", "header": "X-S", "secret": "signing_key", "tolerance": 60})))
    assert ("webhook_field", "/webhooks/booking/delivery_id_header") in codes(man(booking=hook({"type": "github", "secret": "signing_key"}, delivery_id_header="X-Id")))


def test_the_tolerance_has_limits():
    for bad in (29, 901, 0, -5, True, 1.5):
        m = man(booking=hook({"type": "stripe", "secret": "signing_key", "tolerance": bad}))
        assert codes(m), bad
    assert codes(man(booking=hook({"type": "stripe", "secret": "signing_key", "tolerance": 900}))) == []


def test_header_names_are_plain_and_the_forbidden_ones_never_pass():
    assert ("webhook_header", "/webhooks/booking/verify/header") in [c for c in codes(man(booking=hook({"type": "token", "header": "X Bad", "secret": "signing_key"})))] or codes(man(booking=hook({"type": "token", "header": "X Bad", "secret": "signing_key"})))
    for bad in ("Authorization", "Cookie", "X-Signature", "X-Api-Key", "X-Hub-Signature-256", "Set-Cookie", "X-Auth-Token", "Proxy-Authorization", "X-Secret"):
        assert ("webhook_header", "/webhooks/booking/headers") in codes(man(booking=hook(headers=[bad]))), bad
    assert codes(man(booking=hook(headers=["X-Event", "X-Region"]))) == []
    assert codes(man(booking=hook(headers=[f"X-H{i}" for i in range(9)])))
    assert ("webhook_header", "/webhooks/booking/headers") in codes(man(booking=hook(headers=["X-Signature"])))  # the header of the check itself


def test_a_webhook_is_for_a_code_extension_only():
    m = man(booking=hook())
    for kind, extra in (("no-code", {"contents": {"templates": []}}), ("remote", {"url": "https://x.example.com"})):
        k = {**m, "kind": kind, **extra}
        k.pop("entry")
        assert any("webhooks" in p.path for p in mf.validate(k) if p.level == "error"), kind


def test_a_token_check_without_a_delivery_id_is_a_warning_not_an_error():
    ws = [p for p in mf.validate(man(booking=SPECS["token"])) if p.level == "warning" and p.code == "webhook_replay"]
    assert ws and not codes(man(booking=SPECS["token"]))
    assert not [p for p in mf.validate(man(booking=hook({"type": "token", "header": "X-T", "secret": "signing_key"}, delivery_id_header="X-Id"))) if p.code == "webhook_replay"]


def test_the_permission_is_moderate_and_a_new_or_changed_webhook_asks_again():
    plain = {k: v for k, v in man().items() if k != "webhooks"}
    with_hook = man(booking=hook())
    assert risk.level(plain) == "safe" and risk.level(with_hook) == "moderate"
    assert risk.grows(plain, with_hook)  # a new webhook
    assert risk.grows(man(booking=hook()), man(booking=hook(), other=hook()))  # a second one
    assert risk.grows(man(booking=hook()), man(booking=SPECS["token"]))  # the check changed
    assert not risk.grows(man(booking=hook(), other=hook()), man(booking=hook()))  # one removed
    assert not risk.grows(man(booking=hook()), man(booking=hook(title="Renamed")))  # only the title
    assert risk.permission_list(with_hook)["webhooks"] == {"booking": "hmac_sha256"}


# ---------------------------------------------------------------- the check, each method
@pytest.mark.parametrize("name", sorted(SPECS))
def test_a_right_message_passes_and_a_wrong_one_does_not(name):
    spec = SPECS[name]
    ok = check(spec, send(spec))
    assert ok.ok and ok.signed and ok.delivery_id and (ok.keys or name in ("token", "graph"))  # a token has nothing to remember without a delivery id (the manifest warns), and graph has no replay key
    assert not check(spec, send(spec, wrong=True)).ok
    assert not check(spec, send(spec), secret="another-secret").ok
    assert not check(spec, send(spec), secret="").ok


@pytest.mark.parametrize("name", sorted(set(SPECS) - {"token"}))  # a token is not a signature of the body
def test_a_changed_body_fails(name):
    spec = SPECS[name]
    s = send(spec)
    if name == "graph":
        s.body = json.dumps({"value": [{"a": 2, "clientState": "wrong"}]}).encode()
    else:
        s.body = s.body.replace(b'"a":1', b'"a":2')
    assert not check(spec, s).ok


def test_only_the_methods_and_content_types_of_the_list_pass():
    spec = SPECS["hmac"]
    s = send(spec)
    for m in ("GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        assert check(spec, s, method=m).reason == "method"
    for ct in ("", "image/png", "multipart/form-data", "text/html", "application/octet-stream", "application/x-shockwave-flash"):
        assert check(spec, s, headers={"content-type": ct}).reason == "content_type", ct
    for ct in ("application/json", "application/json; charset=utf-8", "APPLICATION/JSON", "application/x-www-form-urlencoded", "text/plain", "application/vnd.api+json", "text/xml"):
        r = check(spec, send(spec, content_type=ct))
        assert r.ok, ct


def test_a_wrong_signature_in_every_form_is_refused():
    spec = SPECS["hmac"]
    good = send(spec)
    sig = good.headers["x-signature"]
    for bad in ("", "zz", sig[:-1], sig + "0", sig.upper() + "x", "0" * 64, "sha256=" + sig, sig[:32], " ", "\x00" * 64, sig[::-1]):
        assert not check(spec, good, headers={"x-signature": bad}).ok, bad
    assert not check(spec, good, headers={"x-signature": ""}).ok
    s2 = send(spec)
    s2.headers.pop("x-signature")
    assert not check(spec, s2).ok


def test_base64_prefix_and_hex_uppercase():
    spec = SPECS["hmac_b64"]
    good = send(spec)
    assert good.headers["x-sig"].startswith("v1=") and check(spec, good).ok
    assert not check(spec, good, headers={"x-sig": good.headers["x-sig"][3:]}).ok  # no prefix
    hexspec = SPECS["hmac"]
    h = send(hexspec)
    assert check(hexspec, h, headers={"x-signature": h.headers["x-signature"].upper()}).ok  # hex has no case


def test_the_timestamp_is_part_of_the_signature_and_has_a_tolerance():
    spec = SPECS["hmac_time"]
    s = send(spec, at=NOW)
    assert check(spec, s).ok
    assert check(spec, s, now=NOW + 60).ok and check(spec, s, now=NOW - 60).ok
    assert check(spec, s, now=NOW + 61).reason == "timestamp" and check(spec, s, now=NOW - 61).reason == "timestamp"
    changed = check(spec, s, headers={"x-time": str(int(NOW) + 1)})
    assert not changed.ok  # a new time on an old signature
    old = send(spec, at=NOW - 3600)
    assert check(spec, old).reason == "timestamp"
    for bad in ("", "abc", "-5", "1e9", "0", "99999999999999999999", "1700000000.5", " "):
        assert not check(spec, s, headers={"x-time": bad}).ok, bad
    ms = send(spec, at=NOW)
    ms.headers["x-time"] = str(int(NOW * 1000))
    assert not check(spec, ms).ok  # the signature was made over the seconds text


def test_the_token_compare_does_not_care_about_length_or_case():
    spec = SPECS["token"]
    s = send(spec)
    assert check(spec, s).ok
    for bad in ("", SECRET[:-1], SECRET + "x", SECRET.upper(), SECRET + "\x00", "x" * 5000):
        assert not check(spec, s, headers={"x-token": bad}).ok, bad


def test_the_compare_is_constant_time():
    import inspect
    src = inspect.getsource(wh)
    assert "compare_digest" in src and src.count("== secret") == 0 and "== got" not in src
    assert wh.same("a", "a") and not wh.same("a", "b") and not wh.same("a", "") and not wh.same("", "a")


def test_a_message_over_the_pass_limit_is_refused_not_cut_but_only_a_signed_one_is_counted():
    spec = SPECS["hmac"]
    big = send(spec, body=b"x" * (wh.PASS_LIMIT + 1))
    r = check(spec, big)
    assert not r.ok and r.reason == "too_big" and r.signed  # the sender holds the secret: the owner may see this
    assert check(spec, send(spec, body=b"x" * wh.PASS_LIMIT)).ok
    unsigned = send(spec, body=b"x" * (wh.PASS_LIMIT + 1), wrong=True)
    r = check(spec, unsigned)
    assert not r.ok and not r.signed and r.reason == "signature"
    over = check(spec, send(spec, body=b"x" * (wh.READ_LIMIT + 1)))
    assert not over.ok and not over.signed and over.reason == "too_big"


def test_the_replay_keys_cover_the_signature_and_the_delivery_id():
    spec = hook({"type": "hmac_sha256", "header": "X-Sig", "secret": "signing_key"}, delivery_id_header="X-Delivery-Id")
    a = check(spec, send(spec, delivery_id="d-1"))
    b = check(spec, send(spec, delivery_id="d-1"))
    c = check(spec, send(spec, delivery_id="d-2"))
    assert a.delivery_id == "d-1" and set(a.keys) & set(b.keys) == set(a.keys)  # the same message: the same keys
    assert "id:d-1" in a.keys and "id:d-2" in c.keys
    assert set(a.keys) & set(c.keys) == set(a.keys) - {"id:d-1"}  # the same signature under a new id still shares the signature key
    for bad in ("x" * 200, "a b", "a\nb", "<s>", ""):
        assert check(spec, send(spec, delivery_id="ok"), headers={"x-delivery-id": bad}).delivery_id != bad


def test_github_gives_its_delivery_id_and_stripe_takes_any_listed_signature():
    gh = send(SPECS["github"], delivery_id="72d3162e-cc78-11e3-81ab-4c9367dc0958")
    r = check(SPECS["github"], gh)
    assert r.delivery_id == "72d3162e-cc78-11e3-81ab-4c9367dc0958" and "id:72d3162e-cc78-11e3-81ab-4c9367dc0958" in r.keys
    st = SPECS["stripe"]
    s = send(st)
    t, v1 = s.headers["stripe-signature"].split(",")
    two = f"{t},v1={'0' * 64},{v1}"  # an old secret first, the right one after (a rotated secret)
    assert check(st, s, headers={"stripe-signature": two}).ok
    assert not check(st, s, headers={"stripe-signature": f"{t},v1={'0' * 64}"}).ok
    assert not check(st, s, headers={"stripe-signature": f"{t},{t},{v1}"}).ok  # two times
    assert not check(st, s, headers={"stripe-signature": ",".join([t] + [v1] * 6)}).ok  # too many signatures
    assert check(st, s, now=NOW + 301).reason == "timestamp"


def test_graph_checks_every_client_state():
    g = SPECS["graph"]
    ok = FakeSender(g, SECRET).sign({"value": [{"x": 1}, {"x": 2}]}, at=NOW)
    assert check(g, ok).ok
    mixed = json.dumps({"value": [{"clientState": SECRET}, {"clientState": "other"}]}).encode()
    assert not wh.check(g, SECRET, method="POST", headers={"content-type": "application/json"}, body=mixed, now=NOW).ok
    for body in (b"{}", b'{"value": []}', b'{"value": [1]}', b'{"value": [{"clientState": 5}]}', b"not json", b"[]", b'{"value": [{}]}'):
        assert not wh.check(g, SECRET, method="POST", headers={"content-type": "application/json"}, body=body, now=NOW).ok, body
    assert not wh.check(g, SECRET, method="POST", headers={"content-type": "application/json"}, body=b"[" * 100000, now=NOW).ok  # a deep body does not crash


# ---------------------------------------------------------------- the handshakes
def test_slack_answers_the_challenge_only_when_signed_and_clean():
    s = SPECS["slack"]
    fs = FakeSender(s, SECRET, NOW)
    ch = fs.challenge("abc123XYZ")
    r = check(s, ch)
    assert r.ok and r.reply == "abc123XYZ" and r.signed and not r.keys
    assert not check(s, FakeSender(s, "wrong", NOW).challenge("abc")).ok  # a challenge that is not signed with our secret
    for bad in ("<script>alert(1)</script>", "a b", "x" * 129, "", "a\nb", "a&b", "a'b", "é", "../x", 5, None, ["a"]):
        r = check(s, fs.sign({"type": "url_verification", "challenge": bad}, at=NOW))
        assert not r.ok and r.reply is None and r.reason == "handshake", repr(bad)


def test_only_a_profile_that_asks_for_a_handshake_gets_one():
    body = {"type": "url_verification", "challenge": "abc"}
    for name in ("hmac", "github", "stripe", "token", "hmac_time", "hmac_b64"):
        spec = SPECS[name]
        r = check(spec, send(spec, body=body))
        assert r.ok and r.reply is None, name  # it is a normal message
    for name in ("hmac", "token", "github", "slack", "stripe"):
        spec = SPECS[name]
        r = wh.check(spec, SECRET, method="POST", headers={"content-type": "text/plain"}, body=b"", query={"validationToken": "abc"}, now=NOW)
        assert r.reply is None, name  # a Graph token is no handshake anywhere else


def test_graph_validation_echoes_a_clean_token_with_no_body_and_no_signature():
    g = SPECS["graph"]
    tok = "Validation: Testing client application reachability for subscription Request-Id: 8f3a1c2e-0000-4000-8000-000000000001"
    r = check(g, FakeSender(g, SECRET).validation(tok))
    assert r.ok and r.reply == tok
    for bad in ("<html>", "a" * 513, "", "x&y", 'a"b', "a\nb", "<script>", "`x`", "a%00b", "é"):
        r = wh.check(g, SECRET, method="POST", headers={"content-type": "text/plain"}, body=b"", query={"validationToken": bad}, now=NOW)
        assert not r.ok and r.reply is None, repr(bad)
    r = wh.check(g, SECRET, method="POST", headers={"content-type": "text/plain"}, body=b"x", query={"validationToken": "abc"}, now=NOW)
    assert not r.ok  # a body with the token is not a handshake
    r = wh.check(g, SECRET, method="GET", headers={}, body=b"", query={"validationToken": "abc"}, now=NOW)
    assert not r.ok
    assert not wh.check(g, "", method="POST", headers={}, body=b"", query={"validationToken": "abc"}, now=NOW).ok  # no secret set: even the handshake is refused


def test_fake_senders_refuse_what_their_method_cannot_do():
    with pytest.raises(wh.SenderError):
        FakeSender(SPECS["hmac"], SECRET).challenge()
    with pytest.raises(wh.SenderError):
        FakeSender(SPECS["slack"], SECRET).validation()
    with pytest.raises(wh.SenderError):
        FakeSender({"title": "x"}, SECRET)


# ---------------------------------------------------------------- headers
def test_the_headers_that_pass_are_few_and_never_secret():
    spec = hook({"type": "hmac_sha256", "header": "X-Signature", "secret": "signing_key", "timestamp_header": "X-Time"}, headers=["X-Event"], delivery_id_header="X-Id")
    sent = {"content-type": "application/json", "user-agent": "bot/1", "authorization": "Bearer abc", "cookie": "s=1", "x-signature": "abc", "x-time": "1", "x-event": "booked",
            "x-id": "7", "x-forwarded-for": "1.2.3.4", "x-other": "no", "set-cookie": "x", "x-api-key": "k", "proxy-authorization": "p"}
    out = wh.pass_headers(spec, sent)
    assert out == {"content-type": "application/json", "user-agent": "bot/1", "x-time": "1", "x-event": "booked", "x-id": "7"}
    assert not {"authorization", "cookie", "x-signature", "set-cookie", "x-api-key", "proxy-authorization"} & set(out)
    long = wh.pass_headers(spec, {"user-agent": "a" * 1000 + "\x00\r\nX: y"})
    assert len(long["user-agent"]) <= 256 and "\n" not in long["user-agent"] and "\x00" not in long["user-agent"]


def test_a_secret_header_name_in_the_manifest_cannot_make_it_pass():
    spec = {"verify": {"type": "token", "header": "X-Token", "secret": "s"}, "headers": ["Authorization", "X-Secret", "X-Token"]}
    assert wh.pass_headers(spec, {"authorization": "a", "x-secret": "b", "x-token": "c", "content-type": "text/plain"}) == {"content-type": "text/plain"}


# ---------------------------------------------------------------- the object
def test_the_webhook_reads_as_bytes_text_and_json():
    h = Webhook("booking", b'{"n": 1}', "application/json", {}, datetime.now(UTC), "d1")
    assert h.body == b'{"n": 1}' and h.text == '{"n": 1}' and h.json() == {"n": 1}
    for bad in (b"nope", b"\xff\xfe", b"[" * 100000):
        with pytest.raises(ValueError):
            Webhook("b", bad, "application/json", {}, datetime.now(UTC), "d").json()
    assert Webhook("b", b"\xff", "text/plain", {}, datetime.now(UTC), "d").text == "�"
    assert Webhook.from_dict(h.to_dict()) == h
    assert Webhook.from_dict({"name": "x", "body": "!!not base64!!"}).body == b""


# ---------------------------------------------------------------- the scanner and the harness
CODE = "\n".join(["from texzel_ext import Extension", "ext = Extension()", "", "", '@' + 'ext.webhook("booking")', "def booking(ctx, hook):", "    pass", ""])


def scan_of(code, manifest):
    return scanlib.scan({"code/main.py": code.encode()}, manifest)


def test_the_scanner_reports_webhooks_and_a_matching_manifest_passes():
    r = scan_of(CODE, man(booking=hook()))
    assert r.webhooks == ["booking"] and r.ok and r.to_dict()["webhooks"] == ["booking"]
    assert r.derived == "moderate"


def test_a_declared_webhook_without_a_handler_is_an_error():
    r = scan_of("from texzel_ext import Extension\next = Extension()\n", man(booking=hook()))
    assert not r.ok and [p.code for p in r.problems() if p.level == "error"] == ["scan_webhook_missing"]


def test_a_handler_without_a_declaration_is_an_error():
    r = scan_of(CODE, man())
    assert not r.ok and [u.name for u in r.undeclared] == ["booking"] and "webhooks" in r.problems()[0].fix


def make_ext(seen=None):
    ext = Extension()

    @ext.webhook("booking")
    def booking(ctx, hook):
        (seen if seen is not None else []).append(hook)
        ctx.state.set("n", ctx.state.get("n", 0) + 1)
    return ext


def harness(spec_name="hmac", seen=None, ext=None):
    return Harness(ext or make_ext(seen), manifest=man(booking=SPECS[spec_name]), secrets={"signing_key": SECRET})


def test_the_harness_sends_a_right_and_a_wrong_signature():
    seen = []
    h = harness(seen=seen)
    ok = h.webhook("booking", {"room": 4})
    assert ok.ok and ok.handled and ok.status == 200 and seen[0].json() == {"room": 4} and seen[0].content_type == "application/json" and h.state["n"] == 1
    bad = h.webhook("booking", {"room": 5}, signature="wrong")
    assert not bad.accepted and not bad.handled and bad.status == 404 and bad.reason == "signature" and len(seen) == 1 and h.state["n"] == 1
    none = h.webhook("booking", {"room": 6}, signature="none")
    assert none.status == 404 and not none.handled and len(seen) == 1


@pytest.mark.parametrize("name", sorted(SPECS))
def test_the_harness_works_for_each_profile(name):
    seen = []
    h = harness(name, seen)
    assert h.webhook("booking", {"value": [{"n": 1}]} if name == "graph" else {"n": 1}).handled
    assert h.webhook("booking", {"n": 2}, signature="wrong").status == 404
    assert h.webhook("booking", {"n": 3}, signature="none").status == 404
    assert len(seen) == 1


def test_a_second_copy_of_the_same_signed_message_is_taken_once():
    seen = []
    h = harness(seen=seen)
    s = h.fake_sender("booking").sign({"room": 1}, at=NOW)
    first, second = h.webhook("booking", message=s), h.webhook("booking", message=s)
    assert first.handled and second.status == 200 and second.duplicate and not second.handled and len(seen) == 1


def test_an_old_message_and_a_wrong_method_and_a_big_one_are_refused():
    seen = []
    h = harness("hmac_time", seen)
    assert h.webhook("booking", {"a": 1}, at="2026-11-27T08:00:00+00:00").reason == "timestamp"
    assert h.webhook("booking", {"a": 1}, method="GET").reason == "method"
    assert h.webhook("booking", b"x" * (wh.PASS_LIMIT + 1)).reason == "too_big"
    assert h.webhook("booking", {"a": 1}, content_type="image/png").reason == "content_type"
    assert h.webhook("booking", {"a": 1}).handled and len(seen) == 1


def test_the_handler_gets_a_short_list_of_headers_and_the_delivery_id():
    seen = []
    h = Harness(make_ext(seen), manifest=man(booking=hook(delivery_id_header="X-Delivery-Id", headers=["X-Event"])), secrets={"signing_key": SECRET})
    assert h.webhook("booking", {"a": 1}, delivery_id="d-9", headers={"X-Event": "booked", "Authorization": "Bearer z", "Cookie": "a=1", "X-Other": "q"}).handled
    got = seen[0]
    assert got.delivery_id == "d-9" and got.headers["x-event"] == "booked" and got.headers["x-delivery-id"] == "d-9"
    assert not {"authorization", "cookie", "x-other", "x-signature"} & set(got.headers)
    assert got.received_at == datetime(2026, 11, 27, 9, 0, tzinfo=UTC)


def test_the_harness_handshakes_store_nothing():
    seen = []
    h = harness("slack", seen)
    r = h.webhook("booking", message=h.fake_sender("booking").challenge("xyz"))
    assert r.reply == "xyz" and r.status == 200 and not r.handled and seen == []
    g = harness("graph", seen)
    r = g.webhook("booking", message=g.fake_sender("booking").validation("Validation: ok"))
    assert r.reply == "Validation: ok" and not r.handled and seen == []


def test_a_failing_handler_is_an_outcome_and_the_state_is_not_kept():
    ext = Extension()

    @ext.webhook("booking")
    def booking(ctx, hook):
        ctx.state.set("n", 1)
        raise RuntimeError("boom")
    h = harness(ext=ext)
    r = h.webhook("booking", {"a": 1})
    assert not r.ok and r.error == "try_again" and r.handled and h.state == {}


def test_the_harness_asks_for_the_secret_and_the_name():
    with pytest.raises(ValueError):
        Harness(make_ext(), manifest=man(booking=hook())).webhook("booking", {})
    with pytest.raises(KeyError):
        harness().webhook("nope", {})


# ---------------------------------------------------------------- the protocol
def test_the_protocol_calls_the_handler_with_the_object(tmp_path):
    seen = []
    ext = make_ext(seen)
    make = make_ctx_factory({"id": "io.example.x", "version": "1.0.0"}, tmp_path / "state.json")
    body = {"webhook": Webhook("booking", b'{"a":1}', "application/json", {"x-event": "e"}, datetime(2026, 12, 12, tzinfo=UTC), "d1").to_dict()}
    r = dispatch(ext, {"id": "x"}, "/webhooks/booking", body, make)
    assert r.status == 200 and r.body == {} and seen[0].json() == {"a": 1} and seen[0].delivery_id == "d1" and seen[0].headers == {"x-event": "e"}
    assert dispatch(ext, {"id": "x"}, "/webhooks/none", body, make).status == 404
    assert dispatch(ext, {"id": "x"}, "/webhooks/booking", {}, make).status == 200  # a call with no object still runs, with an empty one


def test_the_hmac_helper_in_the_tests_matches_the_library():
    body = b'{"a":1}'
    want = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert send(SPECS["hmac"], body).headers["x-signature"] == want
    b64 = base64.b64encode(bytes.fromhex(want)).decode()
    assert send(SPECS["hmac_b64"], body).headers["x-sig"] == "v1=" + b64
