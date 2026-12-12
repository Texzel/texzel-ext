"""Browser sign in (`auth.type: oauth2`): the rules, the manifest checks, the fakes of Google, Notion and Slack, and the fake sign in of the test harness. No test reaches a real service."""

import copy
import json
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from texzel_ext import manifest as mf, oauthbrowser as ob, risk
from texzel_ext.oauthdevice import FlowError, Tokens
from texzel_ext.testing import FakeOAuthService, Harness

REDIRECT = "https://texzel.example.test/extensions/webtest/oauth/callback"
MAN = {
    "schema": 1, "id": "webtest", "name": "Web test", "version": "1.0.0", "summary": "Signs in in the browser.", "kind": "code", "texzel": ">=0.1",
    "author": {"name": "T"}, "licence": "Apache-2.0", "source": "https://example.test/x", "entry": "webtest:ext",
    "settings": {"client_id": {"type": "string", "title": "Client ID", "required": True}, "client_secret": {"type": "string", "title": "Client secret", "secret": True}},
    "auth": {"type": "oauth2", "authorize_url": "https://accounts.example.test/auth", "token_url": "https://oauth.example.test/token", "revoke_url": "https://oauth.example.test/revoke",
             "issuer": "https://oauth.example.test", "scopes": ["calendar", "tasks"], "authorize_params": {"access_type": "offline", "prompt": "consent"},
             "inject": {"hosts": ["api.example.test", "tasks.example.test"], "header": "Authorization", "format": "Bearer {secret}"}},
    "permissions": {"data": [], "network": ["oauth.example.test", "api.example.test", "tasks.example.test"], "oauth_device": True},
}


def errors(m):
    return {p.code for p in mf.validate(m) if p.level == "error"}


def make(**auth):
    m = copy.deepcopy(MAN)
    m["auth"].update(auth)
    return m


# ---------- the manifest ----------
def test_the_manifest_passes_and_is_moderate():
    assert errors(MAN) == set()
    assert risk.level(MAN) == "moderate"


def test_wrong_setups_get_their_own_code_and_a_plain_line():
    no_perm = copy.deepcopy(MAN)
    del no_perm["permissions"]["oauth_device"]
    assert "oauth_permission" in errors(no_perm)
    no_client = copy.deepcopy(MAN)
    del no_client["settings"]["client_id"]
    assert "oauth_client" in errors(no_client)
    plain_secret = copy.deepcopy(MAN)
    plain_secret["settings"]["client_secret"]["secret"] = False
    assert "oauth_secret" in errors(plain_secret)
    basic_no_secret = copy.deepcopy(MAN)
    del basic_no_secret["settings"]["client_secret"]
    basic_no_secret["auth"]["client_auth"] = "basic"
    assert "oauth_secret" in errors(basic_no_secret)
    off_net = copy.deepcopy(MAN)
    off_net["permissions"]["network"] = ["api.example.test", "tasks.example.test"]
    assert "oauth_host" in errors(off_net)  # the token address must be in the permission screen
    assert "oauth_host" in errors(make(revoke_url="https://elsewhere.example.test/revoke"))
    assert "oauth_host" in errors(make(token_url="https://user" + "@oauth.example.test/token"))
    assert "oauth_host" in errors(make(authorize_url="https://user" + "@accounts.example.test/auth"))
    http_url = make(token_url="http://oauth.example.test/token")
    assert "schema" in errors(http_url)  # authorize_url and token_url must be https


def test_inject_may_name_up_to_five_hosts_and_each_must_be_in_network():
    m = copy.deepcopy(MAN)
    m["auth"]["inject"]["hosts"] = ["h1.example.test", "h2.example.test", "h3.example.test", "h4.example.test", "h5.example.test", "h6.example.test"]
    assert "schema" in errors(m)  # at most 5
    m["auth"]["inject"]["hosts"] = ["h1.example.test", "h2.example.test", "h3.example.test", "h4.example.test", "h5.example.test"]
    m["permissions"]["network"] += m["auth"]["inject"]["hosts"]
    assert errors(m) == set()
    m["permissions"]["network"].remove("h5.example.test")
    assert "inject_host" in errors(m)
    both = copy.deepcopy(MAN)
    both["auth"]["inject"]["host"] = "api.example.test"
    assert "schema" in errors(both)  # host or hosts, not both
    typed = copy.deepcopy(MAN)
    typed["settings"]["server"] = {"type": "string", "format": "url", "title": "Server"}
    typed["permissions"]["network"].append("{settings.server}")
    typed["auth"]["inject"]["hosts"] = ["{settings.server}"]
    assert "oauth_inject" in errors(typed)  # a host that the owner types never gets a browser token


def test_reserved_names_in_authorize_params_are_refused_and_a_short_list_is_allowed():
    for name in ("redirect_uri", "state", "client_id", "scope", "response_type", "code_challenge", "code_challenge_method", "client_secret", "response_mode"):
        assert "oauth_param" in errors(make(authorize_params={name: "x"})), name
    assert "oauth_param" in errors(make(authorize_params={"anything_else": "x"}))
    assert "oauth_param" in errors(make(authorize_params={"prompt": "a\nb"}))
    assert errors(make(authorize_params={"access_type": "offline", "prompt": "consent", "owner": "user"})) == set()
    with pytest.raises(FlowError):
        ob.authorize_address(make(authorize_params={"state": "x"})["auth"], {}, "c", REDIRECT, "s", "ch")  # also the builder refuses


# ---------- the authorization address and the forms ----------
def test_the_address_has_pkce_s256_state_and_the_extra_fields():
    verifier, challenge = ob.pkce()
    assert len(verifier) >= 43 and challenge == ob.challenge_of(verifier) and "=" not in challenge
    state = ob.new_state()
    addr = ob.authorize_address(MAN["auth"], {}, "app-1", REDIRECT, state, challenge)
    u = urlsplit(addr)
    q = dict(parse_qsl(u.query))
    assert (u.scheme, u.hostname, u.path) == ("https", "accounts.example.test", "/auth")
    assert q["response_type"] == "code" and q["code_challenge_method"] == "S256" and q["code_challenge"] == challenge and q["state"] == state
    assert q["redirect_uri"] == REDIRECT and q["scope"] == "calendar tasks" and q["access_type"] == "offline" and q["prompt"] == "consent"
    assert "code_verifier" not in addr and verifier not in addr
    assert ob.new_state() != ob.new_state() and ob.pkce()[0] != ob.pkce()[0]
    assert ob.authorize_address({**MAN["auth"], "scope_separator": "comma"}, {}, "a", REDIRECT, state, challenge).count("calendar%2Ctasks") == 1


def test_the_secret_is_a_form_field_or_basic_sign_in():
    fields, headers = ob.client_auth({}, "id", "sec")
    assert fields == {"client_id": "id", "client_secret": "sec"} and headers == {}
    fields, headers = ob.client_auth({}, "id", "")
    assert fields == {"client_id": "id"}  # a public client sends no secret
    fields, headers = ob.client_auth({"client_auth": "basic"}, "id", "sec")
    assert fields == {} and headers["Authorization"].startswith("Basic ")
    form, _ = ob.code_form({}, "id", "sec", "CODE", REDIRECT, "VERIFIER")
    assert form["grant_type"] == "authorization_code" and form["code_verifier"] == "VERIFIER" and form["redirect_uri"] == REDIRECT


# ---------- what came back ----------
def test_the_state_is_checked_first_and_every_wrong_one_is_refused():
    ok = ob.check_callback({"state": "S", "code": "C", "iss": "https://oauth.example.test"}, "S", "https://oauth.example.test")
    assert ok == "C"
    for params, kind in (({"code": "C"}, "state"), ({"state": "", "code": "C"}, "state"), ({"state": "other", "code": "C"}, "state"), ({"state": "S", "code": "C", "iss": "https://evil.test"}, "issuer"),
                         ({"state": "S", "code": "C"}, "issuer"), ({"state": "S", "iss": "https://oauth.example.test"}, "refused"), ({"state": "S", "iss": "https://oauth.example.test", "code": "x" * 3000}, "refused"), ({"state": "S", "iss": "https://oauth.example.test", "code": "a b"}, "refused")):
        with pytest.raises(FlowError) as e:
            ob.check_callback(params, "S", "https://oauth.example.test")
        assert e.value.kind == kind, params
    with pytest.raises(FlowError) as e:
        ob.check_callback({"state": "other", "error": "access_denied"}, "S")  # an error with a wrong state is not trusted
    assert e.value.kind == "state"
    with pytest.raises(FlowError) as e:
        ob.check_callback({"state": "S", "error": "access_denied"}, "S")
    assert e.value.kind == "denied" and "said no" in e.value.message
    with pytest.raises(FlowError) as e:
        ob.check_callback({"state": "S", "code": "C"}, "")  # a pending sign in that has no state matches nothing
    assert e.value.kind == "state"
    assert ob.check_callback({"state": "S", "code": "C", "iss": "whatever"}, "S") == "C"  # no issuer in the manifest: no check


def test_a_pasted_address_must_be_the_redirect_address_and_cannot_repeat_a_field():
    got = ob.parse_address(REDIRECT + "?code=C&state=S&iss=x", REDIRECT)
    assert got == {"code": "C", "state": "S", "iss": "x"}
    assert ob.parse_address("code=C&state=S", REDIRECT)["code"] == "C"
    assert ob.parse_address("?code=C&state=S", REDIRECT)["state"] == "S"
    for bad in ("", " ", "https://evil.test/extensions/webtest/oauth/callback?code=C&state=S", REDIRECT.replace("webtest", "other") + "?code=C&state=S", REDIRECT + "?code=C&code=D&state=S",
                "x" * 5000, "http://texzel.example.test/extensions/webtest/oauth/callback?code=C"):
        with pytest.raises(FlowError):
            ob.parse_address(bad, REDIRECT)


# ---------- hostile answers ----------
def js(body, status=200, ctype="application/json"):
    return status, (body if isinstance(body, bytes) else json.dumps(body).encode()), ctype


def code_answer(*a, **kw):
    status, content, ctype = a[0]
    return ob.parse_code_answer(status, content, ctype, client_id="c", token_url="https://oauth.example.test/token", at=1000.0, **kw)


def test_the_answer_to_the_code_is_checked_and_a_hostile_one_is_refused_in_plain_words():
    good = code_answer(js({"access_token": "a" * 20, "refresh_token": "r" * 20, "expires_in": 3600, "token_type": "Bearer", "scope": "x"}))
    assert good.expires_at == 4600.0 and good.token_url == "https://oauth.example.test/token" and good.since == 1000.0 and good.client_id == "c"
    never = code_answer(js({"access_token": "a" * 20, "token_type": "bearer", "workspace_name": "Home notes"}))
    assert never.expires_at == 0.0 and not never.due(at=10**12) and never.account == "Home notes" and never.refresh_token == ""
    slack = code_answer(js({"ok": True, "access_token": "xoxb-" + "1234567890", "token_type": "bot", "team": {"name": "Team"}}))
    assert slack.account == "Team"
    assert code_answer(js({"access_token": "a" * 20, "expires_in": 10**30})).expires_at == 1000.0 + ob.MAX_LIFE_S  # an absurd life is cut
    for hostile in (js(b"x" * 200_000), js(b"<html>hi</html>", ctype="text/html"), js(b"not json"), js([1]), js({"token_type": "bearer"}), js({"access_token": ""}), js({"access_token": 5}),
                    js({"access_token": "a" * 20, "expires_in": -5}), js({"access_token": "a" * 20, "expires_in": 0}), js({"access_token": "a" * 20, "expires_in": "soon"}),
                    js({"access_token": "a" * 20, "expires_in": True}), js({"access_token": "a" * 20, "expires_in": float("inf")}) if False else js({"access_token": "a" * 20, "expires_in": 1e999}),
                    js({"access_token": "line\r\nX-Evil: 1"}), js({"access_token": "with space"}), js({"access_token": "a" * 9000}), js({"access_token": "a" * 20, "token_type": "mac"}),
                    js({"access_token": "a" * 20, "refresh_token": {"x": 1}}), js({}, status=302), js({"error": "invalid_grant"}, status=400), js({"ok": False, "error": "invalid_code"})):
        with pytest.raises(FlowError) as e:
            code_answer(hostile)
        assert e.value.kind in ("refused", "invalid"), hostile
        assert "a" * 20 not in e.value.message
    with pytest.raises(FlowError) as e:
        code_answer(js({}, status=503))
    assert e.value.kind == "unreachable"


def test_a_renewal_keeps_the_old_tokens_when_the_answer_is_bad_and_ends_the_sign_in_only_when_the_service_refuses():
    old = Tokens("old-access-token", "old-refresh-token", 1000.0, "c", "s", token_url="https://oauth.example.test/token", since=5.0, account="A")

    def renew(a):
        return ob.parse_refresh_answer(a[0], a[1], a[2], old, at=2000.0)

    new = renew(js({"access_token": "new-access-token", "expires_in": 100}))
    assert new.access_token == "new-access-token" and new.refresh_token == "old-refresh-token" and new.expires_at == 2100.0 and new.since == 5.0 and new.account == "A"
    assert renew(js({"access_token": "n" * 12, "refresh_token": "rotated-token"})).refresh_token == "rotated-token"
    for refused in (js({"error": "invalid_grant"}, 400), js({"ok": False, "error": "token_revoked"}), js({"ok": False, "error": "invalid_refresh_token"}), js(b"<html>", 401, "text/html"), js({}, 401)):
        with pytest.raises(FlowError) as e:
            renew(refused)
        assert e.value.kind == "refused", refused
    for bad in (js({}, 503), js({}, 429), js(b"x" * 200_000), js(b"<html>", 200, "text/html"), js(b"nope"), js({"token_type": "bearer"}), js({"access_token": "n" * 12, "expires_in": -1}),
                js({"access_token": "bad\r\ntoken"}), js({"ok": False, "error": "ratelimited"})):
        with pytest.raises(FlowError) as e:
            renew(bad)
        assert e.value.kind == "unreachable", bad


def test_redact_removes_a_secret_from_text():
    assert ob.redact("Bearer secret-token-1234 sent", "secret-token-1234") == "Bearer [removed] sent"
    assert ob.redact("short", "sh") == "short"


# ---------- the fakes, end to end through the rules ----------
def exchange(fake, auth, client_id, secret, redirect_url, verifier, redirect_uri=REDIRECT):
    code = ob.check_callback(dict(parse_qsl(urlsplit(redirect_url).query)), dict(parse_qsl(urlsplit(redirect_url).query))["state"], auth.get("issuer", ""))
    form, headers = ob.code_form(auth, client_id, secret, code, redirect_uri, verifier)
    r = httpx.Client(transport=fake.transport()).post(auth["token_url"], data=form, headers=headers)
    return ob.parse_code_answer(r.status_code, r.content, r.headers.get("content-type", ""), client_id=client_id, token_url=auth["token_url"], at=1000.0)


def sign_in(fake, auth, secret):
    verifier, challenge = ob.pkce()
    state = ob.new_state()
    addr = ob.authorize_address(auth, {}, fake.client_id, REDIRECT, state, challenge)
    return exchange(fake, auth, fake.client_id, secret, fake.authorize(addr), verifier), state


def test_google_gives_a_refresh_token_only_with_offline_and_consent():
    auth = {**MAN["auth"], "token_url": "https://oauth.example.test/token"}
    fake = FakeOAuthService("google", client_id="app-1", client_secret="s3cret", issuer="https://oauth.example.test")
    t, _ = sign_in(fake, auth, "s3cret")
    assert t.refresh_token and t.expires_at == 4600.0
    fake2 = FakeOAuthService("google", client_id="app-1", client_secret="s3cret", issuer="https://oauth.example.test")
    plain = {**auth, "authorize_params": {}}
    t2, _ = sign_in(fake2, plain, "s3cret")
    assert t2.refresh_token == ""  # without access_type=offline and prompt=consent there is no way to renew
    form, headers = ob.refresh_form(auth, "app-1", "s3cret", t.refresh_token)
    r = httpx.Client(transport=fake.transport()).post(auth["token_url"], data=form, headers=headers)
    new = ob.parse_refresh_answer(r.status_code, r.content, r.headers["content-type"], t, at=5000.0)
    assert new.access_token != t.access_token and new.refresh_token == t.refresh_token
    fake.refused = True
    r = httpx.Client(transport=fake.transport()).post(auth["token_url"], data=form, headers=headers)
    with pytest.raises(FlowError) as e:
        ob.parse_refresh_answer(r.status_code, r.content, r.headers["content-type"], t)
    assert e.value.kind == "refused"


def test_notion_uses_basic_sign_in_and_the_token_never_ends():
    auth = {**MAN["auth"], "client_auth": "basic", "authorize_params": {"owner": "user"}, "issuer": ""}
    fake = FakeOAuthService("notion", client_id="n-1", client_secret="n-secret")
    t, _ = sign_in(fake, auth, "n-secret")
    assert t.expires_at == 0.0 and not t.due(at=10**11) and t.account == "Home notes"
    path, form, headers = fake.calls[0]
    assert "client_secret" not in form and "client_id" not in form and headers["authorization"].startswith("Basic ")
    assert fake.last_authorize["owner"] == "user"
    with pytest.raises(FlowError):
        sign_in(FakeOAuthService("notion", client_id="n-1", client_secret="n-secret"), auth, "wrong-secret")


def test_slack_answers_in_its_own_shape_and_a_refusal_is_a_200():
    auth = {**MAN["auth"], "scope_separator": "comma", "issuer": "", "authorize_params": {"user_scope": "search:read"}}
    fake = FakeOAuthService("slack", client_id="s-1", client_secret="s-secret")
    t, _ = sign_in(fake, auth, "s-secret")
    assert t.access_token.startswith("access-") and t.account == "Home team" and t.refresh_token == ""
    assert fake.last_authorize["scope"] == "calendar,tasks"
    with pytest.raises(FlowError) as e:
        sign_in(FakeOAuthService("slack", client_id="s-1", client_secret="s-secret"), auth, "nope")
    assert e.value.kind == "refused"


def test_pkce_is_enforced_by_the_fake_so_a_missing_or_wrong_verifier_fails():
    auth = {**MAN["auth"], "issuer": ""}
    fake = FakeOAuthService("google", client_id="app-1", client_secret="s")
    verifier, challenge = ob.pkce()
    addr = ob.authorize_address(auth, {}, "app-1", REDIRECT, "STATE", challenge)
    back = dict(parse_qsl(urlsplit(fake.authorize(addr)).query))
    for form in ({"grant_type": "authorization_code", "code": back["code"], "redirect_uri": REDIRECT, "client_id": "app-1", "client_secret": "s"},  # no verifier
                 {"grant_type": "authorization_code", "code": back["code"], "redirect_uri": REDIRECT, "client_id": "app-1", "client_secret": "s", "code_verifier": "wrong" * 10}):
        r = httpx.Client(transport=fake.transport()).post(auth["token_url"], data=form)
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    with pytest.raises(ValueError):
        fake.authorize(addr.replace("&code_challenge=", "&x="))  # a request with no challenge is refused by the service
    plain = addr.replace("code_challenge_method=S256", "code_challenge_method=plain")
    with pytest.raises(ValueError):
        fake.authorize(plain)


# ---------- the test harness ----------
def test_the_harness_fakes_a_sign_in_for_the_listed_hosts_only_and_only_over_https(tmp_path):
    (tmp_path / "texzel-extension.yaml").write_text(json.dumps(MAN))

    class Ext:
        pass

    h = Harness(Ext(), manifest=MAN).fake_sign_in("tok-for-test")
    h.http.get("https://api.example.test/a").respond(200, json={})
    h.http.get("https://oauth.example.test/b").respond(200, json={})
    h.http.get("http://api.example.test/c").respond(200, json={})
    ctx = h._ctx()
    for url in ("https://api.example.test/a", "https://oauth.example.test/b", "http://api.example.test/c"):
        try:
            ctx.http.get(url)
        except Exception:  # noqa: BLE001 - the harness may refuse plain http; only the headers matter here
            pass
    seen = {c.url: c.headers.get("authorization") for c in h.http.calls}
    assert seen["https://api.example.test/a"] == "Bearer tok-for-test"
    assert seen["https://oauth.example.test/b"] is None  # a host that is not in auth.inject
    assert seen.get("http://api.example.test/c") is None  # over plain http no token is added


def test_a_refresh_token_with_no_access_token_yet_is_due_and_a_token_with_no_expiry_is_not():
    from texzel_ext.oauthdevice import Tokens
    assert Tokens("", "rt-moved", 0, "app-1", "").due(at=1000.0)
    assert not Tokens("access", "", 0, "app-1", "").due(at=1e12)
