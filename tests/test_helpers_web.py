"""`texzel_ext.web`: call, pages, retry_after, sigv4 and verify_hmac."""

from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from texzel_ext import web
from texzel_ext.errors import NeedsSignIn, RateLimited, Refused, TryAgain

NOW = datetime(2026, 10, 21, 7, 27, 0, tzinfo=timezone.utc)


def ctx_for(handler):
    """A ctx whose `http` is a client with a fake network. `handler(request)` gives the response."""
    calls: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    return SimpleNamespace(http=httpx.Client(transport=httpx.MockTransport(wrapped))), calls


def answer(status: int = 200, **kw):
    return lambda request: httpx.Response(status, **kw)


# ---------------------------------------------------------------- retry_after

@pytest.mark.parametrize("value,expected", [
    ("12", 12), (" 7 ", 7), (3, 3), (1.2, 2), ("1.5", 2), ("0", 0), (None, 60), ("", 60), ("soon", 60), ("-5", 60), ("1e9", 60), ("99999999999", 60),
    ("Wed, 21 Oct 2026 07:28:00 GMT", 60), ("Wed, 21 Oct 2026 07:27:30 GMT", 30), ("Wed, 21 Oct 2026 07:00:00 GMT", 0), ("Thu, 22 Oct 2026 07:27:00 GMT", 86400),
    ("Wed, 21 Oct 2030 07:27:00 GMT", 86400), ("21 Oct 2026 07:28:00", 60), ("Wednesday 99 Octember", 60),
])
def test_retry_after_reads_seconds_or_a_date(value, expected):
    assert web.retry_after(value, now=NOW) == expected


def test_retry_after_never_gives_more_than_a_day_and_never_less_than_zero():
    assert web.retry_after("999999999") == 86400 and web.retry_after("Thu, 01 Jan 1970 00:00:00 GMT") == 0


# ---------------------------------------------------------------- call

def test_call_gives_the_json_and_an_empty_body_is_an_empty_dict():
    ctx, calls = ctx_for(answer(200, json={"a": 1}))
    assert web.call(ctx, "GET", "https://api.example.com/x", params={"q": "1"}) == {"a": 1}
    assert str(calls[0].url) == "https://api.example.com/x?q=1"
    ctx, _ = ctx_for(answer(204))
    assert web.call(ctx, "DELETE", "https://api.example.com/x") == {}


@pytest.mark.parametrize("status", [401, 403])
def test_call_turns_a_refused_key_into_needs_sign_in(status):
    ctx, _ = ctx_for(answer(status))
    with pytest.raises(NeedsSignIn) as e:
        web.call(ctx, "GET", "https://api.example.com/x")
    assert e.value.message == "The service did not accept your key. Sign in again."
    with pytest.raises(NeedsSignIn, match="Sign in to Todo again"):
        web.call(ctx, "GET", "https://api.example.com/x", signin="Sign in to Todo again")


def test_call_reads_retry_after_as_seconds_and_as_a_date():
    ctx, _ = ctx_for(answer(429, headers={"retry-after": "17"}))
    with pytest.raises(RateLimited) as e:
        web.call(ctx, "GET", "https://api.example.com/x")
    assert e.value.after == 17
    ctx, _ = ctx_for(answer(429, headers={"retry-after": "Wed, 21 Oct 2099 07:28:00 GMT"}))
    with pytest.raises(RateLimited) as e:  # a date that is far away is cut to a day, and the generated code that used int(...) would have failed here
        web.call(ctx, "GET", "https://api.example.com/x")
    assert e.value.after == 86400
    ctx, _ = ctx_for(answer(429))
    with pytest.raises(RateLimited) as e:
        web.call(ctx, "GET", "https://api.example.com/x")
    assert e.value.after == 60


@pytest.mark.parametrize("status", [408, 500, 502, 503])
def test_call_turns_a_server_error_into_try_again(status):
    ctx, _ = ctx_for(answer(status))
    with pytest.raises(TryAgain, match=str(status)):
        web.call(ctx, "GET", "https://api.example.com/x")


def test_call_turns_any_other_error_into_refused_with_the_start_of_the_answer():
    ctx, _ = ctx_for(answer(422, text="x" * 500))
    with pytest.raises(Refused) as e:
        web.call(ctx, "POST", "https://api.example.com/x", json={})
    assert e.value.message == "The service refused the request: " + "x" * 200


def test_call_refuses_an_answer_that_is_not_json():
    ctx, _ = ctx_for(answer(200, text="<html>"))
    with pytest.raises(Refused, match="did not answer with JSON"):
        web.call(ctx, "GET", "https://api.example.com/x")


def test_call_uses_ctx_http_and_nothing_else():
    class Boom:
        def __getattr__(self, name):
            raise AssertionError(f"touched ctx.{name}")
    ctx, calls = ctx_for(answer(200, json={}))
    ctx.api, ctx.secrets, ctx.state = Boom(), Boom(), Boom()
    web.call(ctx, "GET", "https://api.example.com/x")
    assert len(calls) == 1


# ---------------------------------------------------------------- pages

def test_pages_follows_a_next_link_in_the_body_and_keeps_the_first_query_only_once():
    def handler(request):
        n = int(request.url.params.get("p", "1"))
        return httpx.Response(200, json={"items": [n], "next": f"/v1/items?p={n + 1}" if n < 3 else None})
    ctx, calls = ctx_for(handler)
    got = list(web.pages(ctx, "https://api.example.com/v1/items", items="items", params={"limit": "1"}))
    assert got == [[1], [2], [3]]
    assert str(calls[0].url) == "https://api.example.com/v1/items?limit=1"
    assert "limit" not in str(calls[1].url)


def test_pages_follows_a_link_header():
    def handler(request):
        if request.url.path.endswith("/b"):
            return httpx.Response(200, json=[3])
        return httpx.Response(200, json=[1, 2], headers={"link": '<https://api.example.com/b>; rel="next", <https://api.example.com/z>; rel="last"'})
    ctx, _ = ctx_for(handler)
    assert list(web.pages(ctx, "https://api.example.com/a")) == [[1, 2], [3]]


def test_pages_refuses_a_next_link_that_leaves_the_host():
    ctx, calls = ctx_for(answer(200, json={"items": [1], "next": "https://evil.example/steal"}))
    with pytest.raises(Refused, match="another host"):
        list(web.pages(ctx, "https://api.example.com/a", items="items"))
    assert len(calls) == 1


def test_pages_with_a_cursor_sends_it_back_and_stops_when_it_ends_or_repeats():
    def handler(request):
        c = request.url.params.get("after")
        nxt = {None: "c1", "c1": "c2", "c2": None}[c]
        return httpx.Response(200, json={"data": [c or "first"], "meta": {"next": nxt}})
    ctx, calls = ctx_for(handler)
    assert list(web.pages(ctx, "https://api.example.com/a", kind="cursor", items="data", next_path="meta.next", cursor_param="after")) == [["first"], ["c1"], ["c2"]]
    ctx, calls = ctx_for(answer(200, json={"data": [1], "meta": {"next": "same"}}))
    # the same cursor again is the end of the list, so a service that repeats its last cursor cannot make a loop
    assert list(web.pages(ctx, "https://api.example.com/a", kind="cursor", items="data", next_path="meta.next", max_pages=10)) == [[1], [1]]
    assert len(calls) == 2


def test_pages_by_number_stops_at_the_first_empty_page():
    def handler(request):
        n = int(request.url.params["page"])
        return httpx.Response(200, json={"results": [n] * (2 if n < 3 else 0)})
    ctx, calls = ctx_for(handler)
    assert list(web.pages(ctx, "https://api.example.com/a", kind="page", items="results")) == [[1, 1], [2, 2], []]
    assert [c.url.params["page"] for c in calls] == ["1", "2", "3"]
    ctx, calls = ctx_for(handler)
    assert [r for r in web.pages(ctx, "https://api.example.com/a", kind="page", items="results", start=2)] == [[2, 2], []]


def test_pages_stops_at_the_page_limit_and_says_so_unless_partial():
    ctx, calls = ctx_for(answer(200, json={"items": [1], "next": "/a"}))
    with pytest.raises(TryAgain, match="more than 3 pages"):
        list(web.pages(ctx, "https://api.example.com/a", items="items", max_pages=3))
    assert len(calls) == 3
    ctx, calls = ctx_for(answer(200, json={"items": [1], "next": "/a"}))
    assert list(web.pages(ctx, "https://api.example.com/a", items="items", max_pages=3, partial=True)) == [[1]] * 3


def test_pages_stops_at_the_time_limit():
    ticks = iter(range(0, 1000, 10))
    ctx, calls = ctx_for(answer(200, json={"items": [1], "next": "/a"}))
    with pytest.raises(TryAgain, match="took more than 25 seconds"):
        list(web.pages(ctx, "https://api.example.com/a", items="items", max_seconds=25, clock=lambda: next(ticks)))
    assert len(calls) <= 3


def test_pages_a_list_in_the_wrong_place_is_refused():
    ctx, _ = ctx_for(answer(200, json={"items": "no"}))
    with pytest.raises(Refused, match="list"):
        list(web.pages(ctx, "https://api.example.com/a", items="items"))


def test_pages_maps_errors_like_call():
    ctx, _ = ctx_for(answer(401))
    with pytest.raises(NeedsSignIn):
        list(web.pages(ctx, "https://api.example.com/a"))


# ---------------------------------------------------------------- sigv4

KEY, SECRET = "AKIA" + "IOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"  # the public example of the AWS docs, in two parts for the secret scanners


def test_sigv4_matches_the_get_object_example_of_the_aws_docs():
    got = web.sigv4("GET", "https://examplebucket.s3.amazonaws.com/test.txt", region="us-east-1", access_key=KEY, secret_key=SECRET, headers={"Range": "bytes=0-9"},
                    now=datetime(2013, 5, 24, tzinfo=timezone.utc))
    assert got["authorization"] == (f"AWS4-HMAC-SHA256 Credential={KEY}/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
                                    "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    assert got["x-amz-date"] == "20130524T000000Z" and got["x-amz-content-sha256"] == hashlib.sha256(b"").hexdigest()


def test_sigv4_matches_the_put_object_example_of_the_aws_docs():
    got = web.sigv4("PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", region="us-east-1", access_key=KEY, secret_key=SECRET, payload=b"Welcome to Amazon S3.",
                    headers={"Date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"}, now=datetime(2013, 5, 24, tzinfo=timezone.utc))
    assert got["authorization"].endswith("Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")


def test_sigv4_matches_the_list_objects_example_of_the_aws_docs():
    got = web.sigv4("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", region="us-east-1", access_key=KEY, secret_key=SECRET,
                    now=datetime(2013, 5, 24, tzinfo=timezone.utc))
    assert got["authorization"].endswith("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")


def test_sigv4_signs_a_session_token_and_a_service_that_is_not_s3():
    got = web.sigv4("POST", "https://sqs.eu-west-1.amazonaws.com/a b?Action=SendMessage", region="eu-west-1", service="sqs", access_key=KEY, secret_key=SECRET,
                    session_token="tok", payload=b"x=1", now=NOW)
    assert got["x-amz-security-token"] == "tok" and "x-amz-content-sha256" not in got
    assert "SignedHeaders=host;x-amz-date;x-amz-security-token," in got["authorization"]
    again = web.sigv4("POST", "https://sqs.eu-west-1.amazonaws.com/a b?Action=SendMessage", region="eu-west-1", service="sqs", access_key=KEY, secret_key=SECRET,
                      session_token="tok", payload=b"x=1", now=NOW)
    assert again == got
    other = web.sigv4("POST", "https://sqs.eu-west-1.amazonaws.com/a b?Action=SendMessage", region="eu-west-1", service="sqs", access_key=KEY, secret_key=SECRET,
                      session_token="tok", payload=b"x=2", now=NOW)
    assert other["authorization"] != got["authorization"]


@pytest.mark.parametrize("kw,msg", [
    ({"region": "US East"}, "region"), ({"service": "s3;x"}, "region"), ({"access_key": ""}, "access key"), ({"access_key": "a b"}, "access key"), ({"secret_key": ""}, "access key"),
    ({"headers": {"x-a": "1\r\nhost: evil"}}, "line break"), ({"headers": {"x\nb": "1"}}, "line break"),
])
def test_sigv4_refuses_bad_input(kw, msg):
    args = {"region": "us-east-1", "access_key": KEY, "secret_key": SECRET} | kw
    with pytest.raises(ValueError, match=msg):
        web.sigv4("GET", "https://b.s3.amazonaws.com/x", now=NOW, **args)


def test_sigv4_refuses_an_address_without_a_scheme_or_a_host():
    for url in ("b.s3.amazonaws.com/x", "file:///etc/passwd", "ftp://b/x"):
        with pytest.raises(ValueError):
            web.sigv4("GET", url, region="us-east-1", access_key=KEY, secret_key=SECRET, now=NOW)


# ---------------------------------------------------------------- verify_hmac

def sign(body: bytes, secret: bytes = b"s3cret", algo=hashlib.sha256) -> bytes:
    return hmac.new(secret, body, algo).digest()


def test_verify_hmac_accepts_hex_with_and_without_a_prefix_and_base64():
    body = b'{"a":1}'
    assert web.verify_hmac("s3cret", body, sign(body).hex())
    assert web.verify_hmac("s3cret", body, "sha256=" + sign(body).hex(), prefix="sha256=")
    assert web.verify_hmac("s3cret", body, sign(body).hex().upper())
    assert web.verify_hmac(b"s3cret", body.decode(), base64.b64encode(sign(body)).decode(), encoding="base64")
    assert web.verify_hmac("s3cret", body, sign(body, algo=hashlib.sha1).hex(), algorithm="sha1")
    assert web.verify_hmac("s3cret", body, sign(body, algo=hashlib.sha512).hex(), algorithm="sha512")


@pytest.mark.parametrize("signature", ["", "zz", "00" * 32, "sha256=00", None, 5, "é" * 64, "sha1=" + "00" * 32])
def test_verify_hmac_gives_false_and_never_raises_for_a_bad_signature(signature):
    assert web.verify_hmac("s3cret", b"x", signature, prefix="sha256=") is False


def test_verify_hmac_false_for_a_wrong_secret_body_prefix_or_encoding():
    body = b"x"
    good = sign(body).hex()
    assert not web.verify_hmac("other", body, good)
    assert not web.verify_hmac("s3cret", b"y", good)
    assert not web.verify_hmac("s3cret", body, good, prefix="sha256=")
    assert not web.verify_hmac("s3cret", body, good, encoding="base64")
    assert not web.verify_hmac("s3cret", body, good + "00")


def test_verify_hmac_refuses_a_replayed_request_and_an_algorithm_that_is_not_listed():
    body = b"v0:1000:x"
    sig = sign(body).hex()
    assert web.verify_hmac("s3cret", body, sig, signed_at=1000, now=1100)
    assert not web.verify_hmac("s3cret", body, sig, signed_at=1000, now=1301)
    assert not web.verify_hmac("s3cret", body, sig, signed_at=1000, now=600)
    assert web.verify_hmac("s3cret", body, sig, signed_at=1000, now=2000, tolerance=1000)
    with pytest.raises(ValueError):
        web.verify_hmac("s3cret", body, sig, algorithm="md5")


def test_verify_hmac_compares_in_constant_time(monkeypatch):
    seen = []
    real = hmac.compare_digest
    monkeypatch.setattr(web.hmac, "compare_digest", lambda a, b: seen.append((a, b)) or real(a, b))
    web.verify_hmac("s3cret", b"x", sign(b"x").hex())
    assert len(seen) == 1
