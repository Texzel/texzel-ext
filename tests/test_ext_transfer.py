"""`ctx.transfer`: the request check that the server shares, the scope and the route table, the scanner, the risk rule for a host, and the fake route of the harness."""

from __future__ import annotations

import pytest

from texzel_ext import Extension, manifest as mf, risk, routes, scan as scanlib
from texzel_ext import transfer as lib
from texzel_ext.errors import (Refused, TransferBadRequest, TransferBusy, TransferLimitReached, TransferNotAllowed)
from texzel_ext.testing import Harness

HOST = "dav.example.com"
URL = f"https://{HOST}/backup/r1.ogg"


def manifest(data=("audio:read",), network=(HOST,), **perms):
    return {"schema": 1, "id": "io.github.test.backup", "name": "Backup", "version": "1.0.0", "summary": "x", "kind": "code", "texzel": ">=0.2", "author": {"name": "T", "url": "https://github.com/t"},
            "licence": "Apache-2.0", "source": "https://github.com/t/backup", "entry": "backup:ext", "events": {"task.confirmed": 1},
            "permissions": {"data": list(data), **({"network": list(network)} if network else {}), **perms}}


def harness(**kw):
    ext = Extension()
    seen: dict = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        try:
            seen["result"] = ctx.transfer(seen["rec"], seen["request"], **seen.get("kw", {}))
        except Exception as e:
            seen["exc"] = e
            raise

    h = Harness(ext, manifest=manifest(**kw))
    h.seen = seen
    return h


def go(h, request=None, rec="r1", **kw):
    h.seen.clear()
    h.seen.update(rec=rec, request=request if request is not None else {"method": "PUT", "url": URL}, kw=kw)
    return h.fire("task.confirmed")


# ---------------------------------------------------------------- the request check (the server runs the same code)
GOOD = {"method": "PUT", "url": URL}


def refused(request) -> str:
    with pytest.raises(TransferBadRequest) as e:
        lib.check_request(request)
    return e.value.message


def test_a_plain_request_is_cleaned_and_keeps_its_parts():
    got = lib.check_request({"method": "put", "url": "HTTPS://Dav.Example.COM:8443/a b".replace(" ", "%20") + "?x=1#frag", "headers": {"Content-Type": "audio/ogg"}})
    assert got["method"] == "PUT" and got["host"] == HOST and got["port"] == 8443 and got["url"] == f"https://{HOST}:8443/a%20b?x=1" and got["headers"] == {"Content-Type": "audio/ogg"}
    assert got["body"] == {"kind": "raw"} and got["range"] is None


@pytest.mark.parametrize("method", ["GET", "DELETE", "PATCH", "CONNECT", "", None, 5, "PUT\r\nX: y", "P UT"])
def test_only_put_and_post_pass(method):
    refused({"method": method, "url": URL})


@pytest.mark.parametrize("url", [
    f"https://user@{HOST}/x", f"https://user:pass@{HOST}/x", f"https://{HOST}@example.com/x", f"https://evil.test\\@{HOST}/x", f"https://{HOST}:443@example.com/x",  # user info
    "https://exаmple.com/x", "https://dav.exаmple.com/x",  # a Cyrillic letter in the host
    "ftp://dav.example.com/x", "file:///etc/passwd", "//dav.example.com/x", "dav.example.com/x", "javascript:alert(1)", "https:///x", "https://",
    "https://dav example.com/x", "https://dav.example.com/a b", "https://dav.example.com/\x00", "https://dav.example.com/\r\nHost: evil.test", "https://dav.example.com/‮",
    "https://dav.example.com./x", "https://dav..example.com/x", "https://-dav.example.com/x", "https://dav_x.example.com/x", "https://dav.example.com:0/x", "https://dav.example.com:99999/x",
    "https://dav.example.com:abc/x", "https://127.1/x", "https://0x7f.1/x", "https://2130706433/x", "https://0177.0.0.1/x", "https://dav.example.com%2eevil.test/x", "https://dav.example.com/{x}",
    "https://" + "a" * 64 + ".example.com/x", "https://dav.example.com/" + "a" * 2100,
])
def test_a_bad_address_is_refused(url):
    refused({"method": "PUT", "url": url})


@pytest.mark.parametrize("url", ["https://[::1]/x", "https://10.0.5.20/x", "http://10.0.5.20:9000/x", "https://xn--e1afmkfd.xn--p1ai/x", "https://a.b.c.example.com/x?sig=a%2Bb&x=1"])
def test_a_good_address_passes(url):
    assert lib.check_request({"method": "PUT", "url": url})["url"].startswith(url.split("://")[0])


def test_the_look_alike_host_is_another_host():
    """The check does not decide who is approved: it keeps the host exactly, so the owner's list (compared as text) never matches a look alike."""
    a = lib.check_request({"method": "PUT", "url": "https://dav.examp1e.com/x"})["host"]
    b = lib.check_request({"method": "PUT", "url": "https://dav.example.com.evil.test/x"})["host"]
    assert a != HOST and b != HOST and b.endswith(".evil.test")


@pytest.mark.parametrize("name", ["Host", "host", "HOST", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "TE", "Trailer", "Upgrade", "Expect", "Proxy-Authorization",
                                  "Proxy-Connection", "Proxy-Anything", "Texzel-Upstream", "Forwarded", "X-Forwarded-For", "X-Real-IP", "Content-Range", "Sec-Fetch-Mode"])
def test_a_forbidden_header_is_refused_in_any_case(name):
    refused({"method": "PUT", "url": URL, "headers": {name: "x"}})


@pytest.mark.parametrize("headers", [
    {"X-A": "ok\r\nX-B: injected"}, {"X-A": "ok\nX-B: injected"}, {"X-A": "ok\x00"}, {"X-A\r\nX-B": "v"}, {"X A": "v"}, {"X-A:": "v"}, {"": "v"}, {"X-A": 5}, {"X-A": None}, {5: "v"},
    {"X-A": "é"}, {"X-A": "a" * 1025}, {"x-a": "1", "X-A": "2"}, {f"X-{i}": "v" for i in range(17)}, ["X-A", "v"], "X-A: v",
])
def test_header_injection_and_bad_headers_are_refused(headers):
    refused({"method": "PUT", "url": URL, "headers": headers})


def test_the_headers_that_a_backup_needs_pass():
    got = lib.check_request({"method": "PUT", "url": URL, "headers": {"Content-Type": "audio/ogg", "x-amz-meta-recording": "r1", "Authorization": "Basic abc", "Content-Encoding": "identity"}})
    assert set(got["headers"]) == {"Content-Type", "x-amz-meta-recording", "Authorization", "Content-Encoding"}


def test_a_multipart_body_has_its_own_content_type_and_a_closed_set_of_keys():
    ok = lib.check_request({"method": "POST", "url": URL, "body": {"kind": "multipart", "field": "file", "filename": "a.ogg", "content_type": "audio/ogg", "fields": {"key": "backup/a.ogg"}}})
    assert ok["body"]["fields"] == {"key": "backup/a.ogg"}
    refused({"method": "POST", "url": URL, "headers": {"Content-Type": "multipart/form-data"}, "body": {"kind": "multipart"}})
    for bad in ({"kind": "multipart", "filename": 'a"b.ogg'}, {"kind": "multipart", "filename": "../a.ogg"}, {"kind": "multipart", "filename": "a\r\n.ogg"}, {"kind": "multipart", "field": 'f"'},
                {"kind": "multipart", "content_type": "audio/ogg\r\nX: y"}, {"kind": "multipart", "content_type": "nonsense"}, {"kind": "multipart", "fields": {"file": "x"}},
                {"kind": "multipart", "fields": {"k": "a\r\nb"}}, {"kind": "multipart", "fields": {"k\r\n": "a"}}, {"kind": "multipart", "fields": {f"k{i}": "v" for i in range(17)}},
                {"kind": "multipart", "other": 1}, {"kind": "zip"}, {"kind": "raw", "x": 1}, "multipart", 5):
        refused({"method": "POST", "url": URL, "body": bad})


@pytest.mark.parametrize("rng", [{"start": -1}, {"start": 5, "end": 5}, {"start": 5, "end": 4}, {"start": True}, {"start": 1.5}, {"start": "1"}, {"end": 0}, {"start": 0, "end": 1 << 60}, {"x": 1}, 5, "0-5"])
def test_a_bad_range_is_refused(rng):
    refused({"method": "PUT", "url": URL, "range": rng})


def test_a_range_passes_with_or_without_an_end():
    assert lib.check_request({"method": "PUT", "url": URL, "range": {"start": 0, "end": 5242880}})["range"] == {"start": 0, "end": 5242880}
    assert lib.check_request({"method": "PUT", "url": URL, "range": {"start": 10}})["range"] == {"start": 10, "end": None}


@pytest.mark.parametrize("request_", [{"method": "PUT", "url": URL, "body_text": "x"}, {"method": "PUT", "url": URL, "data": b"x"}, {"method": "PUT", "url": URL, "files": {}}, [], "PUT", None, 5])
def test_a_request_with_a_key_that_is_not_in_the_list_is_refused(request_):
    refused(request_)


def test_a_request_object_gives_the_same_form_as_a_dict():
    r = lib.TransferRequest("POST", URL, headers={"X-A": "1"}, multipart={"field": "file", "filename": "a.ogg"}, start=0, end=100)
    assert lib.check_request(r) == lib.check_request(r.to_dict())
    assert r.to_dict()["body"]["kind"] == "multipart" and r.to_dict()["range"] == {"start": 0, "end": 100}


# ---------------------------------------------------------------- the manifest, the scope, the scanner and the risk table
def test_transfer_needs_audio_read_and_a_host_and_shows_the_audio_out_line():
    m = manifest()
    assert not [p for p in mf.validate(m) if p.level == "error"]
    assert risk.level(m) == "moderate" and risk.table()["audio:read"] == "moderate"
    assert [l.id for l in risk.combinations(m)] == ["audio_out"]
    assert routes.scope_for("POST", "/api/v1/ext-transfer/start") == "audio:read" and routes.scope_for("GET", "/api/v1/ext-transfer/audio/r1") == "audio:read"
    assert routes.scope_for("POST", "/api/v1/ext-transfer/" + "a" * 32 + "/cancel") == "audio:read"
    assert routes.scope_for("DELETE", "/api/v1/ext-transfer/x") is None


CODE = "def on_task(ctx, event):\n    ctx.transfer(event.recording_id, {'method': 'PUT', 'url': 'https://dav.example.com/x'})\n"


def scan_with(code: str, man: dict):
    files = {"code/backup/__init__.py": ("from texzel_ext import Extension\next = Extension()\n@" "ext.on('task.confirmed')\n" + code).encode()}
    return scanlib.scan(files, man)


def test_the_scanner_reads_ctx_transfer_as_audio_read():
    res = scan_with(CODE, manifest())
    assert res.ok and "audio:read" in res.scopes
    missing = scan_with(CODE, manifest(data=("recordings:read",)))
    assert not missing.ok and [u.name for u in missing.undeclared] == ["audio:read"]


def test_a_direct_call_to_the_route_is_the_same_scope():
    code = "def on_task(ctx, event):\n    ctx.api.post('/api/v1/ext-transfer/start', json={})\n"
    assert "audio:read" in scan_with(code, manifest()).scopes
    assert not scan_with(code, manifest(data=("recordings:read",))).ok


def test_the_scanner_says_when_the_manifest_names_no_host():
    res = scan_with(CODE, manifest(network=()))
    assert "scan_transfer_no_host" in {p.code for p in res.problems()}
    assert "scan_transfer_no_host" not in {p.code for p in scan_with(CODE, manifest()).problems()}
    assert "scan_transfer_no_host" not in {p.code for p in scan_with(CODE, manifest(network=(), network_any=True)).problems()}


def test_a_host_gets_audio_only_when_the_author_named_it_for_audio():
    m = manifest(network=({"host": "dav.example.com", "sends": ["audio:read"], "why": "Backup"}, {"host": "api.example.com", "sends": ["tasks:read"], "why": "Tasks"}), data=("audio:read", "tasks:read"))
    assert risk.may_send(m, "dav.example.com", "audio:read")
    assert not risk.may_send(m, "api.example.com", "audio:read")
    assert not risk.may_send(m, "other.example.com", "audio:read")
    assert risk.may_send(manifest(), "dav.example.com", "audio:read")  # a plain host name can get anything that the extension reads
    assert risk.may_send(manifest(network=(), network_any=True), "anything.example.org", "audio:read")
    typed = manifest(network=({"host": "{settings.server}", "sends": ["audio:read"]},))
    assert risk.may_send(typed, "nas.home.lan", "audio:read", {"nas.home.lan"}) and not risk.may_send(typed, "nas.home.lan", "audio:read", set())


# ---------------------------------------------------------------- the fake route of the harness
def test_a_transfer_goes_through_the_fake_and_the_result_is_ok():
    h = harness()
    h.transfer.audio["r1"] = 7_000_000
    h.transfer.answer = (201, "created", {"ETag": '"abc"', "Set-Cookie": "x=1"})
    assert go(h, {"method": "PUT", "url": URL, "headers": {"Content-Type": "audio/ogg"}}).ok
    t = h.seen["result"]
    assert t.ok and t.status == 201 and t.answer == "created" and t.bytes_sent == t.bytes_total == 7_000_000 and t.host == HOST and t.state == "done"
    assert t.headers == {"ETag": '"abc"'} or t.headers == {"etag": '"abc"'}  # only the allowed answer headers come back
    s = h.transfer.last
    assert (s.recording_id, s.method, s.host, s.path, s.bytes) == ("r1", "PUT", HOST, "/backup/r1.ogg", 7_000_000) and s.headers == {"Content-Type": "audio/ogg"}


def test_a_range_sends_only_that_part_and_the_total_comes_from_info():
    h = harness()
    h.transfer.audio["r1"] = 12_000_000
    go(h, {"method": "PUT", "url": URL + "?partNumber=2", "range": {"start": 5_000_000, "end": 10_000_000}})
    assert h.seen["result"].bytes_total == 5_000_000 and h.transfer.last.range == {"start": 5_000_000, "end": 10_000_000} and h.transfer.last.path.endswith("?partNumber=2")
    go(h, {"method": "PUT", "url": URL, "range": {"start": 10_000_000}})
    assert h.seen["result"].bytes_total == 2_000_000
    assert not go(h, {"method": "PUT", "url": URL, "range": {"start": 12_000_000}}).ok and isinstance(h.seen["exc"], TransferBadRequest)
    assert not go(h, {"method": "PUT", "url": URL, "range": {"start": 0, "end": 12_000_001}}).ok


def test_info_gives_the_size():
    ext = Extension()
    out = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        out["info"] = ctx.transfer.info("r1")

    h = Harness(ext, manifest=manifest())
    h.transfer.audio["r1"] = 321
    h.fire("task.confirmed")
    assert (out["info"].size, out["info"].content_type, out["info"].recording_id) == (321, "audio/ogg", "r1")


def test_a_host_that_the_manifest_does_not_name_is_refused():
    h = harness()
    assert not go(h, {"method": "PUT", "url": "https://evil.example.org/x"}).ok
    assert isinstance(h.seen["exc"], TransferNotAllowed) and "evil.example.org" in str(h.seen["exc"]) and h.transfer.sent == []


def test_a_host_named_only_for_other_data_is_refused_for_audio():
    h = harness(network=({"host": HOST, "sends": ["tasks:read"], "why": "Tasks"},), data=("audio:read", "tasks:read"))
    assert not go(h).ok and isinstance(h.seen["exc"], TransferNotAllowed)


def test_plain_http_is_refused_to_a_public_host_and_allowed_on_the_home_network():
    h = harness()
    assert not go(h, {"method": "PUT", "url": f"http://{HOST}/x"}).ok and "only over https" in str(h.seen["exc"])
    home = harness(network=("10.0.5.20",))
    assert go(home, {"method": "PUT", "url": "http://10.0.5.20:9000/x"}).ok


def test_a_recording_that_the_extension_may_not_read_is_refused():
    h = harness()
    h.transfer.recordings = {"r1"}
    assert go(h, rec="r1").ok
    assert not go(h, rec="r2").ok and isinstance(h.seen["exc"], TransferNotAllowed)


def test_no_audio_read_scope_means_the_route_answers_403():
    h = harness(data=("recordings:read",))
    assert not go(h).ok and isinstance(h.seen["exc"], TransferNotAllowed)


def test_paused_busy_and_the_daily_total():
    h = harness()
    h.transfer.paused = True
    assert not go(h).ok and isinstance(h.seen["exc"], TransferNotAllowed)
    h.transfer.paused = False
    h.transfer.hold = True
    assert go(h, wait=0).ok and go(h, wait=0).ok
    assert not go(h, wait=0).ok and isinstance(h.seen["exc"], TransferBusy)
    h2 = harness()
    h2.transfer.bytes_per_day = 1_500_000
    assert go(h2).ok
    assert not go(h2).ok and isinstance(h2.seen["exc"], TransferLimitReached) and h2.seen["exc"].resets_at
    h2.transfer.next_day()
    assert go(h2).ok


def test_a_transfer_that_runs_can_be_read_again_and_cancelled():
    ext = Extension()
    out = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        t = ctx.transfer("r1", GOOD, wait=0)
        out["first"] = t
        out["second"] = ctx.transfer.status(t.id)
        out["cancelled"] = ctx.transfer.cancel(t.id)

    h = Harness(ext, manifest=manifest())
    h.transfer.hold = True
    h.fire("task.confirmed")
    assert out["first"].state == "running" and not out["first"].finished and not out["first"].ok
    assert out["second"].state == "running" and out["cancelled"].state == "cancelled" and out["cancelled"].reason


def test_wait_polls_and_gives_the_last_state_when_the_time_is_up():
    class Api:
        def __init__(self):
            self.n = 0

        def get(self, url):
            self.n += 1
            state = "running" if self.n < 4 else "done"
            return Resp({"id": "a" * 32, "state": state, "recording_id": "r1", "host": HOST, "method": "PUT", "status": 200 if state == "done" else None})

    class Resp:
        status_code = 200

        def __init__(self, j):
            self.j = j

        def json(self):
            return self.j

    clock = [0.0]
    slept = []

    def sleep(s):
        slept.append(s)
        clock[0] += s

    t = lib.Transfers(Api(), sleep=sleep, clock=lambda: clock[0])
    assert t.wait("a" * 32, 30).state == "done" and len(slept) == 3 and slept == sorted(slept)
    api2 = Api()
    api2.n = -100
    assert lib.Transfers(api2, sleep=sleep, clock=lambda: clock[0]).wait("a" * 32, 1.0).state == "running"


def test_ids_that_are_not_ids_never_reach_the_route():
    t = lib.Transfers(object())
    for bad in ("../x", "a" * 31, "A" * 32, "", None, "a" * 32 + "/cancel"):
        with pytest.raises(Refused):
            t.status(bad)
    for bad in ("", "a b", "../r", "r" * 65, None, "r1/../x"):
        with pytest.raises(Refused):
            t.info(bad)


def test_an_answer_that_is_not_json_is_a_try_again_error():
    class Api:
        def get(self, url):
            class R:
                status_code = 200

                def json(self):
                    return {"state": "running"}
            return R()
    with pytest.raises(Exception) as e:
        lib.Transfers(Api()).status("a" * 32)
    assert "could not read" in str(e.value)


def test_the_error_words_of_the_server_become_the_sdk_errors():
    class R:
        def __init__(self, status, j):
            self.status_code, self.j = status, j

        def json(self):
            return self.j

    cases = [(R(403, {"error": "host_not_allowed", "message": "No."}), TransferNotAllowed), (R(404, {}), TransferNotAllowed), (R(422, {"error": "bad_request", "message": "x"}), TransferBadRequest),
             (R(503, {"error": "busy", "message": "x"}), TransferBusy), (R(429, {"error": "limit_bytes", "after": 5, "resets_at": "z"}), TransferLimitReached)]
    for r, cls in cases:
        assert type(lib._error_of(r)) is cls
    lim = lib._error_of(R(429, {"error": "limit_bytes", "after": 5, "resets_at": "z"}))
    assert lim.after == 5 and lim.resets_at == "z"


# ---------------------------------------------------------------- the bytes of a day: any whole number from 0, and 0 is no limit
@pytest.mark.parametrize("value", [0, 1, 5 * 1024 ** 3, 2 ** 53 - 1])
def test_the_bytes_for_each_day_take_any_whole_number_from_0_up_to_what_json_holds(value):
    assert lib.check_bytes_per_day(value) == value


@pytest.mark.parametrize("value", [-1, -10 ** 9, 2 ** 53, 10 ** 30, 1.5, 0.0, 1e3, True, False, "5", "0", None, [], {}])
def test_the_bytes_for_each_day_refuse_a_negative_number_a_fraction_a_bool_text_and_more_than_json_holds(value):
    with pytest.raises(TransferBadRequest) as e:
        lib.check_bytes_per_day(value)
    assert e.value.message and "0 means no limit" in e.value.message or "above" in e.value.message


def test_there_is_no_upper_limit_in_the_module():
    assert not hasattr(lib, "MAX_BYTES_PER_DAY") and lib.DEFAULT_BYTES_PER_DAY == 5 * 1024 ** 3


def test_zero_lets_a_transfer_through_that_is_over_the_default_the_bytes_are_still_counted_and_a_number_holds_at_once():
    h = harness()
    h.transfer.audio["r1"] = lib.DEFAULT_BYTES_PER_DAY + 1  # more than one whole default day
    assert not go(h).ok and isinstance(h.seen["exc"], TransferLimitReached)
    h.transfer.bytes_per_day = 0
    assert go(h).ok and go(h).ok
    assert h.transfer._today == 2 * (lib.DEFAULT_BYTES_PER_DAY + 1) and len(h.transfer.sent) == 2  # counted, not limited
    h.transfer.bytes_per_day = 1000  # back to a number: it holds at once
    assert not go(h).ok and isinstance(h.seen["exc"], TransferLimitReached) and len(h.transfer.sent) == 2


# ---------------------------------------------------------------- a key makes a start safe to send again
def test_a_start_with_the_same_key_gives_back_the_first_transfer_and_sends_nothing_twice():
    ext = Extension()
    out = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        a = ctx.transfer("r1", GOOD, wait=0, key="backup-r1-target1")
        b = ctx.transfer("r1", GOOD, wait=0, key="backup-r1-target1")
        c = ctx.transfer("r1", GOOD, wait=0)
        d = ctx.transfer("r1", GOOD, wait=0)  # the SDK makes a new key for each call
        out.update(a=a, b=b, c=c, d=d)

    h = Harness(ext, manifest=manifest())
    h.fire("task.confirmed")
    assert out["a"].id == out["b"].id and out["c"].id != out["a"].id != out["d"].id and out["c"].id != out["d"].id
    assert len(h.transfer.sent) == 3


@pytest.mark.parametrize("bad", ["short", "a" * 65, "has space in it", "tab\tkey-12345", 5, "ключ-ключ-ключ", "a;b;c;d;e;f;g"])
def test_a_bad_key_is_refused(bad):
    with pytest.raises(TransferBadRequest):
        lib.check_key(bad)


def test_the_key_is_optional_and_a_good_key_passes():
    assert lib.check_key(None) is None and lib.check_key("backup-r1:target.1") == "backup-r1:target.1"


# ---------------------------------------------------------------- a long recording: the phase preparing, and info that says try again
def test_a_transfer_shows_the_phase_preparing_until_it_is_sending_and_old_code_still_reads_finished():
    ext = Extension()
    out = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        t = ctx.transfer("r1", GOOD, wait=0)
        out.update(first=t, then=ctx.transfer.status(t.id))

    h = Harness(ext, manifest=manifest())
    h.transfer.hold = True
    h.transfer.preparing = True
    h.fire("task.confirmed")
    assert out["first"].state == "running" and out["first"].phase == "preparing" and not out["first"].finished and out["first"].bytes_sent == 0
    h.transfer.finish(out["first"].id)
    assert h.transfer._rows[out["first"].id]["phase"] == "sending"
    assert lib._transfer({"id": "a" * 32, "state": "running", "recording_id": "r1", "host": HOST, "method": "PUT"}).phase == "sending"  # an older server sends no phase


def test_info_says_try_again_with_the_seconds_while_the_server_makes_the_file():
    ext = Extension()
    out = {"calls": []}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        for _ in range(3):
            try:
                out["calls"].append(ctx.transfer.info("r1"))
            except TransferBusy as e:
                out["calls"].append(e)

    h = Harness(ext, manifest=manifest())
    h.transfer.info_busy = 2
    h.fire("task.confirmed")
    a, b, c = out["calls"]
    assert isinstance(a, TransferBusy) and a.after == 5 and "prepared" in a.message and isinstance(b, TransferBusy) and c.size == 1_000_000
    assert TransferBusy("x").after == 5 and TransferBusy("x", after=9).after == 9
