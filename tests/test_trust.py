"""WP-EXT3: per host `sends`, risky combinations, the `official` flag, and `texzel ext push`."""

from __future__ import annotations

import json

import httpx
import pytest

from conftest import MANIFEST, build_and_sign, make_key, make_project
from texzel_ext import cli, index as indexlib, manifest as mf, package, risk
from texzel_ext.ext import Extension
from texzel_ext.testing import Harness


def manifest(permissions: str, extra: str = "", **over) -> dict:
    man = mf.parse(MANIFEST.format(id="io.github.test.demo", version="1.0.0", permissions=permissions, extra=extra))
    man.update(over)
    return man


# ---------------------------------------------------------------- per host `sends`


def test_a_network_item_may_be_a_host_or_an_object_with_sends_and_why():
    man = manifest("data: [tasks:read, transcript:read]\n  network:\n    - plain.example.com\n    - {host: api.example.com, sends: [tasks:read], why: Syncs your tasks.}")
    assert [p for p in mf.validate(man) if p.level == "error"] == []
    assert risk.hosts(man) == ["plain.example.com", "api.example.com"]
    assert risk.network_items(man)[1] == {"host": "api.example.com", "sends": ["tasks:read"], "why": "Syncs your tasks."}
    assert risk.network_items(man)[0]["sends"] is None
    assert risk.effective_sends(man, "api.example.com") == {"tasks:read"}
    assert risk.effective_sends(man, "plain.example.com") == {"tasks:read", "transcript:read"}  # a plain host can get anything the extension reads
    assert risk.permission_list(man)["network"] == ["api.example.com", "plain.example.com"]
    assert risk.level(man) == "moderate"


def test_a_sends_scope_that_is_not_in_data_is_refused():
    man = manifest("data: [tasks:read]\n  network:\n    - {host: api.example.com, sends: [transcript:read]}")
    problems = [p for p in mf.validate(man) if p.level == "error"]
    assert [(p.code, p.path) for p in problems] == [("network_sends", "/permissions/network/0/sends")]
    assert "transcript:read" in problems[0].message and "not in permissions.data" in problems[0].message


def test_a_host_listed_twice_a_bad_item_and_a_setting_host_with_sends():
    dup = manifest("data: [tasks:read]\n  network:\n    - api.example.com\n    - {host: api.example.com}")
    assert "network_duplicate" in {p.code for p in mf.validate(dup)}
    for bad in ({"host": "api.example.com", "extra": 1}, {"sends": ["tasks:read"]}, {"host": "API.example.com"}, {"host": "api.example.com", "why": ""}, 5):
        man = manifest("data: [tasks:read]")
        man["permissions"]["network"] = [bad]
        assert any(p.level == "error" for p in mf.validate(man)), bad
    man = manifest("data: [tasks:read]\n  network:\n    - {host: \"{settings.server}\", sends: [tasks:read]}", extra="settings:\n  server: {type: string, title: Server, format: url}\n")
    assert [p for p in mf.validate(man) if p.level == "error"] == []
    assert risk.level(man) == "moderate"  # a host that the owner types stays Moderate


def test_more_data_to_an_allowed_host_grows_the_permissions_and_less_does_not():
    narrow = manifest("data: [tasks:read, transcript:read]\n  network:\n    - {host: api.example.com, sends: [tasks:read]}")
    wide = manifest("data: [tasks:read, transcript:read]\n  network:\n    - {host: api.example.com, sends: [tasks:read, transcript:read]}")
    plain = manifest("data: [tasks:read, transcript:read]\n  network: [api.example.com]")
    assert risk.grows(narrow, wide) and risk.grows(narrow, plain)
    assert not risk.grows(wide, narrow) and not risk.grows(plain, narrow) and not risk.grows(plain, wide)


def test_the_index_snapshot_keeps_plain_host_names():
    man = manifest("data: [tasks:read]\n  network:\n    - {host: api.example.com, sends: [tasks:read]}")
    entry = indexlib.entry_for("a" * 64, man, artifact="https://example.invalid/x.tzx", signature="https://example.invalid/x.tzx.minisig", commit="0" * 40)
    assert entry["versions"][0]["permissions"]["network"] == ["api.example.com"]
    assert indexlib.validate_file(entry) == []


def test_the_harness_and_dev_hosts_accept_the_object_form():
    man = manifest("data: [tasks:read]\n  network:\n    - {host: api.example.com, sends: [tasks:read]}")
    assert Harness(Extension(), manifest=man)._hosts() == {"api.example.com"}


# ---------------------------------------------------------------- risky combinations


def lines(permissions: str, extra: str = "", **over) -> dict[str, str]:
    return {line.id: line.text for line in risk.combinations(manifest(permissions, extra, **over))}


def test_no_outside_host_no_combination():
    assert lines("data: [transcript:read, audio:read, instruction:read, images:read, calendar:read]") == {}
    assert lines("data: [tasks:read]\n  network: [api.example.com]") == {}  # tasks are not in the table


@pytest.mark.parametrize("scope,ident,text", [
    ("transcript:read", "transcript_out", "**It can send everything you said to api.example.com.**"),
    ("audio:read", "audio_out", "**It can send your recordings to api.example.com.**"),
    ("instruction:read", "instruction_out", "**It can send what you ask Texzel to do to api.example.com.**"),
    ("images:read", "images_out", "**It can send your pictures and the text in them to api.example.com.**"),
    ("calendar:read", "calendar_out", "**It can send who you meet and when to api.example.com.**"),
])
def test_each_data_row_of_the_table_gives_its_line(scope, ident, text):
    assert lines(f"data: [{scope}]\n  network: [api.example.com]") == {ident: text}


def test_a_remote_extension_is_an_outside_host():
    man = {"kind": "remote", "url": "https://hooks.example.com/x", "permissions": {"data": ["transcript:read"]}}
    assert [(x.id, x.text, x.hosts) for x in risk.combinations(man)] == [("transcript_out", "**It can send everything you said to hooks.example.com.**", ("hooks.example.com",))]


def test_sends_limits_the_line_to_the_hosts_that_get_the_data():
    perms = ("data: [transcript:read, audio:read]\n  network:\n    - {host: a.example.com, sends: [transcript:read]}\n    - {host: b.example.com, sends: [audio:read]}\n"
             "    - c.example.com")
    got = {x.id: x for x in risk.combinations(manifest(perms))}
    assert got["transcript_out"].hosts == ("a.example.com", "c.example.com") and got["transcript_out"].text.endswith("to a.example.com and c.example.com.**")
    assert got["audio_out"].hosts == ("b.example.com", "c.example.com")
    none = {x.id for x in risk.combinations(manifest("data: [transcript:read]\n  network:\n    - {host: a.example.com, sends: []}"))}
    assert none == set()  # the author says this host gets none of the data


def test_a_setting_host_is_named_by_its_setting():
    man = manifest("data: [transcript:read]\n  network: [\"{settings.server}\"]", extra="settings:\n  server: {type: string, title: Server, format: url}\n")
    assert lines("data: [transcript:read]\n  network: [\"{settings.server}\"]", extra="settings:\n  server: {type: string, title: Server, format: url}\n")["transcript_out"] == \
        "**It can send everything you said to the server you type in the setting server.**"
    assert risk.combinations(man)[0].hosts == ("{settings.server}",)


def test_network_any_is_an_outside_host_for_every_data_row():
    got = lines("data: [transcript:read]\n  network_any: true")
    assert got == {"transcript_out": "**It can send everything you said to any server it chooses.**"}


def test_the_device_background_credentials_and_hook_rows():
    parts = "parts:\n  wearable:\n    - {id: cam, type: action, requires: [camera], permissions: [camera]}\n"
    assert lines("data: []\n  network: [api.example.com]", parts) == {"device_out": "**It can record with your device and send it to api.example.com.**"}
    assert lines("data: []\n  background: true\n  network_any: true") == {"background_any": "**It can send data at any time, to servers it chooses, with no action from you.**"}
    got = lines("data: []\n  network: [api.example.com]\n  network_any: true\n  credentials: {direct: [api.example.com]}")
    assert got["credentials_any"] == "**It can use your sign in at api.example.com from any server on the internet.**"
    hook = "hooks:\n  - {point: export.before, fields: [text]}\n"
    assert lines("data: []\n  network: [api.example.com]", hook) == {"hook_out": "**It can change your data and report it to api.example.com.**"}
    assert lines("data: []\n  network: [api.example.com]", "hooks:\n  - {point: export.before}\n") == {}  # a hook with no fields can only allow or stop


def test_powerful_features_are_the_ones_behind_the_risk_screen():
    assert risk.powerful(manifest("data: [tasks:read]")) == []
    assert risk.powerful(manifest("data: [transcript:read]\n  network_any: true", "hooks:\n  - {point: export.before}\ntier: system\n")) == ["hooks", "network_any", "tier:system"]
    parts = "parts:\n  wearable:\n    - {id: cam, type: action, requires: [camera], permissions: [camera]}\n"
    assert risk.powerful(manifest("data: []", parts)) == ["device:camera"]


# ---------------------------------------------------------------- the official flag


def test_official_false_allows_hooks_system_tier_and_raw_tokens():
    man = manifest("data: [tasks:read]\n  network: [api.example.com]\n  credentials: {direct: [api.example.com]}", "hooks:\n  - {point: export.before}\ntier: system\n")
    entry = indexlib.entry_for("a" * 64, man, artifact="https://example.invalid/x.tzx", signature="https://example.invalid/x.tzx.minisig", commit="0" * 40)
    ver, doc = entry["versions"][0], entry
    official = {p.code for p in indexlib.check_version(doc, ver, man, official=True)}
    assert {"hooks_level", "tier_level", "credentials_level"} <= official
    assert {p.code for p in indexlib.check_version(doc, ver, man)} == official  # the default is the official rules
    community = {p.code for p in indexlib.check_version(doc, ver, man, official=False)}
    assert not community & {"hooks_level", "tier_level", "credentials_level"}
    ver["level"] = "verified"
    assert not {p.code for p in indexlib.check_version(doc, ver, man, official=True)} & {"hooks_level", "tier_level", "credentials_level"}


def test_official_false_keeps_the_other_rules():
    man = manifest("data: [tasks:read]\n  network_any: true")  # Extreme
    entry = indexlib.entry_for("a" * 64, man, artifact="https://example.invalid/x.tzx", signature="https://example.invalid/x.tzx.minisig", commit="0" * 40)
    entry["versions"][0]["risk"] = "safe"
    codes = {p.code for p in indexlib.check_version(entry, entry["versions"][0], man, official=False)}
    assert "risk_mismatch" in codes


# ---------------------------------------------------------------- texzel ext push


class Sent:
    def __init__(self, status=200, text="{}"):
        self.calls, self.status, self.text = [], status, text

    def post(self, url, **kw):
        self.calls.append((url, kw))
        return httpx.Response(self.status, text=self.text, request=httpx.Request("POST", url))


@pytest.fixture
def built(tmp_path):
    root = make_project(tmp_path, "")
    key = make_key(tmp_path / "keys", "ext")
    tzx, sig, _ = build_and_sign(root, key, tmp_path / "dist")
    return tzx, sig


def test_push_sends_the_package_and_its_signature_to_the_incoming_slot(built, monkeypatch, capsys):
    tzx, sig = built
    sent = Sent()
    monkeypatch.setattr(httpx, "post", sent.post)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example/", "--token", "tzx_push"]) == 0
    url, kw = sent.calls[0]
    assert url == "https://tz.example/api/v1/extensions/io.github.test.demo/incoming"
    assert kw["headers"] == {"authorization": "Bearer tzx_push"}
    assert kw["files"]["package"] == (tzx.name, tzx.read_bytes()) and kw["files"]["signature"] == (sig.name, sig.read_bytes())
    out = capsys.readouterr().out
    assert "Nothing is installed yet" in out and "presses Update" in out and "auto" not in out.lower()


def test_push_without_a_signature_file_says_so(built, monkeypatch, capsys):
    tzx, sig = built
    sig.unlink()
    sent = Sent()
    monkeypatch.setattr(httpx, "post", sent.post)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example", "--json"]) == 0
    assert "signature" not in sent.calls[0][1]["files"]
    assert json.loads(capsys.readouterr().out) == {"ok": True, "id": "io.github.test.demo", "version": "1.0.0", "signed": False}


def test_push_reports_a_refused_token_and_a_failed_request(built, monkeypatch, capsys):
    tzx, _ = built
    monkeypatch.setattr(httpx, "post", Sent(403, "no").post)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example"]) == 4
    assert "extensions:push" in capsys.readouterr().out
    monkeypatch.setattr(httpx, "post", Sent(404, "no such extension").post)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "push_failed"

    def boom(url, **kw):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(httpx, "post", boom)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example"]) == 3


def test_push_refuses_a_package_that_the_server_would_refuse(tmp_path, monkeypatch, capsys):
    root = make_project(tmp_path, "def f(s):\n    exec(s)\n")
    tzx, _ = package.build(root, tmp_path / "dist")
    sent = Sent()
    monkeypatch.setattr(httpx, "post", sent.post)
    assert cli.main(["ext", "push", str(tzx), "--server", "https://tz.example"]) == 1
    assert sent.calls == [] and "Texzel cannot check it" in capsys.readouterr().out
    assert cli.main(["ext", "push", str(tmp_path / "nothing.tzx"), "--server", "https://tz.example"]) == 1
