"""`texzel_ext.vcard` and `ctx.recordings`."""

from __future__ import annotations

import time

import pytest

from conftest import MANIFEST
from texzel_ext import Extension, manifest as mf, scan as scanlib, vcard
from texzel_ext.errors import RateLimited, Refused, TryAgain
from texzel_ext.recordings import Recording, RecordingLine, RecordingTask
from texzel_ext.testing import Harness

# ---------------------------------------------------------------- vcard

V3 = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Priya Rao\r\nN:Rao;Priya;;;\r\nORG:Example Ltd;Sales\r\nTITLE:Head of Sales\r\nEMAIL;TYPE=INTERNET,WORK:priya@example.com\r\n"
      "EMAIL;TYPE=home:priya.home@example.com\r\nTEL;TYPE=CELL,VOICE:+44 20 7946 0000\r\nTEL;TYPE=work:+44 20 7946 1111\r\nNOTE:Met at the fair\\, loved it\r\nPHOTO;VALUE=URI:https://evil.example/p.jpg\r\nEND:VCARD\r\n")


def test_parse_reads_name_email_phone_and_organisation():
    (c,) = vcard.parse(V3)
    assert (c.name, c.given, c.family, c.organisation, c.title) == ("Priya Rao", "Priya", "Rao", "Example Ltd", "Head of Sales")
    assert c.emails == (vcard.Labeled("priya@example.com", "work"), vcard.Labeled("priya.home@example.com", "home"))
    assert c.phones == (vcard.Labeled("+44 20 7946 0000", "cell"), vcard.Labeled("+44 20 7946 1111", "work"))


def test_parse_reads_vcard_21_and_40_and_several_cards_folded_lines_and_groups():
    v21 = "BEGIN:VCARD\nVERSION:2.1\nN:Sam;Lee\nTEL;WORK;VOICE:555-0100\nEMAIL;INTERNET:sam@example.com\nEND:VCARD\n"
    v4 = "BEGIN:VCARD\nVERSION:4.0\nFN:Ana\\, B\nitem1.EMAIL;TYPE=\"work,pref\":ana@example.com\nTEL;VALUE=uri:tel:+15550100\nORG:Acme\\; Inc\nEND:VCARD\n"
    folded = "BEGIN:VCARD\r\nFN:A very long\r\n  name that is folded\r\nEND:VCARD\r\n"
    got = vcard.parse(v21 + v4 + folded)
    assert [c.name for c in got] == ["Lee Sam", "Ana, B", "A very long name that is folded"]
    assert got[0].phones == (vcard.Labeled("555-0100", "work"),) and got[0].emails == (vcard.Labeled("sam@example.com", ""),)
    assert got[1].emails == (vcard.Labeled("ana@example.com", "work"),) and got[1].phones == (vcard.Labeled("+15550100", ""),) and got[1].organisation == "Acme; Inc"


def test_parse_decodes_quoted_printable_and_ignores_what_it_does_not_list():
    text = "BEGIN:VCARD\nVERSION:2.1\nFN;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:=C3=89lodie =\nMartin\nPHOTO;ENCODING=b:AAAA\nURL:https://evil.example\nEND:VCARD\n"
    (c,) = vcard.parse(text)
    assert c.name == "Élodie Martin"


@pytest.mark.parametrize("text", ["", "hello", "BEGIN:VCARD", "END:VCARD\nFN:x", "BEGIN:VCARD\nEND:VCARD", ":::\n\n;;;"])
def test_parse_of_text_with_no_card(text):
    assert vcard.parse(text) in ([], [vcard.Contact()])


def test_write_makes_vcard_40_that_parse_reads_back():
    c = vcard.Contact(name="Priya Rao", given="Priya", family="Rao", emails=(vcard.Labeled("priya@example.com", "work"),), phones=(vcard.Labeled("+44 20 7946 0000", "cell"),),
                      organisation="Example; Ltd", title="Head, Sales")
    text = vcard.write([c, vcard.Contact(name="Sam")])
    assert text.startswith("BEGIN:VCARD\r\nVERSION:4.0\r\n") and text.count("BEGIN:VCARD") == 2 and "EMAIL;TYPE=work:priya@example.com" in text and "ORG:Example\\; Ltd" in text
    assert vcard.parse(text)[0] == c and vcard.parse(text)[1].name == "Sam"


@pytest.mark.parametrize("value", ["x\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:evil", "x\nTEL:555", "x\rADR:y", "a;b,c\\d", "x\x00y", "é" * 200])
def test_write_escapes_values_so_they_cannot_add_a_property_or_a_card(value):
    text = vcard.write([vcard.Contact(name=value, emails=(vcard.Labeled(value, "work"),), organisation=value)])
    unfolded = text.replace("\r\n ", "")
    assert [ln.split(":")[0].split(";")[0] for ln in unfolded.split("\r\n") if ln] == ["BEGIN", "VERSION", "FN", "ORG", "EMAIL", "END"]
    assert all(len(ln.encode()) <= 75 for ln in text.split("\r\n"))
    assert "\x00" not in text and len(vcard.parse(text)) == 1


def test_write_drops_a_kind_that_is_not_a_plain_word():
    text = vcard.write([vcard.Contact(name="A", emails=(vcard.Labeled("a@example.com", "work\r\nX-EVIL:1"),), phones=(vcard.Labeled("1", "x" * 30),))])
    assert "X-EVIL" not in text and "EMAIL:a@example.com" in text and "TEL:1" in text


def test_vcard_limits():
    with pytest.raises(vcard.VCardTooBig, match="5 MB"):
        vcard.parse("BEGIN:VCARD\nFN:" + "a" * vcard.MAX_BYTES + "\nEND:VCARD\n")
    with pytest.raises(vcard.VCardTooBig, match="10,000"):
        vcard.parse("BEGIN:VCARD\nFN:" + "a" * 10_001 + "\nEND:VCARD\n")
    with pytest.raises(vcard.VCardTooBig, match="5,000"):
        vcard.parse("BEGIN:VCARD\nEND:VCARD\n" * 5001)
    (c,) = vcard.parse("BEGIN:VCARD\nFN:x\n" + "EMAIL:a@example.com\n" * 500 + "TEL:1\n" * 500 + "END:VCARD\n")
    assert len(c.emails) == 50 and len(c.phones) == 50


@pytest.mark.parametrize("text", ["BEGIN:VCARD\n" * 100_000, "BEGIN:VCARD\nFN:a\n" + " a\n" * 1_000_000 + "END:VCARD\n", "BEGIN:VCARD\nFN;ENCODING=QUOTED-PRINTABLE:" + "=\n" * 100_000 + "END:VCARD\n",
                                  "BEGIN:VCARD\n" + 'X;A="' * 2000 + "\nEND:VCARD\n", "BEGIN:VCARD\nN:" + ";" * 9000 + "\nEND:VCARD\n", "BEGIN:VCARD\nFN:" + "\\" * 9000 + "\nEND:VCARD\n"])
def test_hostile_vcard_text_is_read_in_bounded_time(text):
    t = time.perf_counter()
    try:
        vcard.parse(text)
    except vcard.VCardTooBig:
        pass
    assert time.perf_counter() - t < 8


# ---------------------------------------------------------------- ctx.recordings

RAW = {
    "id": "rec_1", "title": "Call with Priya", "summary": "We agreed the plan.", "started_at": "2026-12-01T09:30:00+00:00", "duration_ms": 3_725_000, "state": "done",
    "tags": ["sales", "q4"], "speaker_names": {"S1": "Priya"}, "markers": [], "points": [],
    "tasks": [{"id": "t1", "text": "Send the offer", "owner": "Sam", "due": "2026-12-05", "done": False, "confirmed": True}, {"id": "t2", "text": "Book a room", "owner": "", "due": "", "done": True}],
    "lines": [{"id": 1, "t_ms": 0, "speaker": "S1", "speaker_name": "Priya", "text": "Hello.", "language": "en", "words": []},
              {"id": 2, "t_ms": 65_000, "speaker": "S2", "speaker_name": "", "text": "Hi, thanks.", "language": "en"},
              {"id": 3, "t_ms": 70_000, "speaker": "", "speaker_name": "", "text": "No speaker."}],
}


def harness(scopes="[transcript:read]") -> Harness:
    man = mf.parse(MANIFEST.format(id="io.github.test.demo", version="1.0.0", permissions=f"data: {scopes}", extra=""))
    return Harness(Extension(), manifest=man)


def test_get_gives_a_typed_recording_and_reads_the_route_that_exists():
    h = harness()
    h.api.get("https://texzel.test/api/v1/recordings/rec_1").respond(200, json=RAW)
    rec = h._ctx().recordings.get("rec_1")
    assert isinstance(rec, Recording) and (rec.id, rec.title, rec.duration_ms, rec.tags) == ("rec_1", "Call with Priya", 3_725_000, ("sales", "q4"))
    assert rec.tasks[0] == RecordingTask("t1", "Send the offer", "Sam", "2026-12-05", False, True) and rec.tasks[1].done
    assert rec.lines[0] == RecordingLine("Hello.", 0, "S1", "Priya", "en") and rec.lines[1].speaker == "S2"
    assert [(c.method, c.url) for c in h.api.calls] == [("GET", "https://texzel.test/api/v1/recordings/rec_1")]


def test_markdown_is_one_text_with_summary_tasks_and_transcript():
    h = harness()
    h.api.get("https://texzel.test/api/v1/recordings/rec_1").respond(200, json=RAW)
    md = h._ctx().recordings.markdown("rec_1")
    assert md == ("# Call with Priya\n\n2026-12-01 09:30, 1:02:05\n\nTags: sales, q4\n\n## Summary\n\nWe agreed the plan.\n\n## Tasks\n\n- [ ] Send the offer (Sam, due 2026-12-05)\n- [x] Book a room\n\n"
                  "## Transcript\n\n**Priya** [0:00:00] Hello.\n\n**S2** [0:01:05] Hi, thanks.\n\n[0:01:10] No speaker.\n")


def test_markdown_of_a_bare_recording():
    assert Recording("r").markdown() == "# Untitled recording\n"


def test_a_missing_recording_is_none_and_a_missing_permission_is_said_in_plain_words():
    h = harness()
    h.api.get("https://texzel.test/api/v1/recordings/gone").respond(404, json={"error": "not_found"})
    assert h._ctx().recordings.get("gone") is None and h._ctx().recordings.markdown("gone") is None
    h = harness("[tasks:read]")
    with pytest.raises(Refused, match="Add transcript:read to permissions.data"):
        h._ctx().recordings.get("rec_1")  # the fake API answers 403 for a scope the manifest does not hold, as the server does


@pytest.mark.parametrize("status,error", [(500, TryAgain), (503, TryAgain), (429, RateLimited), (422, Refused)])
def test_server_errors_are_the_errors_of_the_sdk(status, error):
    h = harness()
    h.api.get("https://texzel.test/api/v1/recordings/rec_1").respond(status, json={"error": "x"}, headers={"retry-after": "9"})
    with pytest.raises(error):
        h._ctx().recordings.get("rec_1")


@pytest.mark.parametrize("rec_id", ["../tasks", "a/b", "a?b=1", "", "a b", "x" * 101, "..", "%2e%2e", "a#b", "a\nb", None, 5, "rec_1/../../vault/notes/x.md"])
def test_an_id_that_is_not_a_recording_id_is_refused_before_any_request(rec_id):
    h = harness()
    with pytest.raises(Refused, match="not a recording id"):
        h._ctx().recordings.get(rec_id)
    assert h.api.calls == []


def test_the_scanner_sees_ctx_recordings_as_a_use_of_transcript_read(tmp_path):
    from conftest import make_project
    code = "@ext.on('task.confirmed')\ndef f(ctx, event):\n    ctx.recordings.markdown('x')\n"
    res = scanlib.scan_folder(make_project(tmp_path, code, permissions="data: []"))
    assert not res.ok and [(f.kind, f.name) for f in res.undeclared] == [("scope", "transcript:read")]
    assert scanlib.scan_folder(make_project(tmp_path, code, permissions="data: [transcript:read]", ext_id="io.github.test.two")).ok
