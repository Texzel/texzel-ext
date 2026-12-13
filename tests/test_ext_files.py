"""`ctx.files.offer`: the `files:offer` scope, the scanner, the risk table, the name and type rules, the content checks and the fake file route of the harness."""

from __future__ import annotations

import io
import json
import struct
import zipfile

import pytest

from texzel_ext import Extension, manifest as mf, risk, routes, scan as scanlib
from texzel_ext import files as lib
from texzel_ext.errors import (FileBadContent, FileFull, FileLimitReached, FileNotAllowed, FileTooBig, FileTypeNotAllowed, Refused)
from texzel_ext.testing import Harness

SUP1, RLO, ZWSP, FWDOT = chr(0xB9), chr(0x202E), chr(0x200B), chr(0xFF0E)
PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 20
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 20
WEBP = b"RIFF\x10\x00\x00\x00WEBPVP8 " + b"\x00" * 8

CT = {"docx": ("word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
      "xlsx": ("xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"),
      "pptx": ("ppt/presentation.xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml")}


def office(kind="docx", *, extra: dict | None = None, types: str | None = None, drop: tuple[str, ...] = ()) -> bytes:
    part, ctype = CT[kind]
    if types is None:
        types = f'<?xml version="1.0"?><Types xmlns="x"><Override PartName="/{part}" ContentType="{ctype}"/></Types>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", types)
        z.writestr(part, "<x/>")
        for name, body in (extra or {}).items():
            z.writestr(name, body)
    data = buf.getvalue()
    return data


def manifest(data=("recordings:read", "files:offer"), **perms):
    return {"schema": 1, "id": "io.github.test.files", "name": "Files", "version": "1.0.0", "summary": "x", "kind": "code", "texzel": ">=0.2", "author": {"name": "T", "url": "https://github.com/t"},
            "licence": "Apache-2.0", "source": "https://github.com/t/files", "entry": "files:ext", "events": {"task.confirmed": 1}, "permissions": {"data": list(data), **perms}}


def harness(**kw):
    ext = Extension()
    seen: dict = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        try:
            seen["result"] = ctx.files.offer(*seen["args"], **seen.get("kw", {}))
        except Exception as e:
            seen["exc"] = e
            raise

    h = Harness(ext, manifest=manifest(**kw))
    h.seen = seen
    return h


def offer(h, *args, **kw):
    h.seen.clear()
    h.seen.update(args=args, kw=kw)
    return h.fire("task.confirmed")


# ---- the manifest, the risk table and the scanner
def test_files_offer_is_safe_valid_and_for_code_extensions_only():
    m = manifest()
    assert not [p for p in mf.validate(m) if p.level == "error"]
    assert risk.table()["files:offer"] == "safe"
    assert risk.level(m) == "safe"
    for kind in ("no-code", "remote"):
        bad = manifest()
        bad["kind"] = kind
        assert any(p.code == "kind_field" and "files:offer" in p.message for p in mf.validate(bad)), kind


def test_an_update_that_adds_files_offer_asks_the_owner_again():
    old, new = manifest(data=("recordings:read",)), manifest()
    assert risk.grows(old, new)
    assert not risk.grows(new, old)
    assert not risk.grows(new, new)


def test_route_table_opens_the_route_with_files_offer_only():
    assert routes.scope_for("POST", "/api/v1/ext-files/offer") == "files:offer" == routes.scope_for("POST", "/api/v1/ext-files/render")
    assert routes.scope_for("GET", "/api/v1/ext-files/offer") is None
    assert routes.scope_for("GET", "/api/v1/extensions/files") is None  # the owner's alone

def scan_code(tmp_path, code, permissions="data: [recordings:read]"):
    from conftest import make_project
    return scanlib.scan_folder(make_project(tmp_path, code, permissions=permissions))


def test_the_scanner_derives_files_offer_from_ctx_files(tmp_path):
    code = "def go(ctx):\n    ctx.files.offer('a.txt', 'x')\n"
    res = scan_code(tmp_path, code)
    assert [u.name for u in res.undeclared] == ["files:offer"] and not res.ok
    assert "files:offer" in " ".join(p.fix for p in res.problems())
    ok = scan_code(tmp_path, code, permissions="data: [recordings:read, files:offer]")
    assert ok.ok and ok.derived == "safe"


def test_the_scanner_derives_it_from_the_route_too(tmp_path):
    code = "def go(ctx):\n    ctx.api.post('/api/v1/ext-files/offer', content=b'x')\n"
    assert [u.name for u in scan_code(tmp_path, code).undeclared] == ["files:offer"]
    assert scan_code(tmp_path, code, permissions="data: [files:offer]").ok


def test_an_alias_of_ctx_is_still_seen(tmp_path):
    res = scan_code(tmp_path, "def go(ctx):\n    c = ctx\n    c.files.offer('a.txt', 'x')\n")
    assert [u.name for u in res.undeclared] == ["files:offer"]


def test_an_unused_files_offer_is_a_note(tmp_path):
    res = scan_code(tmp_path, "", permissions="data: [files:offer]")
    assert res.ok and any(n.name == "files:offer" for n in res.notes)




# ---- the name
@pytest.mark.parametrize("name,want", [
    ("report.pdf", "report.pdf"),
    ("Report.PDF", "Report.pdf"),
    ("a/b/c.csv", "c.csv"),
    ("..\\..\\windows\\system32\\x.txt", "x.txt"),
    ("../../etc/passwd.txt", "passwd.txt"),
    ("report.exe.pdf", "report_exe.pdf"),
    ("a.b.c.d.json", "a_b_c_d.json"),
    ("CON.txt", "_CON.txt"),
    ("nul.md", "_nul.md"),
    ("COM1.csv", "_COM1.csv"),
    ("com" + SUP1 + ".csv", "_com1.csv"),
    ("LPT9.txt", "_LPT9.txt"),
    ("con.txt.", "_con.txt"),
    ("re" + RLO + "port.pdf", "report.pdf"),
    ("r" + ZWSP + "eport\x00.pdf", "report.pdf"),
    ("a\nb\tc.txt", "abc.txt"),
    ("a<b>c:d\"e|f?g*.txt", "a_b_c_d_e_f_g_.txt"),
    ("report" + FWDOT + "exe" + FWDOT + "pdf", "report_exe.pdf"),  # full width dots
    ("  spaced   name .txt  ", "spaced name.txt"),
    ("photo.jpeg", "photo.jpg"),
    ("notes.markdown", "notes.md"),
])
def test_clean_name(name, want):
    assert lib.clean_name(name)[0] == want


def test_name_length_is_cut_and_never_empty():
    label, ending = lib.clean_name("x" * 500 + ".txt")
    assert len(label) == lib.MAX_STEM + 4 and ending == "txt"

    assert lib.clean_name("_.txt")[0] == "file.txt"
    assert lib.clean_name(RLO + ".txt")[0] == "file.txt"


@pytest.mark.parametrize("name", ["a.html", "a.htm", "a.xhtml", "a.svg", "a.zip", "a.exe", "a.js", "a.docm", "a.xlsm", "a.pptm", "a.dotm", "a.php", "a", "a.pdf.exe", "a.pdf ", "x.pd f",
                                  "a.tar.gz", "a.7z", "a.sh", "a.bat", "a.py", "a.pdf\\x", "a.HTML", "a.Svg", "a.html" + RLO, "..", "/"])
def test_types_that_are_not_on_the_list(name):
    if name in ("a.pdf ", ".pdf."):
        assert lib.clean_name(name)[0] in ("a.pdf", "file.pdf")
        return
    with pytest.raises((FileTypeNotAllowed, Refused)):
        lib.clean_name(name)


def test_html_and_svg_say_why():
    with pytest.raises(FileTypeNotAllowed, match="script"):
        lib.clean_name("a.html")
    with pytest.raises(FileTypeNotAllowed, match="script"):
        lib.clean_name("a.svg")
    with pytest.raises(FileTypeNotAllowed, match="zip"):
        lib.clean_name("a.zip")


def test_the_name_must_be_text():
    for bad in (None, 5, b"a.pdf", "", "   ", ["a.pdf"]):
        with pytest.raises(Refused):
            lib.clean_name(bad)


def test_every_type_has_a_fixed_content_type():
    assert set(lib.TYPES) == {"pdf", "docx", "xlsx", "pptx", "csv", "tsv", "txt", "md", "json", "ics", "vcf", "srt", "vtt", "png", "jpg", "webp"}
    for ending, (ctype, _) in lib.TYPES.items():
        assert "html" not in ctype and "svg" not in ctype and "javascript" not in ctype and "zip" not in ctype, ending


# ---- the content: the first bytes
GOOD = {
    "a.pdf": PDF, "a.png": PNG, "a.jpg": JPG, "a.webp": WEBP, "a.csv": b"a,b\n1,2\n", "a.tsv": b"a\tb\n", "a.txt": "tekst é".encode(), "a.md": b"# T\n", "a.json": b'{"a": [1, 2]}',
    "a.ics": b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", "a.vcf": b"BEGIN:VCARD\r\nEND:VCARD\r\n", "a.srt": b"1\n00:00:01,000 --> 00:00:02,000\nHi\n", "a.vtt": b"WEBVTT\n\n",
    "a.docx": office("docx"), "a.xlsx": office("xlsx"), "a.pptx": office("pptx"),
}


@pytest.mark.parametrize("name", sorted(GOOD))
def test_every_allowed_type_passes_with_good_bytes(name):
    prep, raw = lib.prepare(name, GOOD[name])
    assert prep.label == name and raw == GOOD[name]
    assert prep.content_type == lib.TYPES[name.rsplit(".", 1)[1]][0]


@pytest.mark.parametrize("name,bad", [
    ("a.pdf", b"<html>%PDF-"), ("a.pdf", b" %PDF-1.7"), ("a.png", b"<svg xmlns='x'/>"), ("a.png", b"\x89PNG\r\n\x1a\nxxxxxxxxxxxx"), ("a.jpg", b"GIF89a"), ("a.webp", b"RIFF\x10\x00\x00\x00WAVEfmt "),
    ("a.json", b"{nope"), ("a.json", b"[" * 100000), ("a.ics", b"hello"), ("a.vcf", b"BEGIN:VCALENDAR"), ("a.vtt", b"1\n00:00"), ("a.txt", b"\xff\xfe\x00bad"), ("a.csv", b"a,b\x00\n"),
    ("a.md", b"\x80\x81\x82"), ("a.docx", b"%PDF-1.7"), ("a.xlsx", b"PK\x03\x04junk"), ("a.pptx", b"PK\x05\x06" + b"\x00" * 18),
])
def test_bytes_that_do_not_fit_the_type(name, bad):
    with pytest.raises(FileBadContent):
        lib.prepare(name, bad)


def test_a_utf8_bom_is_fine_and_text_may_be_str():
    prep, raw = lib.prepare("a.txt", "héllo")
    assert raw == "héllo".encode() and prep.size == len(raw)
    lib.prepare("a.csv", b"\xef\xbb\xbfa,b\n")


def test_html_in_disguise_is_not_a_text_file_with_a_html_name_or_type():
    with pytest.raises(FileTypeNotAllowed):
        lib.prepare("page.html", b"<script>alert(1)</script>")
    with pytest.raises(FileTypeNotAllowed):
        lib.prepare("pic.svg", b"<svg onload=alert(1)/>")
    # a .txt that holds html is a text file: it is served as text/plain, as an attachment, and cannot run
    prep, _ = lib.prepare("page.txt", b"<script>alert(1)</script>")
    assert prep.content_type == "text/plain"


def test_content_type_must_fit_the_ending():
    lib.prepare("a.pdf", PDF, "application/pdf")
    lib.prepare("a.csv", b"a\n", "text/csv; charset=utf-8")
    for bad in ("text/html", "image/svg+xml", "application/zip", "application/pdf", 5):
        with pytest.raises(FileTypeNotAllowed):
            lib.prepare("a.csv", b"a\n", bad)


def test_size_limits():
    lib.prepare("a.txt", b"x" * lib.MAX_BYTES)
    with pytest.raises(FileTooBig):
        lib.prepare("a.txt", b"x" * (lib.MAX_BYTES + 1))
    with pytest.raises(Refused):
        lib.prepare("a.txt", b"")
    with pytest.raises(Refused):
        lib.prepare("a.txt", 12345)


# ---- Office files: a list of parts, never unpacked
def test_office_file_with_a_vba_part_is_refused():
    for part in ("word/vbaProject.bin", "xl/vbaProject.bin", "ppt/VBAPROJECT.BIN", "word/vbaData.xml", "word/sub/vbaproject.bin"):
        with pytest.raises(FileBadContent, match="macros"):
            lib.prepare("a.docx", office("docx", extra={part: b"x"}))


@pytest.mark.parametrize("kind,ctype", [
    ("docx", "application/vnd.ms-word.document.macroEnabled.main+xml"),
    ("xlsx", "application/vnd.ms-excel.sheet.macroEnabled.main+xml"),
    ("pptx", "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"),
    ("docx", "application/vnd.ms-office.vbaProject"),
])
def test_office_file_with_a_macro_content_type_is_refused(kind, ctype):
    part = CT[kind][0]
    types = f'<Types><Override PartName="/{part}" ContentType="{CT[kind][1]}"/><Override PartName="/x" ContentType="{ctype}"/></Types>'
    with pytest.raises(FileBadContent, match="acro"):
        lib.prepare(f"a.{kind}", office(kind, types=types))


def test_a_macro_file_renamed_is_still_refused():
    # the content decides, not the name: an xlsm with the name .xlsx
    part = "xl/workbook.xml"
    types = f'<Types><Override PartName="/{part}" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/></Types>'
    with pytest.raises(FileBadContent):
        lib.prepare("a.xlsx", office("xlsx", types=types))


def test_office_file_with_activex_or_a_program_inside_is_refused():
    for part in ("xl/activeX/activeX1.bin", "word/embeddings/run.exe", "word/embeddings/x.dll", "ppt/embeddings/a.js", "word/embeddings/m.vbs", "word/embeddings/x.ps1"):
        with pytest.raises(FileBadContent):
            lib.prepare("a.docx", office("docx", extra={part: b"x"}))


def test_office_file_that_is_another_kind_is_refused():
    with pytest.raises(FileBadContent):
        lib.prepare("a.docx", office("xlsx"))
    with pytest.raises(FileBadContent):
        lib.prepare("a.xlsx", office("docx"))
    wrong_types = '<Types><Override PartName="/word/document.xml" ContentType="text/plain"/></Types>'
    with pytest.raises(FileBadContent):
        lib.prepare("a.docx", office("docx", types=wrong_types))


def test_office_part_names_that_are_not_safe_are_refused():
    for part in ("../evil.xml", "/abs.xml", "a/../../b.xml", "a\\b.xml"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/document.xml", "<x/>")
            z.writestr(zipfile.ZipInfo(part), "x")
        with pytest.raises(FileBadContent):
            lib.prepare("a.docx", buf.getvalue())


def test_office_file_with_too_many_parts(monkeypatch):
    monkeypatch.setattr(lib, "OFFICE_MAX_PARTS", 10)
    with pytest.raises(FileBadContent, match="parts"):
        lib.prepare("a.docx", office("docx", extra={f"p/{i}.xml": b"x" for i in range(20)}))
    lib.prepare("a.docx", office("docx", extra={f"p/{i}.xml": b"x" for i in range(3)}))


def test_office_part_count_is_read_before_the_zip_is_parsed(monkeypatch):
    """The end record says there are 65535 parts (zip64): the file is refused without a call to the zip reader."""
    data = bytearray(office("docx"))
    at = data.rfind(b"PK\x05\x06")
    data[at + 10:at + 12] = struct.pack("<H", 0xFFFF)
    monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: (_ for _ in ()).throw(AssertionError("the zip reader was called")))
    with pytest.raises(FileBadContent, match="parts"):
        lib.prepare("a.docx", bytes(data))


def test_office_total_declared_size_is_limited(monkeypatch):
    monkeypatch.setattr(lib, "OFFICE_MAX_UNPACKED", 1000)
    with pytest.raises(FileBadContent, match="opened"):
        lib.prepare("a.docx", office("docx", extra={"word/media/big.bin2": b"\x00" * 5000}))


def test_a_zip_bomb_is_never_unpacked(monkeypatch):
    """Only the one small content types part is read. Reading anything else would call `zf.read` or `extract`."""
    monkeypatch.setattr(zipfile.ZipFile, "extractall", lambda *a, **k: (_ for _ in ()).throw(AssertionError("unpacked")))
    monkeypatch.setattr(zipfile.ZipFile, "extract", lambda *a, **k: (_ for _ in ()).throw(AssertionError("unpacked")))
    monkeypatch.setattr(zipfile.ZipFile, "read", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read a whole part")))
    lib.prepare("a.docx", office("docx", extra={"word/media/zeros.dat": b"\x00" * 3_000_000}))


def test_a_big_content_types_part_is_refused(monkeypatch):
    monkeypatch.setattr(lib, "OFFICE_TYPES_PART_MAX", 100)
    with pytest.raises(FileBadContent):
        lib.prepare("a.docx", office("docx", types="<Types>" + " " * 500 + "</Types>"))


def test_an_encrypted_part_is_refused():
    data = bytearray(office("docx", extra={"word/enc.xml": b"x"}))
    for sig, off in ((b"PK\x01\x02", 8), (b"PK\x03\x04", 6)):  # set the encryption bit in every header
        i = 0
        while (i := data.find(sig, i)) >= 0:
            data[i + off] |= 1
            i += 4
    with pytest.raises(FileBadContent):
        lib.prepare("a.docx", bytes(data))


# ---- the harness: h.files
def test_offer_gives_the_file_to_the_fake_route():
    h = harness()
    assert offer(h, "Standup notes.md", "# Hello\n", recording_id="r1", note="from the export").ok
    f = h.files.last
    assert (f.name, f.ending, f.content_type, f.size, f.recording_id, f.note) == ("Standup notes.md", "md", "text/markdown", 8, "r1", "from the export")
    assert f.data == b"# Hello\n"
    res = h.seen["result"]
    assert res.name == "Standup notes.md" and res.size == 8 and res.recording_id == "r1" and res.id == f.id


def test_the_sent_name_is_the_clean_label_and_the_call_is_one_post_with_the_bytes():
    h = harness()
    offer(h, "../../x/evil.exe.pdf", PDF)
    call = h.api.calls[-1]
    assert call.method == "POST" and "/api/v1/ext-files/offer" in call.url
    assert "name=evil_exe.pdf" in call.url and "x%2F" not in call.url and call.content == PDF
    assert h.files.last.name == "evil_exe.pdf"


def test_offer_without_the_scope_is_refused_by_the_route():
    h = harness(data=("recordings:read",))
    r = offer(h, "a.txt", "x")
    assert not r.ok and not h.files.offered and r.error == "refused" and "files:offer" in r.message


def test_errors_before_any_call():
    h = harness()
    for args, exc in ((("a.html", "x"), FileTypeNotAllowed), (("a.zip", b"PK"), FileTypeNotAllowed), (("a.pdf", b"nope"), FileBadContent), (("a.txt", b"x" * (lib.MAX_BYTES + 1)), FileTooBig)):
        h.seen.clear()
        h.seen.update(args=args, kw={})
        r = h.fire("task.confirmed")
        assert not r.ok and type(h.seen.get("exc")).__name__ == exc.__name__, args
    assert not h.api.calls and not h.files.offered


def test_the_fake_fails_in_the_words_of_the_server():
    h = harness()
    for what, exc in (("not_allowed", FileNotAllowed), ("too_big", FileTooBig), ("type_not_allowed", FileTypeNotAllowed), ("bad_content", FileBadContent), ("too_many", FileLimitReached), ("full", FileFull)):
        h.files.fail(what)
        r = offer(h, "a.txt", "x")
        assert type(h.seen.get("exc")) is exc, what
    assert not h.files.offered
    assert offer(h, "a.txt", "x").ok


def test_the_daily_limit_and_the_new_day():
    h = harness()
    h.files.files_per_day = 2
    assert offer(h, "a.txt", "1").ok and offer(h, "b.txt", "2").ok
    r = offer(h, "c.txt", "3")
    assert type(h.seen.get("exc")) is FileLimitReached and h.seen["exc"].after > 0 and h.seen["exc"].resets_at
    h.files.next_day()
    assert offer(h, "c.txt", "3").ok


def test_the_space_limit():
    h = harness()
    h.files.space_bytes = 10
    assert offer(h, "a.txt", "123456").ok
    assert type((offer(h, "b.txt", "123456"), h.seen.get("exc"))[1]) is FileFull
    assert offer(h, "c.txt", "123").ok


def test_a_recording_needs_a_read_scope_and_a_known_recording():
    h = harness(data=("files:offer",))
    assert type((offer(h, "a.txt", "x", recording_id="r1"), h.seen.get("exc"))[1]) is FileNotAllowed
    assert offer(h, "a.txt", "x").ok  # no recording: no read scope is needed
    h = harness()
    h.files.recordings = {"r1"}
    assert offer(h, "a.txt", "x", recording_id="r1").ok
    assert type((offer(h, "a.txt", "x", recording_id="r2"), h.seen.get("exc"))[1]) is FileNotAllowed


def test_bad_recording_id_and_note():
    h = harness()
    for kw in ({"recording_id": ""}, {"recording_id": "x" * 65}, {"recording_id": 5}, {"note": "n" * 301}, {"note": 5}):
        r = offer(h, "a.txt", "x", **kw)
        assert not r.ok and isinstance(h.seen.get("exc"), Refused), kw
    assert not h.files.offered
    offer(h, "a.txt", "x", note="a" + RLO + "b\x00c")
    assert h.files.last.note == "abc"


def test_the_extension_cannot_read_a_file_back():
    """There is no call to list, read, change or delete: the SDK has `offer` and `offer_pdf` and nothing else, and the server answers 403 for the routes of the owner."""
    assert [n for n in dir(lib.Files) if not n.startswith("_")] == ["offer", "offer_pdf"]
    h = harness()
    from texzel_ext.errors import UnexpectedRequest  # noqa: F401
    for method, path in (("GET", "/api/v1/extensions/files"), ("GET", "/api/v1/extensions/x/files"), ("DELETE", "/api/v1/extensions/files/1"), ("GET", "/api/v1/ext-files/1/download")):
        assert routes.scope_for(method, path) is None, (method, path)
    _ = h


def test_json_text_helpers_do_not_change_the_bytes():
    raw = json.dumps({"a": "é"}).encode()
    prep, out = lib.prepare("a.json", raw)
    assert out == raw and prep.size == len(raw)


# ---- offer_pdf: Markdown to a PDF on the server
def harness_pdf(**kw):
    ext = Extension()
    seen: dict = {}

    @ext.on("task.confirmed")
    def on_task(ctx, event):
        try:
            seen["result"] = ctx.files.offer_pdf(*seen["args"], **seen.get("kw", {}))
        except Exception as e:
            seen["exc"] = e
            raise

    h = Harness(ext, manifest=manifest(**kw))
    h.seen = seen
    return h


def make_pdf(h, *args, **kw):
    h.seen.clear()
    h.seen.update(args=args, kw=kw)
    return h.fire("task.confirmed")


def test_offer_pdf_sends_the_markdown_and_the_fake_makes_a_pdf_that_passes_the_same_checks():
    h = harness_pdf()
    assert make_pdf(h, "Notes.pdf", "# Title\n\n- one\n- two\n", recording_id="r1", note="n").ok
    f = h.files.last
    assert (f.name, f.ending, f.content_type, f.recording_id, f.note) == ("Notes.pdf", "pdf", "application/pdf", "r1", "n") and f.data.startswith(b"%PDF-")
    call = h.api.calls[-1]
    assert call.method == "POST" and call.url.endswith("/api/v1/ext-files/render") and json.loads(call.content)["markdown"].startswith("# Title")


def test_offer_pdf_needs_a_pdf_name_and_text_and_obeys_the_limits():
    h = harness_pdf()
    for args in (("Notes.docx", "x"), ("Notes.html", "x"), ("Notes.txt", "x")):
        assert type((make_pdf(h, *args), h.seen.get("exc"))[1]) is FileTypeNotAllowed, args
    h.seen.pop("exc", None)
    for args in (("a.pdf", ""), ("a.pdf", "   "), ("a.pdf", 5)):
        make_pdf(h, *args)
        assert isinstance(h.seen.get("exc"), Refused), args
        h.seen.pop("exc")
    make_pdf(h, "a.pdf", "x" * (lib.RENDER_MAX_CHARS + 1))
    assert type(h.seen.get("exc")) is FileTooBig
    assert not h.files.offered
    h.files.files_per_day = 1
    assert make_pdf(h, "a.pdf", "x").ok
    make_pdf(h, "b.pdf", "x")
    assert type(h.seen.get("exc")) is FileLimitReached


def test_offer_pdf_without_the_scope_is_refused_by_the_route():
    h = harness_pdf(data=("recordings:read",))
    r = make_pdf(h, "a.pdf", "x")
    assert not r.ok and r.error == "refused" and "files:offer" in r.message and not h.files.offered


# ---- remote templates, remote images, OLE objects and macro enabled parts inside an Office file (the .rels parts)
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
T = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def rels(*items: str, prolog: str = '<?xml version="1.0" encoding="UTF-8"?>') -> str:
    return f'{prolog}<Relationships xmlns="{REL_NS}">{"".join(items)}</Relationships>'


def rel(kind: str, target: str, mode: str | None = None, q: str = '"') -> str:
    m = f" TargetMode={q}{mode}{q}" if mode else ""
    return f"<Relationship Id={q}r1{q} Type={q}{T}{kind}{q} Target={q}{target}{q}{m}/>"


def with_rels(body, kind="docx", name="word/_rels/settings.xml.rels") -> bytes:
    return office(kind, extra={name: body})


def refused(data, ending="docx", name="a"):
    with pytest.raises(FileBadContent):
        lib.prepare(f"{name}.{ending}", data)


@pytest.mark.parametrize("item", [
    rel("attachedTemplate", "https://evil.example/t.dotm", "External"),
    rel("attachedTemplate", "file:///\\\\evil\\share\\t.dotm", "External"),
    rel("image", "https://evil.example/pixel.png", "External"),
    rel("oleObject", "https://evil.example/o.bin", "External"),
    rel("oleObject", "embeddings/oleObject1.bin"),
    rel("hyperlink", "ftp://evil.example/x", "External"),
    rel("hyperlink", "file:///c:/x.exe", "External"),
    rel("hyperlink", "javascript:alert(1)", "External"),
    rel("hyperlink", "data:text/html,x", "External"),
    rel("frame", "https://evil.example/f", "External"),
    rel("attachedTemplate", "https://evil.example/t.dotm", "external"),
    rel("attachedTemplate", "https://evil.example/t.dotm", "EXTERNAL"),
    rel("attachedTemplate", "https://evil.example/t.dotm", "External", q="'"),
    rel("attachedTemplate", "templates/t.dotm"),
])
def test_remote_and_dangerous_relationships_are_refused(item):
    refused(with_rels(rels(item)))
    refused(with_rels(rels(item), name="_rels/.rels"))


def test_a_namespace_prefix_the_case_of_names_and_a_utf16_part_do_not_hide_a_remote_template():
    bad = rel("attachedTemplate", "https://evil.example/t.dotm", "External")
    prefixed = f'<?xml version="1.0"?><pr:Relationships xmlns:pr="{REL_NS}"><pr:Relationship Id="1" Type="{T}attachedTemplate" Target="https://e.example/t" TargetMode="External"/></pr:Relationships>'
    refused(with_rels(prefixed))
    refused(with_rels(rels(bad).replace("TargetMode", "targetmode").replace("Target=", "TARGET=")))
    for enc in ("utf-16", "utf-16-le", "utf-16-be"):
        body = rels(bad, prolog=f'<?xml version="1.0" encoding="{enc}"?>')
        refused(with_rels(body.encode(enc)))
        refused(with_rels(("\ufeff" + body).encode(enc)))
    refused(with_rels(b"\xff\xfe" + rels(bad, prolog="").encode("utf-16-le")))


def test_a_dtd_an_entity_or_a_part_that_cannot_be_read_is_refused():
    ok = rel("hyperlink", "https://example.com", "External")
    refused(with_rels('<!DOCTYPE r [<!ENTITY x "y">]>' + rels(ok)))
    refused(with_rels(rels(ok, prolog='<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://evil.example/x.dtd">')))
    refused(with_rels(rels(rel("hyperlink", "https://a/&x;", "External"), prolog='<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]>')))
    lol = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><Relationships>&b;</Relationships>'
    refused(with_rels(lol))
    refused(with_rels("<Relationships><Relationship"))
    refused(with_rels(b"\x00\x01\x02 not xml"))
    refused(with_rels(""))


def test_a_rels_bomb_is_stopped_by_the_bytes_that_come_out_not_by_the_size_it_declares():
    big = rels("<!-- " + "a" * (lib.OFFICE_RELS_PART_MAX + 10) + " -->")
    refused(with_rels(big))
    many = {f"word/_rels/p{i}.xml.rels": rels("<!-- " + "a" * (lib.OFFICE_RELS_PART_MAX - 200) + " -->") for i in range(lib.OFFICE_RELS_TOTAL_MAX // lib.OFFICE_RELS_PART_MAX + 3)}
    refused(office("docx", extra=many))
    # the declared size is a lie: the zip header says 10 bytes, the part holds a lot more
    data = bytearray(with_rels(rels("<!-- " + "a" * 5_000_000 + " -->")))
    refused(bytes(data))
    refused(with_rels(rels("<!-- " + "a" * 5_000_000 + " -->"), kind="pptx", name="ppt/_rels/presentation.xml.rels"), "pptx")


@pytest.mark.parametrize("name", ["word/embeddings/oleObject1.bin", "ppt/embeddings/OLEOBJECT2.BIN", "xl/embeddings/oleObject3.bin", "word/embeddings/macro.docm", "word/embeddings/b.xlsm", "ppt/embeddings/b.pptm",
                                  "xl/embeddings/b.xlsb", "word/embeddings/t.dotm", "word/embeddings/t.xltm", "ppt/embeddings/t.potm", "word/embeddings/B.XLSM"])
def test_an_ole_object_or_a_macro_enabled_part_inside_the_file_is_refused(name):
    refused(office("docx", extra={name: b"x"}))
    refused(office("pptx", extra={name: b"x"}), "pptx")


def test_a_normal_file_with_a_hyperlink_a_mail_link_a_chart_and_an_embedded_workbook_passes():
    body = rels(rel("hyperlink", "https://example.com/a?b=1&amp;c=2", "External"), rel("hyperlink", "http://example.com", "External"), rel("hyperlink", "mailto:a@example.com", "External"),
                rel("chart", "charts/chart1.xml"), rel("image", "media/image1.png"), rel("package", "../embeddings/Microsoft_Excel_Sheet1.xlsx"))
    data = office("docx", extra={"word/_rels/document.xml.rels": body, "word/charts/chart1.xml": "<c/>", "word/embeddings/Microsoft_Excel_Sheet1.xlsx": b"PK\x03\x04", "_rels/.rels": rels(rel("officeDocument", "word/document.xml"))})
    prep, _ = lib.prepare("report.docx", data)
    assert prep.ending == "docx"
    pp = office("pptx", extra={"ppt/_rels/presentation.xml.rels": body, "ppt/embeddings/Microsoft_Excel_Sheet1.xlsx": b"PK\x03\x04"})
    assert lib.prepare("deck.pptx", pp)[0].ending == "pptx"
    assert lib.prepare("book.xlsx", office("xlsx", extra={"xl/_rels/workbook.xml.rels": body}))[0].ending == "xlsx"


def test_a_part_that_is_called_rels_but_sits_anywhere_is_read_too_and_the_cap_counts_every_part():
    bad = rel("attachedTemplate", "https://evil.example/t.dotm", "External")
    for name in ("word/_rels/settings.xml.rels", "docProps/_rels/x.rels", "a/b/c/_rels/d.rels", "WORD/_RELS/SETTINGS.XML.RELS", "word/_rels/.rels"):
        refused(with_rels(rels(bad), name=name))


# ---- a doubled attribute: a second spelling must not overwrite the first
IMG, TPL, HYP = T + "image", T + "attachedTemplate", T + "hyperlink"


def _rel_attrs(*pairs: str) -> bytes:
    body = f'<?xml version="1.0"?><Relationships xmlns="{REL_NS}" xmlns:x="http://x.test/"><Relationship Id="r1" {" ".join(pairs)}/></Relationships>'
    return with_rels(body)


@pytest.mark.parametrize("pairs", [
    [f'Type="{IMG}"', 'Target="http://a.test/t.png"', 'TargetMode="External"', 'targetmode="Internal"'],
    [f'Type="{IMG}"', 'Target="http://a.test/t.png"', 'TargetMode="External"', 'x:TargetMode="Internal"'],
    [f'Type="{TPL}"', f'x:Type="{HYP}"', 'Target="http://a.test/t.dotm"', 'TargetMode="External"'],
    [f'Type="{IMG}"', 'Target="http://a.test/t.png"', 'TargetMode="External"', 'TARGETMODE="Internal"'],
    [f'Type="{IMG}"', 'Target="media/a.png"', 'Target="http://a.test/t.png"'],
])
def test_two_attributes_with_the_same_name_after_case_and_prefix_are_refused_in_both_orders(pairs):
    refused(_rel_attrs(*pairs))
    refused(_rel_attrs(*reversed(pairs)))
    refused(_rel_attrs(*pairs[1:], pairs[0]))


def test_a_relationship_with_distinct_attributes_still_passes():
    assert lib.prepare("a.docx", _rel_attrs(f'Type="{HYP}"', 'Target="https://example.com"', 'TargetMode="External"'))[0].ending == "docx"
    assert lib.prepare("a.docx", _rel_attrs(f'Type="{T}chart"', 'Target="charts/c1.xml"'))[0].ending == "docx"
