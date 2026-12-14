"""`ctx.files`: give the owner a file to download (the `files:offer` data scope).

```python
@ext.on("recording.processed")
def on_processed(ctx, event):
    md = ctx.recordings.markdown(event["recording_id"])
    ctx.files.offer("Standup notes.md", md, recording_id=event["recording_id"], note="Made by the export")
```

The file goes to the owner and nowhere else. The owner sees it on the recording's page, on the extension's page and in Activity, and downloads it from there. The extension cannot
list, read or change a file once it is offered, and it cannot see the files of another extension.

**What is allowed.** A closed list of types, chosen by the ending of the name: `pdf`, `docx`, `xlsx`, `pptx`, `csv`, `tsv`, `txt`, `md`, `json`, `ics`, `vcf`, `srt`, `vtt`, `png`, `jpg` and
`webp`. Everything else is refused. In particular:

* `html`, `htm`, `svg` and `xhtml` are **never** allowed: they run script in a browser.
* `zip` is **not allowed at first**. An Office file is a zip, and it is read only as a list of parts.
* A macro enabled Office file (a `vbaProject` part, ActiveX, a `docm`, `xlsm` or `pptm` content type) is refused, whatever the name says.
* Where a type has a signature, the first bytes must fit it. A text type must be valid UTF-8 with no NUL byte.

**What the name is.** The name is only a label for the owner. Texzel cleans it (path parts, control and direction characters, names that Windows reserves, and every dot but the last
one, so `report.exe.pdf` becomes `report_exe.pdf`) and never uses it as a path on disk. The type served to the owner comes from Texzel's own list, never from the extension.

**Limits.** 20 MB for a file (this one is fixed: the server holds a file in memory while it checks it). A new extension starts with 20 files for each day of the owner's time zone, 200 MB
of space, and 30 days to keep a file. The owner changes each of these three for each extension, with no top, and 0 means no limit (0 days: the file stays until the owner deletes it, and
`expires_at` is then `None`). The limits are the same on the server and in the test harness.
"""

from __future__ import annotations

import io
import json
import re
import struct
import unicodedata
import xml.parsers.expat as expat
import zipfile
from dataclasses import dataclass
from typing import Any

from .errors import FileBadContent, FileFull, FileLimitReached, FileNotAllowed, FileTooBig, FileTypeNotAllowed, Refused, TryAgain

__all__ = ["Files", "Offered", "Prepared", "TYPES", "check_content", "clean_name", "prepare"]

ROUTE = "/api/v1/ext-files/offer"
RENDER_ROUTE = "/api/v1/ext-files/render"
RENDER_MAX_CHARS = 200_000
SCOPE = "files:offer"
MAX_BYTES = 20 * 1024 * 1024
MAX_STEM = 100  # characters of the name before the ending
MAX_NOTE = 300
# The defaults for a new extension. The owner changes each of them for each extension: no top, and 0 means no limit (for the days, 0 means that files are kept until the owner deletes them).
DEFAULT_FILES_PER_DAY = 20
DEFAULT_SPACE_BYTES = 200 * 1024 * 1024  # for each extension, all its files together
KEEP_DEFAULT_DAYS = 30

# An Office file is read as a list only (never unpacked): at most this many parts, and this much declared size.
OFFICE_MAX_PARTS = 2000
OFFICE_MAX_UNPACKED = 200 * 1024 * 1024
OFFICE_TYPES_PART_MAX = 512 * 1024  # the one small part that names the content types is read, with this cap
OFFICE_RELS_PART_MAX = 256 * 1024  # each .rels part (the list of links of a part) is read with this cap, counted on the bytes that come out
OFFICE_RELS_TOTAL_MAX = 1024 * 1024  # and all .rels parts together with this cap
_MACRO_PART_ENDINGS = (".xlsm", ".docm", ".pptm", ".xlsb", ".dotm", ".xltm", ".potm")
_LINK_SCHEMES = ("http://", "https://", "mailto:")

# ending -> (content type that Texzel serves, group)
TYPES: dict[str, tuple[str, str]] = {
    "pdf": ("application/pdf", "pdf"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "office"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "office"),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "office"),
    "csv": ("text/csv", "text"),
    "tsv": ("text/tab-separated-values", "text"),
    "txt": ("text/plain", "text"),
    "md": ("text/markdown", "text"),
    "json": ("application/json", "json"),
    "ics": ("text/calendar", "ics"),
    "vcf": ("text/vcard", "vcf"),
    "srt": ("application/x-subrip", "text"),
    "vtt": ("text/vtt", "vtt"),
    "png": ("image/png", "png"),
    "jpg": ("image/jpeg", "jpg"),
    "webp": ("image/webp", "webp"),
}
_ALIASES = {"jpeg": "jpg", "markdown": "md"}  # the ending that is the same type: the label is changed to the one on the list
_NEVER = {"html": "Web pages can run script in a browser.", "htm": "Web pages can run script in a browser.", "xhtml": "Web pages can run script in a browser.",
          "svg": "An SVG picture can run script in a browser.", "zip": "A zip file is not allowed yet."}
_MAIN_PART = {"docx": ("word/document.xml", "wordprocessingml.document.main+xml"), "xlsx": ("xl/workbook.xml", "spreadsheetml.sheet.main+xml"),
              "pptx": ("ppt/presentation.xml", "presentationml.presentation.main+xml")}
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_REPLACED = set('<>:"|?*')
_CUT = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}  # control, direction and other format characters, and unused code points
_EXEC_ENDINGS = (".exe", ".dll", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".scr", ".com", ".msi", ".hta", ".lnk", ".sh", ".py", ".so", ".dylib", ".class")
_WORDS = {
    "not_allowed": "This extension may not offer files. Add files:offer to permissions.data.",
    "too_big": f"The file is over {MAX_BYTES // (1024 * 1024)} MB.",
    "type_not_allowed": "This type of file is not allowed.",
    "bad_content": "The content of the file does not fit its type.",
    "too_many": "This extension made too many files today.",
    "full": "This extension uses all of its space for files.",
}


@dataclass(frozen=True)
class Prepared:
    """A file that passed the checks: the clean label, the ending, and the content type that Texzel serves for it."""

    label: str
    ending: str
    content_type: str
    size: int


@dataclass(frozen=True)
class Offered:
    """What `ctx.files.offer` gives back."""

    id: str
    name: str
    content_type: str
    size: int
    expires_at: str | None  # None when the owner keeps the files of this extension until the owner deletes them
    recording_id: str | None = None


def types_text() -> str:
    return ", ".join(TYPES)


# ---------------------------------------------------------------- the name
def clean_name(name: Any) -> tuple[str, str]:
    """The label and the ending (without the dot) for a name that an extension gave. Raises `Refused` when the name is not text, and `FileTypeNotAllowed` when the ending is not on the
    list. The label has no path part, no control or direction character, no character that Windows forbids, no reserved Windows name and no dot before the last one."""
    if not isinstance(name, str) or not name.strip():
        raise Refused("The name must be text and cannot be empty.")
    s = unicodedata.normalize("NFKC", name)  # a full width dot or a letter in a box becomes a plain one before any rule below
    parts = [p for p in re.split(r"[\\/]+", s) if p.strip()]
    s = parts[-1] if parts else ""
    out: list[str] = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat in _CUT:
            continue
        out.append("_" if ch in _REPLACED else " " if cat == "Zs" else ch)
    s = re.sub(r" +", " ", "".join(out)).rstrip(" .").lstrip(" ")
    stem, dot, ending = s.rpartition(".")
    if not dot:  # no dot at all: no ending
        stem, ending = s, ""
    ending = ending.strip().lower()
    ending = _ALIASES.get(ending, ending)
    if ending not in TYPES:
        why = _NEVER.get(ending)
        raise FileTypeNotAllowed((why + " " if why else "") + f"Name the file with one of these endings: {types_text()}.")
    stem = re.sub(r"[ .]+$", "", stem.replace(".", "_")).lstrip(" _.") or "file"
    stem = stem[:MAX_STEM].strip(" .") or "file"
    if stem.upper() in _RESERVED:
        stem = "_" + stem
    return f"{stem}.{ending}", ending


# ---------------------------------------------------------------- the content
def _text(data: bytes) -> str:
    if b"\x00" in data:
        raise FileBadContent("A text file cannot hold a NUL byte.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise FileBadContent("A text file must be UTF-8.") from e


class _Stop(Exception):
    pass


def _local(name: str) -> str:
    return name.rsplit(":", 1)[-1].lower()


def _check_rels(ending: str, raw: bytes) -> None:
    """One `.rels` part: a list of links. A link to another computer is refused, except a plain hyperlink (http, https or mailto): Word fetches a remote template when the owner opens the
    file, and the template can hold macros. The part is parsed with expat: no DTD and no entity is accepted, the names are matched whatever their case or prefix, and a part that cannot
    be parsed is refused."""
    bad = f"The {ending} file links to something outside the file or holds an embedded object. This is not allowed."

    def start(name: str, flat: list) -> None:
        if _local(name) != "relationship":
            return
        keys = [_local(k) for k in flat[0::2]]
        if len(set(keys)) != len(keys):  # two spellings of one name: Office reads only one of them, so which one wins must never matter
            raise _Stop
        a = dict(zip(keys, flat[1::2]))
        kind = a.get("type", "").strip().lower().rsplit("/", 1)[-1]
        target = a.get("target", "")
        if kind in ("oleobject", "attachedtemplate"):
            raise _Stop
        if a.get("targetmode", "").strip().lower() == "external":
            t = target.strip().lower()
            if kind != "hyperlink" or any(ord(c) < 32 or ord(c) == 127 for c in target) or not t.startswith(_LINK_SCHEMES):
                raise _Stop

    def refuse(*_a) -> None:
        raise _Stop

    p = expat.ParserCreate()
    p.ordered_attributes = True
    p.StartElementHandler = start
    p.StartDoctypeDeclHandler = refuse
    p.EntityDeclHandler = refuse
    p.ExternalEntityRefHandler = refuse
    p.SkippedEntityHandler = refuse
    p.UseForeignDTD(False)
    try:
        p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    except AttributeError:
        pass
    try:
        p.Parse(raw, True)
    except _Stop as e:
        raise FileBadContent(bad) from e
    except (expat.ExpatError, ValueError, LookupError, RecursionError, UnicodeError) as e:
        raise FileBadContent(f"The {ending} file has a list of links that cannot be read.") from e


def _office(ending: str, data: bytes) -> None:
    """Read an Office file as a list of its parts, and never unpack it. Raises `FileBadContent`."""
    if not data.startswith(b"PK\x03\x04"):
        raise FileBadContent(f"A {ending} file must start as a zip file does.")
    at = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if at < 0 or len(data) < at + 22:
        raise FileBadContent(f"The {ending} file has no list of parts.")
    count = struct.unpack("<H", data[at + 10:at + 12])[0]
    if count == 0xFFFF or count > OFFICE_MAX_PARTS:
        raise FileBadContent(f"The {ending} file has more than {OFFICE_MAX_PARTS} parts.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OverflowError, RuntimeError) as e:
        raise FileBadContent(f"The {ending} file is not a valid zip file.") from e
    if len(infos) > OFFICE_MAX_PARTS:
        raise FileBadContent(f"The {ending} file has more than {OFFICE_MAX_PARTS} parts.")
    names: set[str] = set()
    lowered: set[str] = set()
    total = 0
    for info in infos:
        n = info.filename
        low = n.lower()
        if not n or n.startswith("/") or "\\" in n or "\x00" in n or ".." in n.split("/") or low in lowered:
            raise FileBadContent(f"The {ending} file has a part with a name that is not allowed.")
        if info.flag_bits & 0x1:
            raise FileBadContent(f"The {ending} file has an encrypted part.")
        base = low.rsplit("/", 1)[-1]
        if base.startswith(("vbaproject", "vbadata")) or "/activex/" in "/" + low or low.endswith(_EXEC_ENDINGS):
            raise FileBadContent(f"The {ending} file holds macros, ActiveX or a program. These are not allowed.")
        if base.startswith("oleobject") or low.endswith(_MACRO_PART_ENDINGS):
            raise FileBadContent(f"The {ending} file holds an embedded object or a macro enabled file. These are not allowed.")
        total += info.file_size
        if total > OFFICE_MAX_UNPACKED:
            raise FileBadContent(f"The {ending} file is over {OFFICE_MAX_UNPACKED // (1024 * 1024)} MB when it is opened.")
        names.add(n)
        lowered.add(low)
    part, kind = _MAIN_PART[ending]
    if "[Content_Types].xml" not in names or part not in names:
        raise FileBadContent(f"The {ending} file has no {part}. It is not a real {ending} file.")
    info = zf.getinfo("[Content_Types].xml")
    if info.file_size > OFFICE_TYPES_PART_MAX:
        raise FileBadContent(f"The {ending} file has a list of content types that is too big.")
    try:
        with zf.open(info) as f:  # the one part that is read, with a cap
            text = f.read(OFFICE_TYPES_PART_MAX + 1).decode("utf-8", "replace").lower()
    except (zipfile.BadZipFile, NotImplementedError, ValueError, RuntimeError, OSError, EOFError) as e:
        raise FileBadContent(f"The {ending} file has a list of content types that cannot be read.") from e
    if len(text) > OFFICE_TYPES_PART_MAX or "macroenabled" in text or "vbaproject" in text:
        raise FileBadContent(f"The {ending} file is macro enabled, or its content types are too big. Macro enabled files are not allowed.")
    if kind not in text:
        raise FileBadContent(f"The content types of the file do not say that it is a {ending} file.")
    spent = 0
    for info in infos:  # every list of links, with a cap for each and for all of them. Only the bytes that really come out are counted.
        if not info.filename.lower().endswith(".rels"):
            continue
        try:
            with zf.open(info) as f:
                raw = f.read(OFFICE_RELS_PART_MAX + 1)
        except (zipfile.BadZipFile, NotImplementedError, ValueError, RuntimeError, OSError, EOFError) as e:
            raise FileBadContent(f"The {ending} file has a list of links that cannot be read.") from e
        spent += len(raw)
        if len(raw) > OFFICE_RELS_PART_MAX or spent > OFFICE_RELS_TOTAL_MAX:
            raise FileBadContent(f"The {ending} file has lists of links that are too big.")
        _check_rels(ending, raw)


def check_content(ending: str, data: bytes) -> None:
    """The first bytes and the shape of the content must fit the type. Raises `FileBadContent`."""
    group = TYPES[ending][1]
    if group == "pdf":
        if not data.startswith(b"%PDF-"):
            raise FileBadContent("A PDF file must start with %PDF-.")
    elif group == "png":
        if not (data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR"):
            raise FileBadContent("This is not a PNG picture.")
    elif group == "jpg":
        if not data.startswith(b"\xff\xd8\xff"):
            raise FileBadContent("This is not a JPEG picture.")
    elif group == "webp":
        if not (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
            raise FileBadContent("This is not a WebP picture.")
    elif group == "office":
        _office(ending, data)
    else:
        text = _text(data)
        head = text.lstrip()[:20].upper()
        if group == "json":
            try:
                json.loads(text)
            except (ValueError, RecursionError) as e:
                raise FileBadContent("A json file must hold valid JSON.") from e
        elif group == "ics" and not head.startswith("BEGIN:VCALENDAR"):
            raise FileBadContent("An ics file must start with BEGIN:VCALENDAR.")
        elif group == "vcf" and not head.startswith("BEGIN:VCARD"):
            raise FileBadContent("A vcf file must start with BEGIN:VCARD.")
        elif group == "vtt" and not head.startswith("WEBVTT"):
            raise FileBadContent("A vtt file must start with WEBVTT.")


def as_bytes(data: Any) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise Refused("The data must be bytes or text.")


def prepare(name: Any, data: Any, content_type: Any = None) -> tuple[Prepared, bytes]:
    """Every check of the type, the size and the content, the same on the server and in the test harness. Returns the label, the type and the bytes. Raises one of the file errors."""
    label, ending = clean_name(name)
    raw = as_bytes(data)
    if not raw:
        raise Refused("The file is empty.")
    if len(raw) > MAX_BYTES:
        raise FileTooBig(f"The file is over {MAX_BYTES // (1024 * 1024)} MB.")
    served = TYPES[ending][0]
    if content_type is not None:
        if not isinstance(content_type, str) or content_type.split(";")[0].strip().lower() != served:
            raise FileTypeNotAllowed(f"The content type does not fit the name. A .{ending} file is {served}.")
    check_content(ending, raw)
    return Prepared(label, ending, served, len(raw)), raw


def check_note(note: Any) -> str:
    if not isinstance(note, str):
        raise Refused("The note must be text.")
    clean = "".join(ch for ch in note if unicodedata.category(ch) not in _CUT or ch in "\n\t")
    if len(clean) > MAX_NOTE:
        raise Refused(f"The note is over {MAX_NOTE} characters.")
    return clean.strip()


# ---------------------------------------------------------------- the call
class Files:
    """`ctx.files` (the `files:offer` data scope). One method, `offer`."""

    def __init__(self, api: Any):
        self.api = api

    def offer(self, name: str, data: bytes | str, content_type: str | None = None, recording_id: str | None = None, note: str = "") -> Offered:
        """Give the owner a file. `name` is a label; its ending picks the type (see the list in `texzel_ext.files`). `data` is bytes, or text (sent as UTF-8). `content_type` is
        optional, and must fit the ending when it is given. `recording_id` ties the file to a recording that this extension may read; the file then follows that recording's
        rules (Trash, the privacy guardrail, purge). `note` is a short line for the owner.

        Raises, all of them with plain words:

        * `FileNotAllowed`: no `files:offer`, a recording that this extension may not read, or the owner removed or paused it. Do not retry.
        * `FileTooBig`: over 20 MB.
        * `FileTypeNotAllowed`: the ending is not on the list (html, svg and zip never are), or the content type does not fit it.
        * `FileBadContent`: the first bytes, the text or the parts of an Office file do not fit the type, or the Office file holds macros.
        * `FileLimitReached`: too many files today. `resets_at` says when the next day starts.
        * `FileFull`: the space of this extension is used. Files go away after a time, and the owner can delete them.
        """
        prep, raw = prepare(name, data, content_type)
        params: dict[str, str] = {"name": prep.label}
        if recording_id is not None:
            if not isinstance(recording_id, str) or not recording_id.strip() or len(recording_id) > 64:
                raise Refused("recording_id must be the id of a recording.")
            params["recording_id"] = recording_id
        if note:
            params["note"] = check_note(note)
        r = self.api.post(ROUTE, params=params, content=raw, headers={"content-type": "application/octet-stream"})
        if r.status_code != 200:
            raise _error_of(r)
        return _offered(r)

    def offer_pdf(self, name: str, markdown: str, recording_id: str | None = None, note: str = "") -> Offered:
        """Turn Markdown into a PDF on the server and give it to the owner. The server uses the PDF writer that it already has, so no library goes in your package. `name` must end
        in `.pdf`. The Markdown may hold headings, paragraphs, bullet and numbered lists, block quotes, code blocks and rules (up to 200,000 characters). Tables, pictures and raw HTML
        are not drawn: they stay as text. The file then goes the same way as one from `offer`: the same limits, the same types, the same errors. There is no call for a Word file:
        the server has no library for it, so make a `.docx` yourself (see the docs) and give it with `offer`."""
        if not isinstance(markdown, str) or not markdown.strip():
            raise Refused("The Markdown must be text and cannot be empty.")
        if len(markdown) > RENDER_MAX_CHARS:
            raise FileTooBig(f"The Markdown is over {RENDER_MAX_CHARS} characters.")
        label, ending = clean_name(name)
        if ending != "pdf":
            raise FileTypeNotAllowed("offer_pdf makes a PDF. Name the file with the ending .pdf.")
        body: dict[str, Any] = {"name": label, "markdown": markdown}
        if recording_id is not None:
            if not isinstance(recording_id, str) or not recording_id.strip() or len(recording_id) > 64:
                raise Refused("recording_id must be the id of a recording.")
            body["recording_id"] = recording_id
        if note:
            body["note"] = check_note(note)
        r = self.api.post(RENDER_ROUTE, json=body)
        if r.status_code != 200:
            raise _error_of(r)
        return _offered(r)


def _offered(r) -> Offered:
    try:
        j = r.json()
        return Offered(str(j["id"]), str(j["name"]), str(j["content_type"]), int(j["size"]), None if j.get("expires_at") is None else str(j["expires_at"]), j.get("recording_id"))
    except (ValueError, KeyError, TypeError) as e:
        raise TryAgain("The server sent an answer that Texzel could not read.") from e


def _error_of(r) -> Exception:
    """The SDK error for an answer of the server. The server writes its own plain words, so the text is safe to show."""
    try:
        j = r.json()
        if not isinstance(j, dict):
            j = {}
    except ValueError:
        j = {}
    code = str(j.get("error", ""))
    text = str(j.get("message", ""))[:300]
    if code == "too_big" or r.status_code == 413:
        return FileTooBig(text or _WORDS["too_big"])
    if code == "type_not_allowed" or r.status_code == 415:
        return FileTypeNotAllowed(text or _WORDS["type_not_allowed"])
    if code == "bad_content":
        return FileBadContent(text or _WORDS["bad_content"])
    if code == "too_many" or r.status_code == 429:
        after = j.get("after")
        return FileLimitReached(text or _WORDS["too_many"], after=int(after) if isinstance(after, (int, float)) and not isinstance(after, bool) else 3600, resets_at=str(j.get("resets_at", "")))
    if code == "full" or r.status_code == 507:
        return FileFull(text or _WORDS["full"])
    if code in ("not_allowed", "no_recording", "recording_not_allowed", "paused") or r.status_code in (403, 404):
        return FileNotAllowed(text or _WORDS["not_allowed"])
    if r.status_code == 422:
        return Refused(text or "The request was refused.")
    if r.status_code >= 500:
        return TryAgain(f"The server answered {r.status_code}.")
    return Refused(text or f"The server refused the request ({r.status_code}).")
