"""vCard helpers: read and write the name, e-mail addresses, phone numbers and organisation of a contact (vCard 2.1, 3.0 and 4.0 in, 4.0 out).

`parse` reads text that may come from anyone. It has limits (5 MB of text, 5,000 cards, 10,000 characters in a line, 50 addresses and 50 numbers on a card), it never
fetches a photo or a link, and it ignores every property that it does not list. `write` escapes the text, so a name with a line break cannot add a property.

```python
from texzel_ext import vcard

people = vcard.parse(open_text)                    # [Contact(name="Priya Rao", emails=(Labeled("priya@example.com", "work"),), ...)]
text = vcard.write([vcard.Contact(name="Priya Rao", emails=(vcard.Labeled("priya@example.com", "work"),))])
```
"""

from __future__ import annotations

import quopri
import re
from dataclasses import dataclass

__all__ = ["Contact", "Labeled", "VCardTooBig", "parse", "write"]

MAX_BYTES = 5_000_000
MAX_CARDS = 5000
MAX_LINE = 10_000
MAX_LABELED = 50
_KINDS = {"work", "home", "cell", "mobile", "fax", "pager", "voice", "text", "other", "main"}
_NOT_KINDS = {"pref", "voice", "internet", "text", "textphone", "video", "msg", "bbs", "modem", "car", "isdn", "pcs", "x400"}


class VCardTooBig(ValueError):
    """The text is too big to read."""


@dataclass(frozen=True)
class Labeled:
    """An address or a number, with its kind in lowercase (`work`, `home`, `cell`) or empty."""

    value: str
    kind: str = ""


@dataclass(frozen=True)
class Contact:
    """A contact. `name` is the full name (`FN`), `given` and `family` come from `N`."""

    name: str = ""
    given: str = ""
    family: str = ""
    emails: tuple[Labeled, ...] = ()
    phones: tuple[Labeled, ...] = ()
    organisation: str = ""
    title: str = ""


def _unfold(text: str) -> list[str]:
    """The logical lines of a vCard text: a line that starts with a space or a tab goes on the line before, and in vCard 2.1 a quoted-printable line that ends in `=`
    goes on with the next one. The pieces of a line are joined once, and a line over the limit stops the read at once, so a flood of short pieces costs nothing extra."""
    lines: list[str] = []
    parts: list[str] = []
    size = 0
    qp = False

    def close() -> None:
        if parts:
            lines.append("".join(parts))
            parts.clear()

    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and parts:
            piece = raw[1:]
        elif parts and qp and parts[-1].endswith("="):
            parts[-1] = parts[-1][:-1]  # a soft line break of vCard 2.1
            piece = raw
        else:
            close()
            piece, size = raw, 0
            qp = bool(re.search(r"QUOTED-PRINTABLE", raw.split(":", 1)[0], re.I))
        size += len(piece)
        if size > MAX_LINE:
            raise VCardTooBig("This contact file has a line of more than 10,000 characters, so Texzel does not read it.")
        parts.append(piece)
    close()
    return lines


def _split_unescaped(value: str, sep: str) -> list[str]:
    out, cur, i = [], [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            cur.append(value[i:i + 2])
            i += 2
            continue
        if ch == sep:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: "\n" if m.group(1) in "nN" else m.group(1), value).strip()


def _head(line: str) -> tuple[str, dict[str, list[str]], str] | None:
    """(property name, parameters, value) of a content line, or None."""
    in_quote, cut = False, -1
    for i, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == ":" and not in_quote:
            cut = i
            break
    if cut < 1:
        return None
    left, value = line[:cut], line[cut + 1:]
    pieces = _split_quoted(left)
    name = pieces[0].split(".")[-1].upper()
    params: dict[str, list[str]] = {}
    for p in pieces[1:]:
        k, sep, v = p.partition("=")
        key, vals = (k.upper(), v) if sep else ("TYPE", k)  # vCard 2.1 writes `TEL;WORK;VOICE:`
        params.setdefault(key, []).extend(x.strip('"').lower() if key == "TYPE" else x.strip('"') for x in vals.split(","))
    return name, params, value


def _split_quoted(text: str) -> list[str]:
    out, cur, q = [], [], False
    for ch in text:
        if ch == '"':
            q = not q
        if ch == ";" and not q:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _kind(params: dict[str, list[str]]) -> str:
    for t in params.get("TYPE", []):
        t = t.lower()
        if t in _KINDS and t not in _NOT_KINDS:
            return "cell" if t == "mobile" else t
    return ""


def _decode(value: str, params: dict[str, list[str]]) -> str:
    if any(e.upper() == "QUOTED-PRINTABLE" for e in params.get("ENCODING", [])):
        charset = (params.get("CHARSET") or ["utf-8"])[0]
        try:
            return quopri.decodestring(value.encode("latin-1", "replace")).decode(charset, "replace")
        except (LookupError, ValueError):
            return value
    return value


def parse(text: str) -> list[Contact]:
    """The contacts in a vCard text. Text with no card gives an empty list. Raises `VCardTooBig` when a limit is passed."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if len(text) > MAX_BYTES:
        raise VCardTooBig("This contact file is larger than 5 MB, so Texzel does not read it.")
    cards: list[Contact] = []
    cur: dict | None = None
    for line in _unfold(text):
        if len(line) > MAX_LINE:
            raise VCardTooBig("This contact file has a line of more than 10,000 characters, so Texzel does not read it.")
        head = _head(line)
        if head is None:
            continue
        name, params, value = head
        if name == "BEGIN" and value.strip().upper() == "VCARD":
            cur = {"fn": "", "given": "", "family": "", "emails": [], "phones": [], "org": "", "title": ""}
        elif name == "END" and value.strip().upper() == "VCARD":
            if cur is not None:
                cards.append(_card(cur))
                if len(cards) > MAX_CARDS:
                    raise VCardTooBig("This contact file has more than 5,000 contacts, so Texzel does not read it.")
            cur = None
        elif cur is not None:
            value = _decode(value, params)
            if name == "FN":
                cur["fn"] = cur["fn"] or _unescape(value)
            elif name == "N":
                parts = _split_unescaped(value, ";")
                cur["family"], cur["given"] = (_unescape(parts[0]) if parts else ""), (_unescape(parts[1]) if len(parts) > 1 else "")
            elif name == "EMAIL" and len(cur["emails"]) < MAX_LABELED and _unescape(value):
                cur["emails"].append(Labeled(_unescape(value), _kind(params)))
            elif name == "TEL" and len(cur["phones"]) < MAX_LABELED and _unescape(value):
                cur["phones"].append(Labeled(_unescape(value).removeprefix("tel:").removeprefix("TEL:"), _kind(params)))
            elif name == "ORG":
                cur["org"] = cur["org"] or _unescape(_split_unescaped(value, ";")[0])
            elif name == "TITLE":
                cur["title"] = cur["title"] or _unescape(value)
    return cards


def _card(c: dict) -> Contact:
    name = c["fn"] or " ".join(x for x in (c["given"], c["family"]) if x)
    return Contact(name, c["given"], c["family"], tuple(c["emails"]), tuple(c["phones"]), c["org"], c["title"])


def _esc(value: str) -> str:
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))
    return value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def _fold(line: str) -> str:
    """Fold a line at 75 bytes, without cutting a character."""
    raw, out = line.encode("utf-8"), []
    while len(raw) > 75:
        cut = 75 if not out else 74
        while cut and (raw[cut] & 0xC0) == 0x80:
            cut -= 1
        out.append(raw[:cut].decode("utf-8"))
        raw = raw[cut:]
    out.append(raw.decode("utf-8"))
    return "\r\n ".join(out)


def _type(kind: str) -> str:
    return f";TYPE={kind}" if re.fullmatch(r"[a-z]{1,20}", kind or "") else ""


def write(contacts: list[Contact]) -> str:
    """The contacts as vCard 4.0 text. Every value is escaped, and a line is folded at 75 bytes."""
    out: list[str] = []
    for c in contacts:
        lines = ["BEGIN:VCARD", "VERSION:4.0", f"FN:{_esc(c.name or ' '.join(x for x in (c.given, c.family) if x))}"]
        if c.given or c.family:
            lines.append(f"N:{_esc(c.family)};{_esc(c.given)};;;")
        if c.organisation:
            lines.append(f"ORG:{_esc(c.organisation)}")
        if c.title:
            lines.append(f"TITLE:{_esc(c.title)}")
        lines += [f"EMAIL{_type(e.kind)}:{_esc(e.value)}" for e in c.emails]
        lines += [f"TEL{_type(p.kind)}:{_esc(p.value)}" for p in c.phones]
        lines.append("END:VCARD")
        out += [_fold(ln) for ln in lines]
    return "".join(ln + "\r\n" for ln in out)
