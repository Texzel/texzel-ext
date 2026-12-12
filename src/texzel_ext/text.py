"""Text helpers: Markdown to safe HTML, HTML to plain text or Markdown, and Markdown to a simple list of blocks.

The text may come from anywhere, so each helper has a size limit, a depth limit and no way to run anything. Raw HTML in Markdown is escaped, a link with an unsafe
scheme (`javascript:`, `data:`, `vbscript:`, `file:` and the like) is written as plain text, and the HTML readers never fetch a page or an image.

```python
from texzel_ext import text

html = text.to_html("# Title\\n\\n<script>x</script> and [a link](https://example.com)")
plain = text.to_plain("<p>Hello <b>world</b></p>")
blocks = text.to_blocks("- [ ] Call Priya")        # [Block(type="todo", text="Call Priya", checked=False)]
```
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import quote

from bs4 import BeautifulSoup, Comment, NavigableString, Tag
from markdown_it import MarkdownIt

from .errors import Refused

__all__ = ["Block", "to_blocks", "to_html", "to_markdown", "to_plain"]

MAX_MARKDOWN_CHARS = 50_000
MAX_HTML_CHARS = 500_000
MAX_DEPTH = 50
SAFE_SCHEMES = frozenset({"http", "https", "mailto", "tel"})
_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):")


def _checked(value: object, limit: int, what: str) -> str:
    if not isinstance(value, str):
        raise Refused(f"The {what} must be text.")
    if len(value) > limit:
        raise Refused(f"The {what} is longer than {limit:,} characters, so Texzel does not read it.")
    return value


def safe_url(url: str) -> bool:
    """A link may be written as a link only when it is relative or its scheme is http, https, mailto or tel. Control characters and spaces inside the scheme are
    dropped first, as a browser does (`java\\nscript:` is `javascript:`)."""
    flat = re.sub(r"[\x00-\x20\x7f-\x9f​-‏ - ⁠﻿]", "", url).lower()
    m = _SCHEME.match(flat)
    return m is None or m.group(1) in SAFE_SCHEMES


def _markdown() -> MarkdownIt:
    md = MarkdownIt("js-default")  # `html` is off in this preset, so raw HTML is escaped
    md.validateLink = safe_url
    return md


_MD = _markdown()


def to_html(md: str) -> str:
    """Markdown to HTML that is safe to show. Raw HTML in the text is escaped (`<script>` comes out as `&lt;script&gt;`), and a link or an image with an unsafe scheme
    stays plain text. Headings, emphasis, lists, quotes, code, tables and strikethrough work. The text may have up to 50,000 characters and 100 levels of nesting."""
    return _MD.render(_checked(md, MAX_MARKDOWN_CHARS, "text"))


_DROP = ("script", "style", "head", "template", "noscript", "iframe", "object", "embed", "svg", "math", "title")
_PARAGRAPHS = ("p", "div", "section", "article", "header", "footer", "main", "aside", "nav", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "hr",
               "form", "fieldset", "figure", "figcaption", "dl", "address", "details")
_LINES = ("li", "tr", "dt", "dd", "summary", "thead", "tbody", "tfoot")


def _soup(html: str) -> BeautifulSoup:
    soup = BeautifulSoup(_checked(html, MAX_HTML_CHARS, "HTML"), "html.parser")
    for tag in soup(_DROP):
        tag.decompose()
    return soup


class _Plain(HTMLParser):
    """Reads HTML once, from start to end, and keeps only the text that a reader sees. It builds no tree, so its time grows with the length of the text and not with the
    depth. A mark `\\x01` is a line end, `\\x02` a blank line and `\\x03` a line break of the page. `to_plain` turns runs of marks into newlines."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0  # inside a tag whose content nobody sees (script, style, head)
        self.pre = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _DROP:
            self.skip += 1
        elif tag == "br":
            self.out.append("\x03")
        elif tag in _PARAGRAPHS:
            self.out.append("\x02")
        elif tag in _LINES:
            self.out.append("\x01- " if tag == "li" else "\x01")
        if tag == "pre":
            self.pre += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in _DROP:
            self.skip = max(0, self.skip - 1)
        elif tag in _PARAGRAPHS:
            self.out.append("\x02")
        elif tag in _LINES:
            self.out.append("\x01")
        if tag == "pre":
            self.pre = max(0, self.pre - 1)

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.out.append(data.replace("\x01", "").replace("\x02", "").replace("\x03", "") if self.pre else re.sub(r"\s+", " ", data.replace("\x01", "").replace("\x02", "").replace("\x03", "")))


_MARKS = re.compile(r"[ \t]*[\x01\x02\x03](?:[ \t]*[\x01\x02\x03])*[ \t]*")


def _newlines(m: re.Match) -> str:
    run = m.group(0)
    return "\n\n" if "\x02" in run or run.count("\x03") > 1 else "\n"


def to_plain(html: str) -> str:
    """HTML to plain text for an email body or a web page. Scripts, styles and comments are dropped, a line break or a block ends a line, a list item starts with
    `- `, and runs of space are one space. The HTML may have up to 500,000 characters. It is read in one pass, so a page with very deep nesting is as fast as any other.
    Nothing is fetched."""
    reader = _Plain()
    try:
        reader.feed(_checked(html, MAX_HTML_CHARS, "HTML"))
        reader.close()
    except (AssertionError, ValueError, RecursionError):
        raise Refused("Texzel could not read this HTML.") from None
    out = _MARKS.sub(_newlines, "".join(reader.out))
    return re.sub(r"[ \t]+", " ", out).replace("\xa0", " ").strip()


_ESCAPE = re.compile(r"([\\`*_\[\]<>])")


def _esc(s: str) -> str:
    return _ESCAPE.sub(r"\\\1", s)


def _href(url: str) -> str:
    return quote(url.strip(), safe="/:?#&=+%@~,;!*$'")  # the characters that end a Markdown link, `(` `)` and space, are encoded


def _inline(node: Tag, depth: int) -> str:
    return "".join(_md(c, depth + 1) for c in node.children)


def _md(node, depth: int = 0) -> str:  # noqa: C901 - one branch for each kind of tag
    if isinstance(node, Comment):
        return ""
    if isinstance(node, NavigableString):
        return _esc(re.sub(r"\s+", " ", str(node)))
    if not isinstance(node, Tag):
        return ""
    if depth > MAX_DEPTH:
        return _esc(re.sub(r"\s+", " ", node.get_text()))
    name = node.name
    if name in _DROP:
        return ""
    if name in ("h1", "h2", "h3", "h4", "h5", "h6"):
        return f"\n\n{'#' * int(name[1])} {_inline(node, depth).strip()}\n\n"
    if name in ("strong", "b"):
        inner = _inline(node, depth).strip()
        return f"**{inner}**" if inner else ""
    if name in ("em", "i"):
        inner = _inline(node, depth).strip()
        return f"*{inner}*" if inner else ""
    if name in ("del", "s", "strike"):
        inner = _inline(node, depth).strip()
        return f"~~{inner}~~" if inner else ""
    if name == "code":
        return f"`{node.get_text().replace('`', '')}`"
    if name == "pre":
        return f"\n\n```\n{node.get_text().rstrip(chr(10)).replace('```', '` ` `')}\n```\n\n"
    if name == "br":
        return "  \n"
    if name == "hr":
        return "\n\n---\n\n"
    if name == "a":
        label = _inline(node, depth).strip()
        href = node.get("href")
        if isinstance(href, str) and href.strip() and safe_url(href) and label:
            return f"[{label}]({_href(href)})"
        return label
    if name == "img":
        alt = _esc(str(node.get("alt") or ""))
        src = node.get("src")
        if isinstance(src, str) and src.lower().startswith(("http://", "https://")) and safe_url(src):
            return f"![{alt}]({_href(src)})"
        return alt
    if name in ("ul", "ol"):
        rows = []
        for n, li in enumerate((c for c in node.children if isinstance(c, Tag) and c.name == "li"), 1):
            mark = f"{n}. " if name == "ol" else "- "
            body = _inline(li, depth).strip().replace("\n\n", "\n").replace("\n", "\n" + " " * len(mark))
            rows.append(mark + body)
        return "\n\n" + "\n".join(rows) + "\n\n"
    if name == "blockquote":
        body = _inline(node, depth).strip()
        return "\n\n" + "\n".join("> " + ln for ln in body.splitlines()) + "\n\n"
    if name == "tr":
        cells = [_inline(c, depth).strip() for c in node.children if isinstance(c, Tag) and c.name in ("td", "th")]
        return " | ".join(cells) + "\n"
    if name in ("table", "thead", "tbody", "tfoot"):
        return "\n\n" + _inline(node, depth).strip() + "\n\n"
    if name in ("p", "div", "section", "article", "header", "footer", "main", "aside", "nav", "figure", "figcaption", "dl", "dt", "dd", "address", "details", "summary", "form"):
        return "\n\n" + _inline(node, depth).strip() + "\n\n"
    return _inline(node, depth)


def to_markdown(html: str) -> str:
    """HTML to Markdown for an email body or a web page. Headings, emphasis, links, images, lists, quotes, code and tables of text come through. Scripts and styles
    are dropped. A link whose scheme is not http, https, mailto or tel keeps only its text, and an image is kept only for an http or https address (otherwise its
    alt text stays). The HTML may have up to 500,000 characters, and nesting deeper than 50 levels is read as plain text. Nothing is fetched."""
    out = _md(_soup(html))
    return re.sub(r"\n{3,}", "\n\n", out).strip()


@dataclass(frozen=True)
class Block:
    """One block of a Markdown text. `type` is `heading` (with `level` 1 to 6), `paragraph`, `quote`, `bullet`, `number` and `todo` (with `level` for the depth of the
    list from 0, and `checked` for a todo), `code` (with `language`) or `divider`. `text` is plain: no emphasis marks, and a link is `label (address)`."""

    type: str
    text: str = ""
    level: int = 0
    checked: bool | None = None
    language: str = ""

    def to_dict(self) -> dict:
        """The block as a plain dict. `level`, `checked` and `language` are there only when they mean something."""
        out: dict = {"type": self.type, "text": self.text}
        if self.level:
            out["level"] = self.level
        if self.checked is not None:
            out["checked"] = self.checked
        if self.language:
            out["language"] = self.language
        return out


_TODO = re.compile(r"^\[( |x|X)\]\s+")


def _plain(token) -> str:
    out: list[str] = []
    href = ""
    label_at = 0
    for ch in token.children or []:
        if ch.type in ("text", "code_inline"):
            out.append(ch.content)
        elif ch.type == "softbreak":
            out.append(" ")
        elif ch.type == "hardbreak":
            out.append("\n")
        elif ch.type == "image":
            out.append(ch.content)
        elif ch.type == "link_open":
            href = str(ch.attrGet("href") or "")
            label_at = len(out)
        elif ch.type == "link_close":
            label = "".join(out[label_at:])
            if href and safe_url(href) and href != label and not href.startswith("#"):
                out.append(f" ({href})")
            href = ""
    return "".join(out).strip()




def to_blocks(md: str) -> list[Block]:
    """Markdown to a flat list of `Block`: heading, paragraph, quote, bullet, number, todo (`- [ ] x` and `- [x] x`), code and divider. An author maps these to Notion,
    Slack or any other service. Raw HTML in the text is plain text. The text may have up to 50,000 characters and 100 levels of nesting. A table gives one paragraph
    for each row, with ` | ` between the cells."""
    tokens = _MD.parse(_checked(md, MAX_MARKDOWN_CHARS, "text"))
    blocks: list[Block] = []
    lists: list[str] = []  # "bullet" or "number" for each open list
    quote = heading = 0
    item = False  # the next inline text is the text of a list item
    cells: list[str] | None = None
    for t in tokens:
        kind = t.type
        if kind in ("bullet_list_open", "ordered_list_open"):
            lists.append("number" if kind == "ordered_list_open" else "bullet")
            item = False
        elif kind in ("bullet_list_close", "ordered_list_close"):
            lists.pop()
            item = False
        elif kind == "list_item_open":
            item = True
        elif kind == "blockquote_open":
            quote += 1
        elif kind == "blockquote_close":
            quote -= 1
        elif kind == "heading_open":
            heading = int(t.tag[1])
        elif kind == "heading_close":
            heading = 0
        elif kind == "tr_open":
            cells = []
        elif kind == "tr_close":
            blocks.append(Block("paragraph", " | ".join(cells or [])))
            cells = None
        elif kind == "inline":
            text = _plain(t)
            if cells is not None:
                cells.append(text)
            else:
                blocks.append(_block(text, heading, lists, quote, item))
                item = False
        elif kind in ("fence", "code_block"):
            blocks.append(Block("code", t.content.rstrip("\n"), language=(t.info or "").strip().split(" ")[0]))
        elif kind == "hr":
            blocks.append(Block("divider"))
    return blocks


def _block(text: str, heading: int, lists: list[str], quote: int, item: bool) -> Block:
    if heading:
        return Block("heading", text, level=heading)
    if lists and item:
        m = _TODO.match(text)
        if m:
            return Block("todo", text[m.end():], level=len(lists) - 1, checked=m.group(1) != " ")
        return Block(lists[-1], text, level=len(lists) - 1)
    return Block("quote" if quote else "paragraph", text)
