"""`texzel_ext.text`: Markdown to safe HTML, HTML to plain text and Markdown, Markdown to blocks. With hostile input: size, depth and time."""

from __future__ import annotations

import re
import time

import pytest

from texzel_ext import text
from texzel_ext.errors import Refused


# ---------------------------------------------------------------- to_html

def test_to_html_renders_markdown():
    html = text.to_html("# Title\n\nSome *emphasis*, **bold** and `code`.\n\n- a\n- b\n\n> quote\n\n~~gone~~\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    for part in ("<h1>Title</h1>", "<em>emphasis</em>", "<strong>bold</strong>", "<code>code</code>", "<li>a</li>", "<blockquote>", "<s>gone</s>", "<table>"):
        assert part in html


@pytest.mark.parametrize("raw", [
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<iframe src='https://evil.example'></iframe>", "<a href='javascript:alert(1)'>x</a>", "<div onclick=x>",
    "<style>*{}</style>", "<svg onload=alert(1)>", "<!-- c --><b>", "<object data=x>", "<form action=x><input></form>",
])
def test_to_html_escapes_raw_html(raw):
    html = text.to_html(f"before {raw} after")
    assert "<script" not in html and "<img" not in html and "<iframe" not in html and "<svg" not in html and "<style" not in html and "<div" not in html
    assert "<a " not in html and "<form" not in html and "<object" not in html and "<b>" not in html and "onerror=alert(1)>" not in html.replace("&gt;", "")
    assert "&lt;" in html


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", "java\nscript:alert(1)", "java\tscript:alert(1)", " javascript:alert(1)", "\x01javascript:alert(1)", "vbscript:msgbox(1)",
    "data:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "&#106;avascript:alert(1)", "jav&#x61;script:alert(1)", "javascript&colon;alert(1)", "livescript:x", "blob:https://x/1",
    "ftp://example.com/x", "ssh://example.com", "java\rscript:alert(1)",
])
def test_to_html_does_not_make_a_link_with_an_unsafe_scheme(url):
    for md in (f"[x]({url})", f"![x]({url})", f"[x]: {url}\n\n[x]", f"<{url}>"):
        html = text.to_html(md)
        hrefs = re.findall(r"href=\"([^\"]*)\"", html, re.IGNORECASE)
        assert all(text.safe_url(h.replace("&amp;", "&")) and not h.lower().startswith(("javascript", "data:", "vbscript", "file:")) for h in hrefs), (md, html)
        assert "src=" not in html.lower(), (md, html)


@pytest.mark.parametrize("url", ["https://example.com/a?b=c&d=e", "http://example.com", "mailto:a@example.com", "tel:+441234567", "/relative/path", "#anchor", "page.html", "?q=1"])
def test_to_html_keeps_a_safe_link(url):
    assert f'href="{url.replace("&", "&amp;")}"' in text.to_html(f"[x]({url})")


def test_to_html_does_not_make_links_out_of_bare_text_and_does_not_add_attributes():
    html = text.to_html("see https://example.com and www.example.com")
    assert "<a" not in html


def test_to_html_refuses_text_over_the_limit_and_text_that_is_not_text():
    with pytest.raises(Refused, match="longer than 50,000"):
        text.to_html("a" * (text.MAX_MARKDOWN_CHARS + 1))
    with pytest.raises(Refused):
        text.to_html(b"abc")  # type: ignore[arg-type]
    assert text.to_html("a" * text.MAX_MARKDOWN_CHARS).startswith("<p>")


# ---------------------------------------------------------------- to_plain

def test_to_plain_gives_the_text_of_a_page():
    html = ("<html><head><title>T</title><style>p{}</style></head><body><h1>Head</h1><p>Hello <b>big</b>   world</p><ul><li>a</li><li>b</li></ul>"
            "<script>alert(1)</script><!-- hidden -->line<br>break&nbsp;here &amp; &lt;done&gt;</body></html>")
    assert text.to_plain(html) == "Head\n\nHello big world\n\n- a\n- b\n\nline\nbreak here & <done>"


@pytest.mark.parametrize("html,absent", [
    ("<script>secret()</script>x", "secret"), ("<style>.a{}</style>x", ".a"), ("<template>t</template>x", "t</"), ("<noscript>n</noscript>x", "n"), ("<iframe>f</iframe>x", "f</"),
    ("<!-- c -->x", "c"), ("<svg><text>s</text></svg>x", "s"), ("<title>tt</title>x", "tt"),
])
def test_to_plain_drops_what_a_reader_does_not_see(html, absent):
    assert text.to_plain(html) == "x" or absent not in text.to_plain(html)


def test_to_plain_does_not_fetch_or_follow_anything():
    out = text.to_plain('<a href="https://evil.example/x">link</a><img src="https://evil.example/i.png" alt="pic"><link rel=stylesheet href=//evil.example/x.css>')
    assert out == "link" and "evil" not in out


def test_to_plain_of_empty_and_of_text_with_no_tags():
    assert text.to_plain("") == "" and text.to_plain("just text") == "just text"


# ---------------------------------------------------------------- to_markdown

def test_to_markdown_converts_common_html():
    html = ("<h2>Title</h2><p>Hi <strong>there</strong> and <em>you</em>, see <a href='https://example.com/a b'>this</a> or <a href='javascript:x'>bad</a>.</p>"
            "<ul><li>one<ul><li>nested</li></ul></li><li>two</li></ul><ol><li>first</li><li>second</li></ol><blockquote>quoted</blockquote><pre>a\nb</pre>"
            "<p>x<br>y</p><hr><table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>")
    md = text.to_markdown(html)
    assert "## Title" in md and "**there**" in md and "*you*" in md and "[this](https://example.com/a%20b)" in md
    assert "javascript" not in md and "bad." in md
    assert "- one\n  - nested\n- two" in md and "1. first\n2. second" in md and "> quoted" in md and "```\na\nb\n```" in md and "x  \ny" in md and "---" in md and "A | B\n1 | 2" in md


def test_to_markdown_escapes_markdown_in_text_and_keeps_only_safe_images():
    md = text.to_markdown("<p>1 * 2 [x] _y_ `z` &lt;b&gt;</p><img src='https://a.example/i.png' alt='an image'><img src='data:image/png;base64,AA' alt='inline'><img src='/rel.png' alt='rel'>")
    assert "1 \\* 2 \\[x\\] \\_y\\_ \\`z\\` \\<b\\>" in md
    assert "![an image](https://a.example/i.png)" in md and "data:" not in md and "inline" in md and "rel" in md and "![rel]" not in md


def test_to_markdown_drops_scripts_and_comments():
    md = text.to_markdown("<p>a</p><script>alert(1)</script><style>x{}</style><!-- c --><p>b</p>")
    assert md == "a\n\nb"


def test_to_markdown_round_trips_through_to_html_without_raw_html():
    md = text.to_markdown("<p><b>x</b> <script>bad()</script><a href='https://example.com'>y</a></p>")
    html = text.to_html(md)
    assert "<script" not in html and '<a href="https://example.com">y</a>' in html


# ---------------------------------------------------------------- to_blocks

def test_to_blocks_gives_headings_paragraphs_lists_check_boxes_code_and_dividers():
    blocks = text.to_blocks("# Title\n\nA *plain* paragraph with [a link](https://example.com).\n\n- [ ] Call Priya\n- [x] Send notes\n- item\n  - nested\n\n1. one\n2. two\n\n"
                            "> a quote\n\n```python\nprint(1)\n```\n\n---\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    assert [(b.type, b.text, b.level, b.checked) for b in blocks] == [
        ("heading", "Title", 1, None), ("paragraph", "A plain paragraph with a link (https://example.com).", 0, None),
        ("todo", "Call Priya", 0, False), ("todo", "Send notes", 0, True), ("bullet", "item", 0, None), ("bullet", "nested", 1, None),
        ("number", "one", 0, None), ("number", "two", 0, None), ("quote", "a quote", 0, None), ("code", "print(1)", 0, None), ("divider", "", 0, None),
        ("paragraph", "a | b", 0, None), ("paragraph", "1 | 2", 0, None)]
    assert blocks[9].language == "python"
    assert blocks[2].to_dict() == {"type": "todo", "text": "Call Priya", "checked": False}


def test_to_blocks_treats_raw_html_as_text_and_hides_an_unsafe_link_address():
    blocks = text.to_blocks("<script>x()</script>\n\n[a](javascript:alert(1))")
    assert [b.type for b in blocks] == ["paragraph", "paragraph"]
    assert blocks[1].text == "[a](javascript:alert(1))"  # it is text, and no link is made of it


def test_to_blocks_of_nothing():
    assert text.to_blocks("") == [] and text.to_blocks("   \n\n") == []


# ---------------------------------------------------------------- hostile input: size, depth and time

def timed(fn, *args, seconds: float = 15.0):
    start = time.perf_counter()
    try:
        return fn(*args)
    finally:
        assert time.perf_counter() - start < seconds, f"{fn.__name__} took {time.perf_counter() - start:.1f} seconds"


HOSTILE_MARKDOWN = {
    "open_brackets": "[" * 200_000, "open_links": "[a](" * 50_000, "stars": "*" * 200_000, "underscores": "_a" * 100_000, "backticks": "`" * 200_000, "backtick_pairs": "`a" * 100_000,
    "images": "![" * 100_000, "nested_quotes": "> " * 50_000, "nested_lists": "".join(" " * i + "- a\n" for i in range(0, 400)), "angle": "<a " * 60_000,
    "emphasis_runs": "*a" * 60_000 + "*" * 60_000, "table": "|a" * 20_000 + "\n" + "|-" * 20_000 + "\n" + ("|b" * 20_000 + "\n") * 3, "entities": "&#x41;" * 80_000,
    "autolinks": "<https://a.example/" * 20_000, "many_lines": "a\n" * 200_000, "refs": "[a]: /x\n" * 50_000 + "[a]" * 20_000,
}


@pytest.mark.parametrize("name", sorted(HOSTILE_MARKDOWN))
def test_hostile_markdown_is_read_in_bounded_time_by_to_html_and_to_blocks(name):
    md = HOSTILE_MARKDOWN[name][:text.MAX_MARKDOWN_CHARS]  # the biggest input that the limit lets in
    assert len(md) <= text.MAX_MARKDOWN_CHARS
    assert "<script" not in timed(text.to_html, md)
    timed(text.to_blocks, md)


def test_markdown_nested_deeper_than_the_limit_does_not_crash():
    html = timed(text.to_html, ("> " * 100_000)[:text.MAX_MARKDOWN_CHARS])
    assert html.count("<blockquote>") <= 101
    assert len(timed(text.to_blocks, ("> " * 100_000)[:text.MAX_MARKDOWN_CHARS])) <= 1
    timed(text.to_html, "[" * 5000 + "a" + "](x)" * 5000)
    timed(text.to_html, "*" * 5000 + "a" + "*" * 5000)


HOSTILE_HTML = {
    "nested_div": "<div>" * 100_000, "nested_b": "<b>" * 100_000, "nested_ul": "<ul><li>" * 20_000, "open_tag": "<a " * 200_000, "comments": "<!--" * 200_000,
    "cdata": "<![CDATA[" * 100_000, "entities": "&amp;" * 300_000, "paragraphs": "<p>a" * 200_000, "attributes": "<a " + "b=c " * 200_000 + ">x</a>", "table": "<table>" + "<tr><td>a</td>" * 50_000,
    "script_open": "<script>" + "a" * 500_000, "quotes": "<a href=\"" * 100_000, "nested_table": "<table><tr><td>" * 10_000, "nested_blockquote": "<blockquote>" * 20_000,
    "close_tags": "</div>" * 300_000, "many_br": "<br>" * 300_000,
}


@pytest.mark.parametrize("name", sorted(HOSTILE_HTML))
def test_hostile_html_is_read_in_bounded_time_and_never_crashes(name):
    html = HOSTILE_HTML[name][:text.MAX_HTML_CHARS]  # the biggest input that the limit lets in
    assert len(html) <= text.MAX_HTML_CHARS
    assert "<script" not in timed(text.to_plain, html, seconds=20.0)
    timed(text.to_markdown, html, seconds=20.0)


def test_html_over_the_limit_is_refused():
    with pytest.raises(Refused, match="longer than 500,000"):
        text.to_plain("a" * (text.MAX_HTML_CHARS + 1))
    with pytest.raises(Refused):
        text.to_markdown("a" * (text.MAX_HTML_CHARS + 1))


def test_html_nested_deeper_than_the_limit_is_read_as_plain_text_by_to_markdown():
    html = "<div>" * 500 + "deep text" + "</div>" * 500
    assert text.to_markdown(html) == "deep text"
    assert text.to_plain(html) == "deep text"
