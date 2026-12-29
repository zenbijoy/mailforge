"""HTML hidden-node stripping and Unicode/multilingual digit normalization."""

from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser

# Digits from Bangla, Arabic-Indic, Extended Arabic-Indic, Devanagari, Gujarati, Thai, Myanmar
_DIGIT_TRANSLATION: dict[int, int] = {}
for _base in (
    0x09E6,  # Bangla ০-৯
    0x0660,  # Arabic-Indic ٠-٩
    0x06F0,  # Extended Arabic-Indic (Persian/Urdu) ۰-۹
    0x0966,  # Devanagari ०-९
    0x0AE6,  # Gujarati ૦-૯
    0x0E50,  # Thai ๐-๙
    0x1040,  # Myanmar ၀-၉
):
    for _offset in range(10):
        _DIGIT_TRANSLATION[_base + _offset] = ord("0") + _offset

_DIGIT_TABLE = str.maketrans(_DIGIT_TRANSLATION)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_MULTI_SPACE_RE = re.compile(r"[ \t\f\v]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_DROP_CONTENT_TAGS = frozenset(
    {
        "script",
        "style",
        "noscript",
        "template",
        "svg",
        "head",
        "title",
        "iframe",
        "object",
        "embed",
    }
)
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "ul",
    }
)
_EMPHASIS_TAGS = frozenset({"b", "strong", "h1", "h2", "h3", "h4", "code", "mark", "big"})

_HIDDEN_CSS_RE = re.compile(
    r"(?:^|;)\s*(?:"
    r"display\s*:\s*none\b|"
    r"visibility\s*:\s*(?:hidden|collapse)\b|"
    r"opacity\s*:\s*0(?:\.0+)?%?\s*(?:!important)?\s*(?:;|$)|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:!important)?\s*(?:;|$)|"
    r"max-height\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:!important)?\s*(?:;|$)|"
    r"color\s*:\s*transparent\b|"
    r"text-indent\s*:\s*-\s*[1-9]\d{2,}(?:px|pt|em|rem)\b"
    r")",
    re.IGNORECASE,
)

_ZERO_BOX_RE = re.compile(
    r"(?:^|;)\s*(?:height|width)\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:!important)?\s*(?:;|$)",
    re.IGNORECASE,
)
_OVERFLOW_HIDDEN_RE = re.compile(r"(?:^|;)\s*overflow\s*:\s*hidden\b", re.IGNORECASE)
_COLOR_WHITE_RE = re.compile(
    r"(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\s*(?:!important)?\s*(?:;|$)",
    re.IGNORECASE,
)
_BG_WHITE_RE = re.compile(
    r"(?:^|;)\s*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\s*(?:!important)?\s*(?:;|$)",
    re.IGNORECASE,
)
_FONT_TINY_RE = re.compile(
    r"(?:^|;)\s*font-size\s*:\s*(?:0?\.\d+|1)(?:px|pt)\b",
    re.IGNORECASE,
)


_BG_ANY_RE = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)", re.IGNORECASE)
_OFFSCREEN_RE = re.compile(
    r"(?:^|;)\s*(?:left|top|margin-left|margin-top)\s*:\s*-\s*[1-9]\d{2,}(?:px|pt|em|rem)\b"
    r"|(?:^|;)\s*clip\s*:\s*rect\(\s*0",
    re.IGNORECASE,
)


def _is_hidden_style(style: str) -> bool:
    if not style:
        return False
    if _HIDDEN_CSS_RE.search(style):
        return True
    if _ZERO_BOX_RE.search(style) and _OVERFLOW_HIDDEN_RE.search(style):
        return True
    if _COLOR_WHITE_RE.search(style):
        # White text is a classic hidden-preheader trick. It is only
        # visible when the same element sets a non-white background.
        bg = _BG_ANY_RE.search(style)
        if bg is None or _BG_WHITE_RE.search(style):
            return True
    if _FONT_TINY_RE.search(style):
        return True
    if _OFFSCREEN_RE.search(style):
        return True
    return False


def _is_hidden_element(tag: str, attrs_map: dict[str, str | None]) -> bool:
    if tag in _DROP_CONTENT_TAGS:
        return True
    if "hidden" in attrs_map:
        return True
    aria_hidden = (attrs_map.get("aria-hidden") or "").strip().lower()
    if aria_hidden == "true":
        return True
    style = attrs_map.get("style") or ""
    if _is_hidden_style(style):
        return True
    return False


class _VisibleTextParser(HTMLParser):
    """Extracts visible text and emphasized visible segments, ignoring hidden nodes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[tuple[str, bool, bool]] = []  # (tag, is_hidden, is_emphasis)
        self._hidden_depth = 0
        self._emphasis_depth = 0
        self._chunks: list[str] = []
        self._emph_chunks: list[str] = []
        self.emphasized_segments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attrs_map = {k.lower(): v for k, v in attrs}
        hidden_here = self._hidden_depth > 0 or _is_hidden_element(tag_l, attrs_map)
        emph_here = tag_l in _EMPHASIS_TAGS

        if tag_l in _BLOCK_TAGS and self._hidden_depth == 0:
            self._chunks.append("\n")

        if tag_l in _VOID_TAGS:
            return

        self._stack.append((tag_l, hidden_here, emph_here))
        if hidden_here:
            self._hidden_depth += 1
        if emph_here and self._hidden_depth == 0:
            if self._emphasis_depth == 0:
                self._emph_chunks = []
            self._emphasis_depth += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "br" and self._hidden_depth == 0:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _VOID_TAGS:
            return

        # Pop back to matching tag if well-formed; otherwise ignore stray close tag
        match_idx = -1
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag_l:
                match_idx = i
                break
        if match_idx < 0:
            return

        while len(self._stack) > match_idx:
            popped_tag, was_hidden, was_emph = self._stack.pop()
            if was_emph and not was_hidden and self._emphasis_depth > 0:
                self._emphasis_depth -= 1
                if self._emphasis_depth == 0:
                    seg = _MULTI_SPACE_RE.sub(" ", "".join(self._emph_chunks)).strip()
                    if seg:
                        self.emphasized_segments.append(seg)
                    self._emph_chunks = []
            if was_hidden and self._hidden_depth > 0:
                self._hidden_depth -= 1
            if popped_tag in _BLOCK_TAGS and self._hidden_depth == 0:
                self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._hidden_depth > 0 or not data:
            return
        self._chunks.append(data)
        if self._emphasis_depth > 0:
            self._emph_chunks.append(data)

    def handle_comment(self, data: str) -> None:  # noqa: ARG002
        return

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [_MULTI_SPACE_RE.sub(" ", line).strip() for line in raw.splitlines()]
        joined = "\n".join(line for line in lines if line)
        return _MULTI_NEWLINE_RE.sub("\n\n", joined).strip()


def normalize_digits(text: str) -> str:
    """Apply Unicode NFKC, strip zero-width chars, and map non-ASCII digits to ASCII."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    translated = nfkc.translate(_DIGIT_TABLE)
    return translated.replace("\u00a0", " ")


def strip_hidden_html(html_body: str | None) -> tuple[str, list[str]]:
    """Strip hidden/script/style HTML nodes and return (visible_text, emphasized_segments)."""
    if not html_body:
        return "", []
    parser = _VisibleTextParser()
    parser.feed(html_body)
    parser.close()
    text = normalize_digits(parser.get_text())
    emph = [normalize_digits(seg) for seg in parser.emphasized_segments]
    return text, [seg for seg in emph if seg]


def extract_visible_text(
    text_plain: str | None = None,
    html_body: str | None = None,
) -> tuple[str, list[str]]:
    """Extract normalized visible text and emphasized HTML segments.

    If `html_body` is provided, hidden elements are stripped cleanly before
    extraction. When both `text_plain` and `html_body` are supplied, prefer
    the plain text body as primary lines unless HTML carries extra visible lines,
    while preserving HTML emphasized segments.
    """
    html_text, emphasized = strip_hidden_html(html_body)
    plain_norm = ""
    if text_plain:
        lines = [
            _MULTI_SPACE_RE.sub(" ", line).strip()
            for line in normalize_digits(text_plain).splitlines()
        ]
        plain_norm = "\n".join(line for line in lines if line)

    if plain_norm and html_text:
        if plain_norm == html_text:
            return plain_norm, emphasized
        return f"{plain_norm}\n{html_text}", emphasized
    if plain_norm:
        return plain_norm, emphasized
    return html_text, emphasized
