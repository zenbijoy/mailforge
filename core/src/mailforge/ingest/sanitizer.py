"""Server-side HTML sanitizer using nh3 with remote image & tracking-pixel blocking."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from html.parser import HTMLParser

import nh3

ALLOWED_TAGS: set[str] = {
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "caption",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "div",
    "dl",
    "dt",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "img",
    "ins",
    "li",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "small",
    "span",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
}

CLEAN_CONTENT_TAGS: set[str] = {
    "script",
    "style",
    "svg",
    "math",
    "iframe",
    "object",
    "embed",
    "noscript",
    "head",
    "title",
    "template",
    "textarea",
    "select",
}

ALLOWED_ATTRIBUTES: dict[str, set[str]] = {
    "a": {"href", "title"},
    "img": {"alt", "title", "width", "height", "data-mf-blocked-img"},
    "td": {"colspan", "rowspan", "align"},
    "th": {"colspan", "rowspan", "align"},
    "col": {"span"},
    "colgroup": {"span"},
    "div": {"align"},
    "p": {"align"},
    "blockquote": {"cite"},
}

ALLOWED_URL_SCHEMES: set[str] = {"http", "https", "mailto"}

_REMOTE_SRC_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
_STYLE_HIDDEN_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s|;|$))",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SanitizedHtml:
    html: str
    blocked_remote_images: int = 0
    blocked_tracking_pixels: int = 0


def _parse_dim(value: str | None) -> int | None:
    if not value:
        return None
    m = re.match(r"^\s*(\d+)", value)
    return int(m.group(1)) if m else None


class _RemoteImageBlocker(HTMLParser):
    """Strip remote <img> src attributes and neutralize tiny tracking pixels before nh3."""

    def __init__(self, *, allow_remote_images: bool) -> None:
        super().__init__(convert_charrefs=False)
        self.allow_remote_images = allow_remote_images
        self.parts: list[str] = []
        self.blocked_remote_images = 0
        self.blocked_tracking_pixels = 0

    def _handle_img(self, attrs: list[tuple[str, str | None]], self_closing: bool) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        src = attr_map.get("src", "").strip()
        width = _parse_dim(attr_map.get("width"))
        height = _parse_dim(attr_map.get("height"))
        style = attr_map.get("style", "")

        is_pixel = (
            (width is not None and width <= 2 and (height is None or height <= 2))
            or (height is not None and height <= 2 and (width is None or width <= 2))
            or bool(_STYLE_HIDDEN_RE.search(style))
        )
        is_remote = bool(_REMOTE_SRC_RE.match(src))
        is_data_img = src.lower().startswith("data:")

        new_attrs: list[tuple[str, str]] = []
        if is_pixel or is_data_img or (is_remote and not self.allow_remote_images):
            if is_pixel:
                self.blocked_tracking_pixels += 1
            elif is_remote:
                self.blocked_remote_images += 1
            new_attrs.append(("data-mf-blocked-img", "true"))
            alt = attr_map.get("alt", "").strip() or "Blocked remote image"
            new_attrs.append(("alt", alt))
        else:
            for k, v in attrs:
                if v is not None:
                    new_attrs.append((k, v))

        rendered = "".join(
            f' {html.escape(k, quote=True)}="{html.escape(v, quote=True)}"' for k, v in new_attrs
        )
        end = " />" if self_closing else ">"
        self.parts.append(f"<img{rendered}{end}")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "img":
            self._handle_img(attrs, False)
            return
        self.parts.append(self.get_starttag_text() or f"<{tag}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "img":
            self._handle_img(attrs, True)
            return
        self.parts.append(self.get_starttag_text() or f"<{tag} />")

    def handle_endtag(self, tag: str) -> None:
        self.parts.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_entityref(self, name: str) -> None:
        self.parts.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.parts.append(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        # Strip HTML comments entirely.
        return


def sanitize_html(raw_html: str, *, allow_remote_images: bool = False) -> SanitizedHtml:
    """Sanitize untrusted email HTML strictly via nh3.

    Removes scripts, styles, SVGs, iframes, objects, event handlers, javascript: URLs,
    and blocks remote images & tracking pixels by default.
    """
    if not raw_html:
        return SanitizedHtml(html="", blocked_remote_images=0, blocked_tracking_pixels=0)

    blocker = _RemoteImageBlocker(allow_remote_images=allow_remote_images)
    blocker.feed(raw_html)
    blocker.close()
    preprocessed = "".join(blocker.parts)

    attrs = {tag: set(vals) for tag, vals in ALLOWED_ATTRIBUTES.items()}
    if allow_remote_images:
        attrs["img"].add("src")

    cleaned = nh3.clean(
        preprocessed,
        tags=ALLOWED_TAGS,
        clean_content_tags=CLEAN_CONTENT_TAGS,
        attributes=attrs,
        url_schemes=ALLOWED_URL_SCHEMES,
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
    )
    return SanitizedHtml(
        html=cleaned,
        blocked_remote_images=blocker.blocked_remote_images,
        blocked_tracking_pixels=blocker.blocked_tracking_pixels,
    )
