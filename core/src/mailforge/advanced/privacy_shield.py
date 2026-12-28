"""Privacy Shield: strip tracking params, flag link mismatches, block remote images."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

TRACKING_PARAM_EXACT = frozenset(
    {
        "fbclid",
        "gclid",
        "gclsrc",
        "dclid",
        "msclkid",
        "yclid",
        "twclid",
        "ttclid",
        "li_fat_id",
        "mc_cid",
        "mc_eid",
        "igshid",
        "igsh",
        "ref_src",
        "ref_url",
        "mkt_tok",
        "vero_id",
        "vero_conv",
        "hsenc",
        "hsmi",
        "_hsenc",
        "_hsmi",
        "oly_anon_id",
        "oly_enc_id",
        "rb_clickid",
        "s_kwcid",
        "wickedid",
        "spm",
        "si",
        "wt_mc",
        "pk_campaign",
        "pk_kwd",
        "pk_source",
        "pk_medium",
    }
)

TRACKING_PARAM_PREFIXES = ("utm_", "mc_", "ga_", "hsa_", "mtm_")

_DOMAIN_LIKE_RE = re.compile(
    r"^(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+)(?:[/?#].*)?$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class LinkMismatchWarning:
    """Flagged when displayed link text looks like a different host than the href."""

    displayed_host: str
    actual_host: str
    href: str


@dataclass(frozen=True, slots=True)
class PrivacyInspectionResult:
    """Summary of privacy shield inspection/neutralization."""

    sanitized_html: str
    remote_images_blocked: int
    tracking_params_stripped: int
    link_mismatches: tuple[LinkMismatchWarning, ...]


def _is_tracking_param(name: str) -> bool:
    key = name.strip().lower()
    return key in TRACKING_PARAM_EXACT or key.startswith(TRACKING_PARAM_PREFIXES)


def strip_tracking_params(url: str) -> tuple[str, int]:
    """Remove known tracking query parameters from an HTTP(S) URL."""
    if not url or not isinstance(url, str):
        return "", 0
    raw = url.strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw, 0
    if parts.scheme.lower() not in ("http", "https"):
        return raw, 0
    if not parts.query:
        return raw, 0

    pairs = parse_qsl(parts.query, keep_blank_values=True)
    kept: list[tuple[str, str]] = []
    removed = 0
    for key, value in pairs:
        if _is_tracking_param(key):
            removed += 1
        else:
            kept.append((key, value))

    if removed == 0:
        return raw, 0
    new_query = urlencode(kept, doseq=True)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment)), removed


def _extract_host(url: str) -> str:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https"):
        return ""
    return (parts.hostname or "").strip().lower().rstrip(".")


def _hosts_compatible(displayed: str, actual: str) -> bool:
    if displayed == actual:
        return True
    if actual.endswith(f".{displayed}") or displayed.endswith(f".{actual}"):
        return True
    return False


def detect_link_mismatch(anchor_text: str, href: str) -> LinkMismatchWarning | None:
    """Detect phishing-style mismatch where link text shows a domain differing from href."""
    text = (anchor_text or "").strip()
    if not text or not href:
        return None
    match = _DOMAIN_LIKE_RE.match(text)
    if not match:
        return None
    displayed_host = match.group(1).lower().rstrip(".")
    actual_host = _extract_host(href)
    if not actual_host or _hosts_compatible(displayed_host, actual_host):
        return None
    return LinkMismatchWarning(
        displayed_host=displayed_host,
        actual_host=actual_host,
        href=href.strip(),
    )


class _PrivacyHtmlRewriter(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._out: list[str] = []
        self.remote_images_blocked = 0
        self.tracking_params_stripped = 0
        self.link_mismatches: list[LinkMismatchWarning] = []
        self._current_href: str | None = None
        self._current_anchor_text: list[str] = []

    def _rewrite_attrs(
        self, tag_l: str, attrs: list[tuple[str, str | None]]
    ) -> list[tuple[str, str | None]]:
        out: list[tuple[str, str | None]] = []
        if tag_l == "img":
            is_remote = False
            for k, v in attrs:
                kl = k.lower()
                if kl == "src" and v:
                    val = v.strip().lower()
                    if val.startswith(("http://", "https://", "//")):
                        is_remote = True
                        self.remote_images_blocked += 1
                        out.append(("data-blocked-remote-src", v))
                        continue
                if kl == "srcset" and v:
                    is_remote = True
                    out.append(("data-blocked-srcset", v))
                    continue
                out.append((k, v))
            if is_remote:
                out.append(("data-privacy-shield", "blocked-remote-image"))
            return out

        if tag_l == "a":
            for k, v in attrs:
                if k.lower() == "href" and v:
                    cleaned, removed = strip_tracking_params(v)
                    self.tracking_params_stripped += removed
                    self._current_href = cleaned
                    self._current_anchor_text = []
                    out.append((k, cleaned))
                else:
                    out.append((k, v))
            return out

        return attrs

    def _emit_start(
        self, tag: str, attrs: list[tuple[str, str | None]], self_closing: bool
    ) -> None:
        rewritten = self._rewrite_attrs(tag.lower(), attrs)
        parts = [f"<{tag}"]
        for k, v in rewritten:
            if v is None:
                parts.append(f" {k}")
            else:
                parts.append(f' {k}="{html.escape(v, quote=True)}"')
        parts.append(" />" if self_closing else ">")
        self._out.append("".join(parts))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._emit_start(tag, attrs, self_closing=False)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._emit_start(tag, attrs, self_closing=True)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            mismatch = detect_link_mismatch("".join(self._current_anchor_text), self._current_href)
            if mismatch is not None:
                self.link_mismatches.append(mismatch)
            self._current_href = None
            self._current_anchor_text = []
        self._out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_anchor_text.append(data)
        self._out.append(data)

    def handle_entityref(self, name: str) -> None:
        self._out.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self._out.append(f"&#{name};")

    def get_html(self) -> str:
        return "".join(self._out)


def neutralize_remote_images(html_body: str) -> tuple[str, int]:
    """Block remote `<img src="http...">` and `srcset` URLs, returning `(html, count)`."""
    result = inspect_html_privacy(html_body)
    return result.sanitized_html, result.remote_images_blocked


def inspect_html_privacy(html_body: str | None) -> PrivacyInspectionResult:
    """Strip tracking params, block remote images/pixels, and detect link mismatches."""
    if not html_body:
        return PrivacyInspectionResult(
            sanitized_html="",
            remote_images_blocked=0,
            tracking_params_stripped=0,
            link_mismatches=(),
        )
    rewriter = _PrivacyHtmlRewriter()
    rewriter.feed(html_body)
    rewriter.close()
    return PrivacyInspectionResult(
        sanitized_html=rewriter.get_html(),
        remote_images_blocked=rewriter.remote_images_blocked,
        tracking_params_stripped=rewriter.tracking_params_stripped,
        link_mismatches=tuple(rewriter.link_mismatches),
    )
