"""Strict MIME parser with depth, part count, header, size, and charset guards."""

from __future__ import annotations

import codecs
import email
import email.policy
import email.utils
import hashlib
import re
from dataclasses import dataclass, field
from email.message import Message

MAX_MIME_DEPTH = 8
MAX_MIME_PARTS = 64
MAX_HEADER_BYTES = 64 * 1024
MAX_DECODED_BODY_BYTES = 10 * 1024 * 1024

_DANGEROUS_INLINE_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
    }
)
_DANGEROUS_INLINE_EXTENSIONS = frozenset(
    {
        ".html",
        ".htm",
        ".xhtml",
        ".svg",
        ".svgz",
        ".js",
        ".mjs",
        ".xml",
    }
)
_AUTH_RESULT_RE = re.compile(
    r"(?:^|;)\s*(spf|dkim|dmarc)(?:/\d+)?\s*=\s*([a-z0-9_-]+)",
    re.IGNORECASE,
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEADER_SEP_CRLF = b"\r\n\r\n"
_HEADER_SEP_LF = b"\n\n"
_SUPPORTED_AUTH_VALUES = frozenset(
    {
        "none",
        "neutral",
        "pass",
        "fail",
        "softfail",
        "policy",
        "temperror",
        "permerror",
    }
)


class MimeLimitError(ValueError):
    """Raised when an untrusted email violates strict MIME parser limits."""


@dataclass(frozen=True)
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    is_inline: bool
    is_dangerous_inline: bool
    # Decoded body, bounded by the parser's decoded-total cap. Stored
    # encrypted at ingest (per-file cap); never rendered inline.
    content: bytes = b""


@dataclass(frozen=True)
class AuthResults:
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"


@dataclass
class ParsedEmail:
    subject: str
    from_address: str
    to_addresses: list[str]
    reply_to: str
    message_id: str
    date: str
    text_plain: str
    text_html: str
    auth_results: AuthResults
    attachments: list[AttachmentInfo] = field(default_factory=list)
    part_count: int = 0
    max_depth: int = 0


def sanitize_filename(raw_name: str | None) -> str:
    """Sanitize untrusted attachment filenames (no path traversal, control chars, or overflow)."""
    if not raw_name:
        return "attachment"
    name = raw_name.replace("\\", "/").split("/")[-1]
    name = _CTRL_CHARS_RE.sub("", name).strip()
    name = _UNSAFE_FILENAME_RE.sub("_", name).strip("._")
    if not name:
        return "attachment"
    if len(name) > 120:
        dot = name.rfind(".")
        if 0 < dot and len(name) - dot <= 16:
            ext = name[dot:]
            name = name[: 120 - len(ext)] + ext
        else:
            name = name[:120]
    return name


def _is_dangerous_inline(filename: str, content_type: str) -> bool:
    ctype = content_type.split(";", 1)[0].strip().lower()
    if ctype in _DANGEROUS_INLINE_TYPES:
        return True
    lower = filename.lower()
    return any(lower.endswith(ext) for ext in _DANGEROUS_INLINE_EXTENSIONS)


def _decode_payload_bytes(payload: bytes, charset: str | None) -> str:
    candidates: list[str] = []
    if charset:
        cleaned = charset.strip().strip("\"'")
        if cleaned:
            try:
                candidates.append(codecs.lookup(cleaned).name)
            except LookupError:
                pass
    candidates.extend(["utf-8", "cp1252", "latin-1"])
    seen: set[str] = set()
    for enc in candidates:
        if enc in seen:
            continue
        seen.add(enc)
        try:
            return payload.decode(enc)
        except Exception:  # noqa: BLE001,S112 - hostile charset (e.g. zip_codec) must not crash ingest
            continue
    return payload.decode("utf-8", errors="replace")


def _check_raw_header_size(raw_eml: bytes, max_header_bytes: int) -> None:
    idx_crlf = raw_eml.find(_HEADER_SEP_CRLF)
    idx_lf = raw_eml.find(_HEADER_SEP_LF)
    if idx_crlf >= 0 and (idx_lf < 0 or idx_crlf < idx_lf):
        header_len = idx_crlf
    elif idx_lf >= 0:
        header_len = idx_lf
    else:
        header_len = len(raw_eml)
    if header_len > max_header_bytes:
        raise MimeLimitError(f"Header block exceeds {max_header_bytes} bytes")


def parse_authentication_results(
    headers: list[tuple[str, str]],
    *,
    trusted_authserv_id: str | None = None,
) -> AuthResults:
    """Parse SPF/DKIM/DMARC outcomes from Authentication-Results and Received-SPF.

    These headers are trivially forged by the sender, so they are only
    trusted when ``trusted_authserv_id`` is configured and matches the
    Authentication-Results authserv-id (the first token). With no trusted
    id configured, all results stay ``"none"``.
    """
    values: dict[str, str] = {"spf": "none", "dkim": "none", "dmarc": "none"}
    if not trusted_authserv_id:
        return AuthResults()
    trusted = trusted_authserv_id.strip().lower()
    priority = {
        "pass": 3,
        "fail": 4,
        "softfail": 3,
        "permerror": 4,
        "temperror": 2,
        "policy": 2,
        "neutral": 1,
        "none": 0,
    }

    def record(method: str, result: str) -> None:
        m = method.lower()
        r = result.lower()
        if m not in values or r not in _SUPPORTED_AUTH_VALUES:
            return
        if priority.get(r, 0) >= priority.get(values[m], 0):
            values[m] = r

    for key, val in headers:
        k = key.lower()
        if k == "received-spf" and val:
            first_token = val.strip().split(None, 1)[0].rstrip(";").lower()
            record("spf", first_token)
        elif k == "authentication-results" and val:
            # Only the header stamped by our own receiving hop counts;
            # sender-supplied copies carry a different authserv-id.
            authserv_id = val.strip().split(";", 1)[0].strip().lower()
            if authserv_id != trusted:
                continue
            for method, result in _AUTH_RESULT_RE.findall(val):
                record(method, result)

    return AuthResults(spf=values["spf"], dkim=values["dkim"], dmarc=values["dmarc"])


def _safe_header_str(msg: Message, name: str, max_header_bytes: int) -> str:
    raw_val = msg.get(name, "")
    if raw_val is None:
        return ""
    text = str(raw_val)
    if len(text.encode("utf-8", errors="replace")) > max_header_bytes:
        raise MimeLimitError(f"Header '{name}' exceeds {max_header_bytes} bytes")
    return text


def parse_email_bytes(
    raw_eml: bytes,
    *,
    max_depth: int = MAX_MIME_DEPTH,
    max_parts: int = MAX_MIME_PARTS,
    max_header_bytes: int = MAX_HEADER_BYTES,
    max_decoded_body_bytes: int = MAX_DECODED_BODY_BYTES,
    trusted_authserv_id: str | None = None,
) -> ParsedEmail:
    """Parse raw RFC 5322 email bytes strictly within resource and safety limits."""
    _check_raw_header_size(raw_eml, max_header_bytes)
    msg = email.message_from_bytes(raw_eml, policy=email.policy.default)

    # Check header lengths on top-level message.
    total_header_bytes = 0
    header_pairs: list[tuple[str, str]] = []
    for key, val in msg.raw_items():
        val_str = str(val)
        key_size = len(key.encode("utf-8", errors="replace"))
        val_size = len(val_str.encode("utf-8", errors="replace"))
        pair_size = key_size + val_size
        total_header_bytes += pair_size
        if total_header_bytes > max_header_bytes:
            raise MimeLimitError(f"Headers exceed {max_header_bytes} bytes")
        header_pairs.append((key, val_str))

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    part_count = 0
    observed_max_depth = 0
    decoded_total_bytes = 0

    def walk(part: Message, depth: int) -> None:
        nonlocal part_count, observed_max_depth, decoded_total_bytes
        if depth > max_depth:
            raise MimeLimitError(f"MIME nesting depth exceeds {max_depth}")
        if depth > observed_max_depth:
            observed_max_depth = depth

        part_count += 1
        if part_count > max_parts:
            raise MimeLimitError(f"MIME part count exceeds {max_parts}")

        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for child in payload:
                    if isinstance(child, Message):
                        walk(child, depth + 1)
            return

        content_type = part.get_content_type().lower()
        disposition = (part.get_content_disposition() or "").lower()
        raw_filename = part.get_filename()
        raw_bytes = part.get_payload(decode=True)
        if raw_bytes is None:
            raw_payload = part.get_payload()
            if isinstance(raw_payload, str):
                raw_bytes = raw_payload.encode("utf-8", errors="replace")
            else:
                raw_bytes = b""

        decoded_total_bytes += len(raw_bytes)
        if decoded_total_bytes > max_decoded_body_bytes:
            raise MimeLimitError(f"Decoded body exceeds {max_decoded_body_bytes} bytes")

        is_attachment = disposition == "attachment" or bool(raw_filename)
        if is_attachment:
            safe_name = sanitize_filename(raw_filename)
            attachments.append(
                AttachmentInfo(
                    filename=safe_name,
                    content_type=content_type,
                    size_bytes=len(raw_bytes),
                    sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    is_inline=(disposition == "inline"),
                    is_dangerous_inline=_is_dangerous_inline(safe_name, content_type),
                    content=raw_bytes,
                )
            )
            return

        if content_type == "text/plain":
            text_parts.append(_decode_payload_bytes(raw_bytes, part.get_content_charset()))
        elif content_type == "text/html":
            html_parts.append(_decode_payload_bytes(raw_bytes, part.get_content_charset()))
        else:
            safe_name = sanitize_filename(raw_filename)
            attachments.append(
                AttachmentInfo(
                    filename=safe_name,
                    content_type=content_type,
                    size_bytes=len(raw_bytes),
                    sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    is_inline=(disposition == "inline"),
                    is_dangerous_inline=_is_dangerous_inline(safe_name, content_type),
                    content=raw_bytes,
                )
            )

    walk(msg, 0)

    to_headers = [str(v) for v in msg.get_all("To", [])]
    to_addresses = [addr for _, addr in email.utils.getaddresses(to_headers) if addr]
    from_pairs = email.utils.getaddresses([_safe_header_str(msg, "From", max_header_bytes)])
    from_address = from_pairs[0][1] if from_pairs else ""

    return ParsedEmail(
        subject=_safe_header_str(msg, "Subject", max_header_bytes),
        from_address=from_address,
        to_addresses=to_addresses,
        reply_to=_safe_header_str(msg, "Reply-To", max_header_bytes),
        message_id=_safe_header_str(msg, "Message-ID", max_header_bytes).strip(),
        date=_safe_header_str(msg, "Date", max_header_bytes),
        text_plain="\n".join(text_parts),
        text_html="\n".join(html_parts),
        auth_results=parse_authentication_results(
            header_pairs, trusted_authserv_id=trusted_authserv_id
        ),
        attachments=attachments,
        part_count=part_count,
        max_depth=observed_max_depth,
    )
