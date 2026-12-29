"""Pure-Python OTP / verification code detector (English + Bangla, zero network/logging)."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .normalizer import extract_visible_text, normalize_digits

CONFIRMED_THRESHOLD = 0.85
POSSIBLE_THRESHOLD = 0.50

# High-signal English & Bangla OTP context keywords
_STRONG_OTP_KEYWORDS: tuple[str, ...] = (
    "verification code",
    "verify code",
    "verify your email",
    "verify your account",
    "one-time password",
    "one time password",
    "one-time passcode",
    "one time passcode",
    "one-time code",
    "one time code",
    "one-time pin",
    "one time pin",
    "single-use code",
    "login code",
    "sign-in code",
    "sign in code",
    "signin code",
    "security code",
    "confirmation code",
    "confirm your email",
    "authentication code",
    "auth code",
    "2fa code",
    "mfa code",
    "two-factor code",
    "two factor code",
    "totp",
    "passcode",
    "access code",
    "reset code",
    "password reset code",
    "recovery code",
    "activation code",
    "secret code",
    "validation code",
    "otp code",
    "otp:",
    "otp is",
    "your otp",
    "use code",
    "enter code",
    "enter the code",
    "enter this code",
    "your code is",
    "your code:",
    "pin code",
    # Bangla keywords
    "ভেরিফিকেশন কোড",
    "যাচাইকরণ কোড",
    "যাচাই কোড",
    "ওটিপি",
    "এককালীন পাসওয়ার্ড",
    "এককালীন কোড",
    "লগইন কোড",
    "সাইন-ইন কোড",
    "সাইন ইন কোড",
    "নিরাপত্তা কোড",
    "পাসকোড",
    "কনফার্মেশন কোড",
    "অ্যাক্সেস কোড",
    "রিসেট কোড",
    "গোপন কোড",
    "অ্যাক্টিভেশন কোড",
    "আপনার কোড",
    "কোডটি হলো",
    "কোডটি হল",
    "এই কোডটি",
    "কোড লিখুন",
    "কোড ব্যবহার করুন",
)

_WEAK_OTP_KEYWORDS: tuple[str, ...] = (
    "otp",
    "2fa",
    "mfa",
    "verify",
    "verification",
    "two-factor",
    "two factor",
    "authenticate",
    "authentication",
    "কোড",
    "যাচাই",
    "পাসওয়ার্ড",
)

_EXPIRY_CUES: tuple[str, ...] = (
    "expires in",
    "expire in",
    "valid for",
    "for the next",
    "minutes",
    "min.",
    "মিনিট",
    "মেয়াদ",
    "বৈধ থাকবে",
)

_SECURITY_CUES: tuple[str, ...] = (
    "do not share",
    "don't share",
    "never share",
    "didn't request",
    "did not request",
    "not you?",
    "শেয়ার করবেন না",
    "অনুরোধ করেননি",
    "কাউকে দেবেন না",
)

_TRAP_TRANSACTION_RE = re.compile(
    r"(?:\b(?:order|invoice|inv|tracking|track|shipment|shipping|parcel|courier|awb|"
    r"ticket|case|receipt|booking|reservation|transaction|txn|trx|ref|reference|"
    r"po|sku|acct|member|customer|user|client|flight|gate|seat|policy|claim|"
    r"account\s+(?:no|number|id|#)|confirmation\s+(?:no|number|#)|"
    r"booking\s+(?:no|number|id)|order\s+(?:no|number|id)|"
    r"item|model|serial|version|build|pr|pull\s+request|issue|commit|id)\b"
    r"|অর্ডার|ইনভয়েস|ট্র্যাকিং|রসিদ|লেনদেন|টিকিট|চালান|আইডি)"
    r"\s*(?:#|no\.?|num\.?|number|id|:|-|নং|নম্বর)?\s*$",
    re.IGNORECASE,
)

_TRAP_TRANSACTION_WIDE_RE = re.compile(
    r"\b(?:order|invoice|tracking|shipment|parcel|ticket|receipt|booking|"
    r"reservation|transaction|txn|trx|reference|sku|policy|claim|flight|"
    r"customer\s+id|member\s+id|account\s+number|order\s+number|invoice\s+number|"
    r"tracking\s+number|confirmation\s+number|reference\s+number|ticket\s+number|"
    r"po\s+number|part\s+number|model\s+number|serial\s+number|refund\s+id)\b"
    r"|অর্ডার|ইনভয়েস|ট্র্যাকিং|রসিদ|লেনদেন|টিকিট|চালান",
    re.IGNORECASE,
)

_TRAP_PRICE_BEFORE_RE = re.compile(
    r"(?:[$৳€£¥₹]|(?:tk|bdt|usd|eur|gbp|inr|rs)\.?|"
    r"\b(?:price|total|subtotal|amount|paid|pay|payment|charge|charged|cost|"
    r"fee|balance|due|refund|salary|fare|bill|rent|save|saving|discount|worth|"
    r"value|budget|deposit|withdraw|transfer|credited|debited)\b|"
    r"দাম|মূল্য|মোট|বিল|পেমেন্ট|টাকা|খরচ|ব্যালেন্স|ছাড়|রিফান্ড)"
    r"\s*[:=-]?\s*$",
    re.IGNORECASE,
)

_TRAP_PRICE_AFTER_RE = re.compile(
    r"^\s*(?:tk\.?|bdt|usd|eur|gbp|inr|rs\.?|/-|টাকা|only\b|off\b|each\b|per\b|\.\d{2}\b)",
    re.IGNORECASE,
)

_TRAP_PHONE_BEFORE_RE = re.compile(
    r"(?:\b(?:tel|telephone|phone|call|mobile|cell|whatsapp|fax|contact|dial|"
    r"hotline|helpline|sms|text|reach\s+us\s+at|ext|extension)\b|"
    r"ফোন|মোবাইল|কল|হটলাইন|হেল্পলাইন|যোগাযোগ)"
    r"\s*[:#-]?\s*(?:\+\d{1,3}[\s-]?)?$",
    re.IGNORECASE,
)

_TRAP_ZIP_BEFORE_RE = re.compile(
    r"(?:\b(?:zip|postal|postcode|post\s+code|pin\s+code\s+of|dhaka|chittagong|"
    r"sylhet|rajshahi|khulna|barisal|rangpur|mymensingh|road|house|sector|block|"
    r"apt|suite|floor|avenue|ave|street|st|blvd|ca|ny|tx|fl|wa|il|pa|oh|ga|nc|ma|"
    r"nj|va|co|az|uk|usa|canada)\b|পোস্ট\s*কোড|ঢাকা|রোড|বাসা|সেক্টর)"
    r"[\s,:-]*$",
    re.IGNORECASE,
)

_TRAP_UNIT_AFTER_RE = re.compile(
    r"^\s*(?:%|percent|px|pt|em|rem|kg|g|mg|lb|lbs|oz|ml|l|cm|mm|m|km|mi|miles|"
    r"mb|gb|tb|kb|kbps|mbps|hz|ghz|mhz|w|kw|v|fps|hrs?|hours?|mins?|minutes?|"
    r"secs?|seconds?|days?|weeks?|months?|years?|items?|units?|pcs|pieces?|"
    r"points?|pts|credits?|tokens?|followers?|subscribers?|views?|likes?|stars?|"
    r"seats?|tickets?|guests?|nights?|kcal|cal|steps?|employees?|members?)\b",
    re.IGNORECASE,
)

_TRAP_PROMO_RE = re.compile(
    r"\b(?:promo\s+code|coupon\s+code|discount\s+code|voucher\s+code|referral\s+code|"
    r"invite\s+code|gift\s+code|redeem\s+code|bonus\s+code|save\s+\d+%?|"
    r"special\s+offer|flash\s+sale|unsubscribe|newsletter|black\s+friday)\b|"
    r"কুপন|প্রোমো|ছাড়|অফার",
    re.IGNORECASE,
)

_TRAP_DATE_BEFORE_RE = re.compile(
    r"(?:©|\(c\)|copyright|"
    r"\b(?:jan|january|feb|february|mar|march|apr|april|may|jun|june|jul|july|"
    r"aug|august|sep|sept|september|oct|october|nov|november|dec|december|"
    r"since|founded|established|est\.?|year|fiscal|fy|q[1-4]|in|on|updated|dated)\b)"
    r"[\s,./:-]*$",
    re.IGNORECASE,
)

_TRAP_DATE_AFTER_RE = re.compile(
    r"^\s*(?:[-/]\d{1,2}[-/]\d{1,4}|\s*(?:সালে|সাল)|st\b|nd\b|rd\b|th\b)",
    re.IGNORECASE,
)

_HASH_NUM_BEFORE_RE = re.compile(r"#\s*$")
_PLUS_COUNTRY_BEFORE_RE = re.compile(r"\+\d{0,3}[\s-]?$")
_DECIMAL_BEFORE_RE = re.compile(r"\d\.\s*$")
_DECIMAL_AFTER_RE = re.compile(r"^\.\d+")
_TIME_AROUND_BEFORE_RE = re.compile(r"\d{1,2}:\s*$")
_TIME_AROUND_AFTER_RE = re.compile(r"^\s*:\d{2}")
_PHONE_BD_RE = re.compile(r"^01[3-9]\d{8}$")
_PHONE_US_PAREN_RE = re.compile(r"\(\d{3}\)\s*\d{3}[- ]\d{4}")

_PREFIX_CODE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]-\d{4,8}(?![A-Za-z0-9])")
_GROUPED_CODE_RE = re.compile(
    r"(?<![\d+])(?:(\d{3})[ -](\d{3})|(\d{4})[ -](\d{4})|(\d{2}) (\d{2}) (\d{2}))(?![\d-])"
)
_PLAIN_NUM_RE = re.compile(r"(?<![A-Za-z0-9])(\d{4,10})(?![A-Za-z0-9])")
_ALPHANUM_CODE_RE = re.compile(r"(?<![A-Za-z0-9/_-])([A-Za-z0-9]{6,8})(?![A-Za-z0-9/_-])")
# Single-space separated digits, e.g. "1 2 3 4 5 6" (common in SMS-style mail).
_SPACED_DIGITS_RE = re.compile(r"(?<![\d])\d(?: \d){3,7}(?![\d])")

_NON_CODE_ALPHANUM_BLOCKLIST = frozenset(
    {
        "HTTP10",
        "HTTP11",
        "HTTPS2",
        "SHA256",
        "SHA512",
        "COVID19",
        "OFFICE365",
        "OAUTH2",
        "BASE64",
        "WIN10",
        "WIN11",
        "IPHONE15",
        "IPHONE16",
        "PIXEL9",
        "Q12026",
        "Q22026",
        "Q32026",
        "Q42026",
        "2025Q1",
        "2025Q2",
        "2025Q3",
        "2025Q4",
        "2026Q1",
        "2026Q2",
        "2026Q3",
        "2026Q4",
    }
)
_ALPHANUM_PREFIX_TRAP_RE = re.compile(
    r"^(?:INV|ORD|TRK|TRX|TXN|REF|SKU|PKG|BOX|FLT|BKG|TKT|DOC|ID|NO|PO|ZIP|UPS|DHL|FDX)\d+",
    re.IGNORECASE,
)

_VERIFY_LINK_CUE_RE = re.compile(
    r"(?:verify|confirm|activate|validate|magic|login|signin|sign-in|auth|reset|"
    r"token|code=|otp=|email-verify|confirm-email|ভেরিফাই|যাচাই|নিশ্চিত)",
    re.IGNORECASE,
)
_URL_TEXT_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?)]}>'\""


@dataclass(frozen=True, slots=True)
class OtpResult:
    """Structured OTP detection output (never contains raw email body)."""

    detected: bool
    code: str | None
    sender: str
    subject: str
    received_at: str
    confidence: float
    status: str  # "confirmed" | "possible" | "none"
    message_id: str
    signals: tuple[str, ...] = ()

    def to_redacted_dict(self) -> dict[str, object]:
        """Serialize metadata safely without exposing the raw OTP value."""
        return {
            "detected": self.detected,
            "code_length": len(self.code) if self.code else 0,
            "sender": self.sender,
            "subject": self.subject,
            "received_at": self.received_at,
            "confidence": self.confidence,
            "status": self.status,
            "message_id": self.message_id,
            "signals": list(self.signals),
        }


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._current_href: str | None = None
        self._current_text: list[str] = []
        self.links: list[tuple[str, str]] = []  # (href, anchor_text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = dict((k.lower(), v) for k, v in attrs).get("href")
            if href:
                self._current_href = href.strip()
                self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            text = " ".join("".join(self._current_text).split())
            self.links.append((self._current_href, text))
            self._current_href = None
            self._current_text = []


def _extract_display_domain(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    host = (parts.hostname or "").strip().lower()
    if not host or "." not in host:
        return None
    return host


def extract_verification_links(
    text_plain: str | None = None,
    html_body: str | None = None,
) -> list[tuple[str, str]]:
    """Return deduplicated `(display_domain, url)` verification links without fetching."""
    found: list[tuple[str, str]] = []
    seen_urls: set[str] = set()

    def _add(url: str, hint_text: str = "") -> None:
        cleaned = url.strip().rstrip(_TRAILING_PUNCT)
        if not cleaned or cleaned in seen_urls:
            return
        domain = _extract_display_domain(cleaned)
        if not domain:
            return
        if _VERIFY_LINK_CUE_RE.search(cleaned) or _VERIFY_LINK_CUE_RE.search(hint_text):
            seen_urls.add(cleaned)
            found.append((domain, cleaned))

    if html_body:
        parser = _AnchorParser()
        parser.feed(html_body)
        parser.close()
        for href, anchor_text in parser.links:
            _add(href, anchor_text)

    if text_plain:
        for match in _URL_TEXT_RE.finditer(text_plain):
            _add(match.group(0))

    return found


_KEYWORD_PATTERNS: dict[tuple[str, ...], re.Pattern[str]] = {}


def _has_keyword(text_lower: str, keywords: tuple[str, ...]) -> bool:
    pattern = _KEYWORD_PATTERNS.get(keywords)
    if pattern is None:
        pattern = re.compile("|".join(re.escape(kw) for kw in keywords))
        _KEYWORD_PATTERNS[keywords] = pattern
    return pattern.search(text_lower) is not None


def _has_keyword_word(text_lower: str, keywords: tuple[str, ...]) -> bool:
    for kw in keywords:
        if kw.isascii() and kw.isalpha():
            if re.search(rf"\b{re.escape(kw)}\b", text_lower):
                return True
        elif kw in text_lower:
            return True
    return False


def _collect_candidates(
    text: str,
    *,
    source: str,
) -> list[tuple[str, int, int, str]]:
    """Return `(normalized_code, start, end, kind)` candidates from `text`."""
    candidates: list[tuple[str, int, int, str]] = []
    occupied: list[tuple[int, int]] = []  # kept sorted by start

    def _overlaps(start: int, end: int) -> bool:
        # Only neighbours in start order can overlap; a linear scan here
        # made candidate collection quadratic on number-dense mail.
        idx = bisect.bisect_right(occupied, (start, end))
        if idx > 0 and occupied[idx - 1][1] > start:
            return True
        return idx < len(occupied) and occupied[idx][0] < end

    def _add(code: str, start: int, end: int, kind: str) -> None:
        candidates.append((code, start, end, kind))
        bisect.insort(occupied, (start, end))

    for m in _PREFIX_CODE_RE.finditer(text):
        start, end = m.span()
        _add(m.group(0), start, end, f"{source}:prefix")

    for m in _SPACED_DIGITS_RE.finditer(text):
        start, end = m.span()
        if _overlaps(start, end):
            continue
        _add(m.group(0).replace(" ", ""), start, end, f"{source}:grouped")

    for m in _GROUPED_CODE_RE.finditer(text):
        start, end = m.span()
        if _overlaps(start, end):
            continue
        raw = m.group(0)
        compact = re.sub(r"[ -]", "", raw)
        # Skip common US/CA phone formats like 555-1234 (7 digits) or 415 555 0199
        if _PHONE_US_PAREN_RE.search(text[max(0, start - 6) : end + 2]):
            continue
        _add(compact, start, end, f"{source}:grouped")

    for m in _PLAIN_NUM_RE.finditer(text):
        start, end = m.span()
        if _overlaps(start, end):
            continue
        _add(m.group(1), start, end, f"{source}:numeric")

    for m in _ALPHANUM_CODE_RE.finditer(text):
        start, end = m.span()
        if _overlaps(start, end):
            continue
        token = m.group(1)
        if not (any(c.isdigit() for c in token) and any(c.isalpha() for c in token)):
            continue
        if token.upper() in _NON_CODE_ALPHANUM_BLOCKLIST or _ALPHANUM_PREFIX_TRAP_RE.match(token):
            continue
        _add(token, start, end, f"{source}:alphanum")

    return candidates


def _is_standalone_line(text: str, start: int, end: int) -> bool:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    if line_end - line_start > 64:
        # A standalone code line is short; avoid slicing/scanning huge
        # single-line bodies for every candidate.
        return False
    line = text[line_start:line_end].strip()
    snippet = text[start:end].strip()
    cleaned_line = line.strip("*:[]()\"'` ")
    return cleaned_line == snippet


@dataclass(frozen=True, slots=True)
class _DocContext:
    """Document-level keyword flags, computed once per message.

    Recomputing these per candidate (keyword scans over the whole body)
    made detection quadratic: a 144 KB number-dense body took >200 s.
    """

    has_strong_doc: bool
    has_weak_doc: bool
    has_strong_subj: bool
    has_weak_subj: bool
    has_expiry_cue: bool
    has_security_cue: bool
    has_promo_trap: bool


def _score_candidate(
    code: str,
    start: int,
    end: int,
    kind: str,
    text: str,
    *,
    doc: _DocContext,
    emphasized_set: set[str],
    sender_has_otp_history: bool,
) -> tuple[float, tuple[str, ...]]:
    signals: list[str] = []
    source, shape = kind.split(":", 1)

    before_short = text[max(0, start - 45) : start]
    after_short = text[end : min(len(text), end + 30)]
    before_local = text[max(0, start - 100) : start].lower()
    after_local = text[end : min(len(text), end + 65)].lower()
    window_lower = before_local + " " + after_local

    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    # Cap the line window: trap checks only need local context, and a
    # single-line 100 KB+ body otherwise makes scoring quadratic.
    line_text = text[max(line_start, start - 200) : min(line_end, end + 200)]
    prev_line_start = text.rfind("\n", 0, max(0, line_start - 1)) + 1 if line_start > 0 else 0
    prev_line_lower = text[max(prev_line_start, line_start - 200) : line_start].lower()

    has_strong_doc = doc.has_strong_doc
    has_weak_doc = doc.has_weak_doc
    has_strong_subj = doc.has_strong_subj
    has_weak_subj = doc.has_weak_subj
    has_strong_near = _has_keyword(window_lower, _STRONG_OTP_KEYWORDS) or _has_keyword(
        prev_line_lower, _STRONG_OTP_KEYWORDS
    )
    has_weak_near = _has_keyword_word(window_lower, _WEAK_OTP_KEYWORDS) or _has_keyword_word(
        prev_line_lower, _WEAK_OTP_KEYWORDS
    )
    has_any_otp_context = has_strong_doc or has_weak_doc or has_strong_subj or has_weak_subj

    # Hard gate: never flag numbers in mail with zero OTP keywords
    if not has_any_otp_context:
        return 0.0, ("no_otp_context",)

    # Base score from candidate shape + proximity
    score = 0.20
    if shape == "prefix":
        score += 0.30
        signals.append("prefixed_code")
    elif shape == "grouped":
        score += 0.12
        signals.append("grouped_code")
    elif shape == "alphanum":
        score += 0.05
        signals.append("alphanum_code")

    if source == "subject":
        if has_strong_subj:
            score += 0.55
            signals.append("subject_code_with_strong_kw")
        elif has_weak_subj:
            score += 0.38
            signals.append("subject_code_with_weak_kw")
    else:
        if has_strong_near:
            score += 0.52
            signals.append("strong_kw_near")
        elif has_strong_doc:
            score += 0.30
            signals.append("strong_kw_doc")
        elif has_weak_near:
            score += 0.32
            signals.append("weak_kw_near")
        elif has_weak_doc:
            score += 0.15
            signals.append("weak_kw_doc")

        if has_strong_subj and (has_strong_near or _is_standalone_line(text, start, end)):
            score += 0.18
            signals.append("subject_strong_kw_boost")
        elif has_strong_subj:
            score += 0.10
            signals.append("subject_strong_kw")

    # Standalone / emphasized boosts (only meaningful when OTP context exists)
    standalone = source == "body" and _is_standalone_line(text, start, end)
    if standalone and (has_strong_doc or has_strong_subj or has_weak_near):
        score += 0.16
        signals.append("standalone_line")

    compact_code = re.sub(r"[ -]", "", code).lower()
    if code.lower() in emphasized_set or compact_code in emphasized_set:
        if has_strong_doc or has_strong_subj or has_weak_near:
            score += 0.14
            signals.append("html_emphasis")

    # Ideal numeric OTP length boost (6 digits is canonical; 4-8 common; 9-10 rare)
    if shape in ("numeric", "grouped"):
        if len(code) == 6:
            score += 0.08
            signals.append("len_6")
        elif len(code) in (4, 5, 7, 8):
            score += 0.03
        elif len(code) >= 9:
            score -= 0.18
            signals.append("len_9_plus_penalty")

    # Supporting expiry & security cues
    if doc.has_expiry_cue:
        score += 0.06
        signals.append("expiry_cue")
    if doc.has_security_cue:
        score += 0.06
        signals.append("security_cue")
    if sender_has_otp_history:
        score += 0.06
        signals.append("sender_history")

    # Alphanumeric codes require strict immediate OTP keyword context
    if shape == "alphanum" and not (has_strong_near or (source == "subject" and has_strong_subj)):
        score -= 0.35
        signals.append("alphanum_weak_context_penalty")

    # ---- Strong trap penalties ----
    if _DECIMAL_BEFORE_RE.search(before_short) or _DECIMAL_AFTER_RE.search(after_short):
        score -= 0.80
        signals.append("trap_decimal")

    if _TIME_AROUND_BEFORE_RE.search(before_short) or _TIME_AROUND_AFTER_RE.search(after_short):
        score -= 0.80
        signals.append("trap_time")

    if _TRAP_PRICE_BEFORE_RE.search(before_short) or _TRAP_PRICE_AFTER_RE.search(after_short):
        score -= 0.90
        signals.append("trap_price")

    if _PHONE_BD_RE.fullmatch(code):
        score -= 0.95
        signals.append("trap_phone_bd")

    if _TRAP_PHONE_BEFORE_RE.search(before_short) or _PLUS_COUNTRY_BEFORE_RE.search(before_short):
        score -= 0.90
        signals.append("trap_phone")

    if _TRAP_TRANSACTION_RE.search(before_short):
        score -= 0.90
        signals.append("trap_transaction_id")
    elif _HASH_NUM_BEFORE_RE.search(before_short) and not has_strong_near:
        score -= 0.55
        signals.append("trap_hash_id")

    if _TRAP_TRANSACTION_WIDE_RE.search(line_text) and not _has_keyword(
        line_text.lower(), _STRONG_OTP_KEYWORDS
    ):
        score -= 0.65
        signals.append("trap_transaction_line")

    if _TRAP_ZIP_BEFORE_RE.search(before_short):
        score -= 0.80
        signals.append("trap_postal_code")

    if _TRAP_UNIT_AFTER_RE.search(after_short):
        score -= 0.75
        signals.append("trap_unit")

    # Years (1990-2035)
    if shape == "numeric" and len(code) == 4:
        val = int(code)
        if 1990 <= val <= 2035:
            if _TRAP_DATE_BEFORE_RE.search(before_short) or _TRAP_DATE_AFTER_RE.search(after_short):
                score -= 0.95
                signals.append("trap_year_date")
            elif not (
                has_strong_near
                and re.search(
                    r"(?:code|otp|pin|passcode|কোড|ওটিপি)\s*(?:is|:|হলো|হল|=|-)?\s*$",
                    before_short,
                    re.IGNORECASE,
                )
            ):
                score -= 0.65
                signals.append("trap_year")

    # Date slash/dash neighbor check (e.g., 2026-12-27)
    if _TRAP_DATE_AFTER_RE.search(after_short) and shape in ("numeric",):
        if re.match(r"^\s*[-/]\d{1,2}[-/]\d{1,4}", after_short):
            score -= 0.90
            signals.append("trap_date")

    # Promo / coupon / marketing codes must not confirm as OTPs
    if _TRAP_PROMO_RE.search(before_local) or (
        doc.has_promo_trap and not has_strong_near and not has_strong_subj
    ):
        score -= 0.80
        signals.append("trap_promo")

    # Direct line prefix trap (e.g., "Call us: 123456" / "Total: 12345")
    if re.search(
        r"^\s*(?:total|amount|price|subtotal|balance|phone|tel|call|order|invoice|track)\b",
        line_text,
        re.IGNORECASE,
    ):
        if not has_strong_near:
            score -= 0.60
            signals.append("trap_line_label")

    clamped = max(0.0, min(1.0, round(score, 4)))
    return clamped, tuple(signals)


def extract_otp(
    subject: str,
    text_plain: str | None = None,
    html_body: str | None = None,
    sender: str = "",
    received_at: str = "",
    message_id: str = "",
    *,
    sender_has_otp_history: bool = False,
) -> OtpResult:
    """Detect an OTP / verification code purely from visible text (zero network/logging)."""
    norm_subject = normalize_digits((subject or "").strip())
    visible_body, emphasized_segments = extract_visible_text(text_plain, html_body)

    subject_lower = norm_subject.lower()
    full_lower = f"{subject_lower}\n{visible_body.lower()}"

    emphasized_set: set[str] = set()
    for seg in emphasized_segments:
        stripped = seg.strip("*:[]()\"'` ")
        emphasized_set.add(stripped.lower())
        emphasized_set.add(re.sub(r"[ -]", "", stripped).lower())

    candidates: list[tuple[str, int, int, str, str]] = []
    for code, start, end, kind in _collect_candidates(norm_subject, source="subject"):
        candidates.append((code, start, end, kind, norm_subject))
    for code, start, end, kind in _collect_candidates(visible_body, source="body"):
        candidates.append((code, start, end, kind, visible_body))

    best_score = 0.0
    best_code: str | None = None
    best_signals: tuple[str, ...] = ()

    doc = _DocContext(
        has_strong_doc=_has_keyword(full_lower, _STRONG_OTP_KEYWORDS),
        has_weak_doc=_has_keyword_word(full_lower, _WEAK_OTP_KEYWORDS),
        has_strong_subj=_has_keyword(subject_lower, _STRONG_OTP_KEYWORDS),
        has_weak_subj=_has_keyword_word(subject_lower, _WEAK_OTP_KEYWORDS),
        has_expiry_cue=_has_keyword(full_lower, _EXPIRY_CUES),
        has_security_cue=_has_keyword(full_lower, _SECURITY_CUES),
        has_promo_trap=bool(_TRAP_PROMO_RE.search(full_lower)),
    )
    for code, start, end, kind, text in candidates:
        score, signals = _score_candidate(
            code,
            start,
            end,
            kind,
            text,
            doc=doc,
            emphasized_set=emphasized_set,
            sender_has_otp_history=sender_has_otp_history,
        )
        if score > best_score:
            best_score = score
            best_code = code
            best_signals = signals

    if best_score >= CONFIRMED_THRESHOLD and best_code is not None:
        return OtpResult(
            detected=True,
            code=best_code,
            sender=sender,
            subject=subject,
            received_at=received_at,
            confidence=best_score,
            status="confirmed",
            message_id=message_id,
            signals=best_signals,
        )

    if best_score >= POSSIBLE_THRESHOLD and best_code is not None:
        return OtpResult(
            detected=True,
            code=best_code,
            sender=sender,
            subject=subject,
            received_at=received_at,
            confidence=best_score,
            status="possible",
            message_id=message_id,
            signals=best_signals,
        )

    return OtpResult(
        detected=False,
        code=None,
        sender=sender,
        subject=subject,
        received_at=received_at,
        confidence=best_score,
        status="none",
        message_id=message_id,
        signals=best_signals,
    )
