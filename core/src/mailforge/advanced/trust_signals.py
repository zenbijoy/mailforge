"""Trust signals: SPF/DKIM/DMARC parsing, punycode/homograph detection, reply-to mismatch."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from email.utils import parseaddr

_AUTH_STATUS_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class AuthSignals:
    """Parsed authentication statuses from `Authentication-Results`."""

    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"


@dataclass(frozen=True, slots=True)
class TrustReport:
    """Combined sender authenticity and lookalike risk summary."""

    spf: str
    dkim: str
    dmarc: str
    is_punycode: bool
    has_homoglyph_risk: bool
    reply_to_mismatch: bool
    sender_domain: str
    reply_to_domain: str | None
    warnings: tuple[str, ...]
    overall_level: str  # "trusted" | "caution" | "warning"


def parse_authentication_results(header_value: str | None) -> AuthSignals:
    """Parse `spf`, `dkim`, and `dmarc` statuses from `Authentication-Results`."""
    if not header_value:
        return AuthSignals()
    statuses = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for match in _AUTH_STATUS_RE.finditer(header_value):
        mech = match.group(1).lower()
        status = match.group(2).lower()
        # Keep pass if already seen; otherwise record latest failure/result
        if statuses[mech] == "none" or status == "fail":
            statuses[mech] = status
    return AuthSignals(spf=statuses["spf"], dkim=statuses["dkim"], dmarc=statuses["dmarc"])


def _char_script_bucket(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "BENGALI" in name:
        return "BENGALI"
    if "ARABIC" in name:
        return "ARABIC"
    if "DEVANAGARI" in name:
        return "DEVANAGARI"
    if "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name:
        return "CJK"
    return "OTHER"


def detect_punycode_and_homoglyphs(domain: str) -> tuple[bool, bool, tuple[str, ...]]:
    """Detect punycode (`xn--`), non-ASCII labels, and mixed-script homograph risks."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return False, False, ()

    warnings: list[str] = []
    labels = clean.split(".")
    is_punycode = any(lbl.startswith("xn--") for lbl in labels)
    has_non_ascii = any(ord(ch) > 0x7F for ch in clean)
    has_homoglyph_risk = False

    if is_punycode:
        warnings.append("Domain uses punycode (xn--) internationalized encoding")

    scripts_seen: set[str] = set()
    for ch in clean:
        bucket = _char_script_bucket(ch)
        if bucket:
            scripts_seen.add(bucket)

    if len(scripts_seen) > 1:
        has_homoglyph_risk = True
        warnings.append(
            f"Domain mixes multiple character scripts ({', '.join(sorted(scripts_seen))})"
        )
    elif has_non_ascii and scripts_seen & {"CYRILLIC", "GREEK"}:
        has_homoglyph_risk = True
        warnings.append("Domain uses Cyrillic/Greek characters that may mimic Latin letters")

    # Try decoding punycode labels safely to inspect decoded scripts
    if is_punycode:
        decoded_scripts: set[str] = set()
        try:
            decoded = clean.encode("ascii").decode("idna")
            for ch in decoded:
                bucket = _char_script_bucket(ch)
                if bucket:
                    decoded_scripts.add(bucket)
            if len(decoded_scripts) > 1 or (decoded_scripts & {"CYRILLIC", "GREEK"}):
                has_homoglyph_risk = True
                warnings.append("Decoded punycode domain carries homograph/spoofing risk")
        except (UnicodeError, ValueError):
            has_homoglyph_risk = True
            warnings.append("Malformed punycode domain")

    return is_punycode, has_homoglyph_risk, tuple(warnings)


def _extract_domain(header_addr: str | None) -> str:
    if not header_addr:
        return ""
    _, email = parseaddr(header_addr)
    addr = (email or header_addr).strip().lower()
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].rstrip(" .>")


def evaluate_trust_signals(
    *,
    sender: str,
    authentication_results: str | None = None,
    reply_to: str | None = None,
) -> TrustReport:
    """Build a complete trust & spoofing report for an incoming email."""
    auth = parse_authentication_results(authentication_results)
    sender_domain = _extract_domain(sender)
    reply_to_domain = _extract_domain(reply_to) or None

    is_punycode, has_homoglyph_risk, domain_warnings = detect_punycode_and_homoglyphs(
        sender_domain
    )
    warnings = list(domain_warnings)

    if auth.spf in ("fail", "softfail", "permerror"):
        warnings.append(f"SPF check returned {auth.spf}")
    if auth.dkim in ("fail", "permerror"):
        warnings.append(f"DKIM check returned {auth.dkim}")
    if auth.dmarc in ("fail", "permerror"):
        warnings.append(f"DMARC check returned {auth.dmarc}")

    reply_to_mismatch = False
    if reply_to_domain and sender_domain and reply_to_domain != sender_domain:
        if not (
            reply_to_domain.endswith(f".{sender_domain}")
            or sender_domain.endswith(f".{reply_to_domain}")
        ):
            reply_to_mismatch = True
            warnings.append(
                f"Reply-To domain '{reply_to_domain}' differs from sender '{sender_domain}'"
            )

    if (
        has_homoglyph_risk
        or auth.dmarc == "fail"
        or (auth.spf == "fail" and auth.dkim == "fail")
    ):
        level = "warning"
    elif (
        warnings
        or is_punycode
        or reply_to_mismatch
        or auth.spf != "pass"
        or auth.dkim != "pass"
        or auth.dmarc not in ("pass", "bestguesspass")
    ):
        level = "caution"
    else:
        level = "trusted"

    return TrustReport(
        spf=auth.spf,
        dkim=auth.dkim,
        dmarc=auth.dmarc,
        is_punycode=is_punycode,
        has_homoglyph_risk=has_homoglyph_risk,
        reply_to_mismatch=reply_to_mismatch,
        sender_domain=sender_domain,
        reply_to_domain=reply_to_domain,
        warnings=tuple(warnings),
        overall_level=level,
    )
