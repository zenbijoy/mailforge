"""Leak detector: tracks first sender domain per alias and flags unexpected senders."""

from __future__ import annotations

from dataclasses import dataclass
from email.utils import parseaddr

# Common two-level public suffixes (heuristic eTLD+1 without external network/PSL dep)
_TWO_LEVEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "com.bd",
        "net.bd",
        "org.bd",
        "edu.bd",
        "gov.bd",
        "ac.bd",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "ac.in",
        "com.br",
        "com.mx",
        "co.nz",
        "com.sg",
        "com.cn",
        "co.za",
    }
)


@dataclass(frozen=True, slots=True)
class LeakCheckResult:
    """Result of comparing an incoming sender domain against an alias's first sender."""

    first_sender_domain: str
    current_sender_domain: str
    should_record_first: bool
    is_leak_flagged: bool
    warning: str | None


def normalize_registrable_domain(domain: str) -> str:
    """Normalize a hostname to a heuristic registrable domain (eTLD+1)."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def extract_sender_domain(sender: str) -> str:
    """Extract normalized registrable domain from an email address or display-name header."""
    _, addr = parseaddr(sender or "")
    candidate = addr or (sender or "")
    if "@" not in candidate:
        return normalize_registrable_domain(candidate)
    _, raw_domain = candidate.rsplit("@", 1)
    return normalize_registrable_domain(raw_domain.strip("> "))


def evaluate_sender_leak(
    first_sender_domain: str | None,
    current_sender: str,
) -> LeakCheckResult:
    """Compare `current_sender` against the alias's recorded `first_sender_domain`."""
    current_domain = extract_sender_domain(current_sender)
    first_clean = normalize_registrable_domain(first_sender_domain or "")

    if not current_domain:
        return LeakCheckResult(
            first_sender_domain=first_clean,
            current_sender_domain="",
            should_record_first=False,
            is_leak_flagged=False,
            warning=None,
        )

    if not first_clean:
        return LeakCheckResult(
            first_sender_domain=current_domain,
            current_sender_domain=current_domain,
            should_record_first=True,
            is_leak_flagged=False,
            warning=None,
        )

    if current_domain == first_clean:
        return LeakCheckResult(
            first_sender_domain=first_clean,
            current_sender_domain=current_domain,
            should_record_first=False,
            is_leak_flagged=False,
            warning=None,
        )

    return LeakCheckResult(
        first_sender_domain=first_clean,
        current_sender_domain=current_domain,
        should_record_first=False,
        is_leak_flagged=True,
        warning=(
            f"Unexpected sender domain '{current_domain}' — this alias previously "
            f"received mail from '{first_clean}'. Address may have been leaked or shared."
        ),
    )
