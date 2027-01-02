"""Custom domain normalization, DNS record generation, and safe TXT/MX/SPF/DKIM/DMARC checks."""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from typing import Any

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RESERVED_TLDS = frozenset({"localhost", "local", "internal", "invalid"})

DnsResolver = Callable[[str, str], list[str]]
AsyncDnsResolver = Callable[[str, str], Awaitable[list[str]]]


class DomainPolicyError(ValueError):
    """Raised when a requested custom domain is invalid, reserved, or disallowed."""


@dataclass(frozen=True, slots=True)
class DnsRecordSpec:
    record_type: str
    name: str
    value: str
    purpose: str
    required: bool = True


@dataclass(frozen=True, slots=True)
class DomainVerificationResult:
    verified: bool
    txt_verified: bool
    mx_verified: bool
    spf_present: bool
    dkim_present: bool
    dmarc_present: bool
    detail: str


def normalize_custom_domain(
    raw_domain: str,
    *,
    operator_domains: Collection[str] = (),
) -> str:
    """Validate and normalize an ASCII custom domain; blocks operator/reserved domains."""
    if not isinstance(raw_domain, str):
        raise DomainPolicyError("Domain must be a string.")
    domain = raw_domain.strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        raise DomainPolicyError("Domain length must be between 1 and 253 characters.")
    if any(ord(ch) > 127 for ch in domain):
        raise DomainPolicyError("Domain must be ASCII/punycode encoded.")
    if "://" in domain or "/" in domain or ":" in domain or "@" in domain:
        raise DomainPolicyError("Provide a bare domain name without scheme, port, or path.")

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise DomainPolicyError("IP addresses cannot be added as custom domains.")

    labels = domain.split(".")
    if len(labels) < 2:
        raise DomainPolicyError("Domain must contain at least one dot.")
    if labels[-1] in _RESERVED_TLDS:
        raise DomainPolicyError(f"Reserved TLD '.{labels[-1]}' is not allowed.")
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise DomainPolicyError(f"Invalid domain label: {label!r}.")

    for op_domain in operator_domains:
        op_clean = op_domain.strip().lower().rstrip(".")
        if op_clean and (domain == op_clean or domain.endswith(f".{op_clean}")):
            raise DomainPolicyError("Operator-managed domains cannot be claimed.")

    return domain


def generate_verification_token() -> str:
    """Generate a unique DNS TXT verification value (``mf-verify=<token>``)."""
    return f"mf-verify={secrets.token_urlsafe(24)}"


def build_expected_dns_records(
    domain: str,
    verification_token: str,
    *,
    mx_host: str = "mail.mailforge.example",
    spf_include: str | None = None,
    dkim_selector: str = "mailforge",
    dkim_public_key: str = "<generated-by-stalwart>",
    dmarc_rua: str = "mailto:postmaster@mailforge.example",
) -> list[DnsRecordSpec]:
    """Return expected DNS records for custom-domain ownership & deliverability."""
    spf_val = f"v=spf1 mx include:{spf_include} ~all" if spf_include else "v=spf1 mx ~all"
    return [
        DnsRecordSpec(
            record_type="TXT",
            name=f"_mailforge.{domain}",
            value=verification_token,
            purpose="ownership_verification",
            required=True,
        ),
        DnsRecordSpec(
            record_type="MX",
            name=domain,
            value=f"10 {mx_host}.",
            purpose="inbound_routing",
            required=True,
        ),
        DnsRecordSpec(
            record_type="TXT",
            name=domain,
            value=spf_val,
            purpose="spf",
            required=False,
        ),
        DnsRecordSpec(
            record_type="TXT",
            name=f"{dkim_selector}._domainkey.{domain}",
            value=f"v=DKIM1; k=rsa; p={dkim_public_key}",
            purpose="dkim",
            required=False,
        ),
        DnsRecordSpec(
            record_type="TXT",
            name=f"_dmarc.{domain}",
            value=f"v=DMARC1; p=quarantine; rua={dmarc_rua}",
            purpose="dmarc",
            required=False,
        ),
    ]


def _safe_query(resolver: DnsResolver, name: str, record_type: str) -> list[str]:
    try:
        results = resolver(name, record_type)
        return [str(r).strip().strip('"') for r in (results or []) if str(r).strip()]
    except Exception:
        return []


async def _safe_query_async(resolver: AsyncDnsResolver, name: str, record_type: str) -> list[str]:
    try:
        results = await resolver(name, record_type)
        return [str(r).strip().strip('"') for r in (results or []) if str(r).strip()]
    except Exception:
        return []


def _evaluate_dns_answers(
    *,
    expected_txt: str,
    expected_mx_host: str | None,
    txt_values: list[str],
    mx_values_raw: list[str],
    root_txt_raw: list[str],
    dkim_txt_raw: list[str],
    dmarc_txt_raw: list[str],
) -> DomainVerificationResult:
    txt_ok = any(v == expected_txt for v in txt_values)

    mx_values = [v.lower().rstrip(".") for v in mx_values_raw]
    if expected_mx_host:
        target_mx = expected_mx_host.strip().lower().rstrip(".")
        mx_ok = any(target_mx in v for v in mx_values)
    else:
        mx_ok = len(mx_values) > 0

    root_txt = [v.lower() for v in root_txt_raw]
    spf_ok = any(v.startswith("v=spf1") for v in root_txt)

    dkim_txt = [v.lower() for v in dkim_txt_raw]
    dkim_ok = any("v=dkim1" in v for v in dkim_txt)

    dmarc_txt = [v.lower() for v in dmarc_txt_raw]
    dmarc_ok = any(v.startswith("v=dmarc1") for v in dmarc_txt)

    verified = txt_ok and (mx_ok if expected_mx_host else True)
    detail = "verified" if verified else ("missing_ownership_txt" if not txt_ok else "mx_mismatch")
    return DomainVerificationResult(
        verified=verified,
        txt_verified=txt_ok,
        mx_verified=mx_ok,
        spf_present=spf_ok,
        dkim_present=dkim_ok,
        dmarc_present=dmarc_ok,
        detail=detail,
    )


def verify_domain_dns(
    domain: str,
    expected_txt: str,
    *,
    resolver: DnsResolver | None = None,
    expected_mx_host: str | None = None,
    dkim_selector: str = "mailforge",
) -> DomainVerificationResult:
    """Synchronous check with an injected resolver (tests / scripts).

    Production code must use :func:`verify_domain_dns_async`, which has a
    real default resolver and never blocks the event loop.
    """
    if resolver is None:
        return DomainVerificationResult(
            verified=False,
            txt_verified=False,
            mx_verified=False,
            spf_present=False,
            dkim_present=False,
            dmarc_present=False,
            detail="dns_resolver_not_configured",
        )
    return _evaluate_dns_answers(
        expected_txt=expected_txt,
        expected_mx_host=expected_mx_host,
        txt_values=_safe_query(resolver, f"_mailforge.{domain}", "TXT"),
        mx_values_raw=_safe_query(resolver, domain, "MX"),
        root_txt_raw=_safe_query(resolver, domain, "TXT"),
        dkim_txt_raw=_safe_query(resolver, f"{dkim_selector}._domainkey.{domain}", "TXT"),
        dmarc_txt_raw=_safe_query(resolver, f"_dmarc.{domain}", "TXT"),
    )


def _format_rdata(record_type: str, rdata: Any) -> str:
    if record_type == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings:
            return b"".join(strings).decode("utf-8", errors="replace")
    if record_type == "MX":
        exchange = str(getattr(rdata, "exchange", "")).rstrip(".")
        preference = getattr(rdata, "preference", "")
        return f"{preference} {exchange}".strip()
    return str(rdata)


def make_default_async_resolver(
    *,
    nameservers: Collection[str] = (),
    timeout_seconds: float = 5.0,
) -> AsyncDnsResolver:
    """Default production resolver: dnspython async, system config by default.

    Returns [] for NXDOMAIN/no-answer/timeout so verification reports the
    missing record instead of raising. Never blocks the event loop.
    """

    async def _resolve(name: str, record_type: str) -> list[str]:
        import dns.asyncresolver
        import dns.exception

        resolver = dns.asyncresolver.Resolver(configure=not nameservers)
        if nameservers:
            resolver.nameservers = list(nameservers)
        resolver.lifetime = timeout_seconds
        try:
            answer = await resolver.resolve(name, record_type)
        except dns.exception.DNSException:
            return []
        return [_format_rdata(record_type, rdata) for rdata in answer]

    return _resolve


async def verify_domain_dns_async(
    domain: str,
    expected_txt: str,
    *,
    resolver: AsyncDnsResolver | None = None,
    expected_mx_host: str | None = None,
    dkim_selector: str = "mailforge",
    nameservers: Collection[str] = (),
) -> DomainVerificationResult:
    """Check TXT ownership + MX/SPF/DKIM/DMARC with the default async resolver."""
    active = resolver or make_default_async_resolver(nameservers=nameservers)
    return _evaluate_dns_answers(
        expected_txt=expected_txt,
        expected_mx_host=expected_mx_host,
        txt_values=await _safe_query_async(active, f"_mailforge.{domain}", "TXT"),
        mx_values_raw=await _safe_query_async(active, domain, "MX"),
        root_txt_raw=await _safe_query_async(active, domain, "TXT"),
        dkim_txt_raw=await _safe_query_async(active, f"{dkim_selector}._domainkey.{domain}", "TXT"),
        dmarc_txt_raw=await _safe_query_async(active, f"_dmarc.{domain}", "TXT"),
    )
