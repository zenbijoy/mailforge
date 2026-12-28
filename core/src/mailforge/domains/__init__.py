"""Phase 10 Pro Mailbox: custom domain verification & Stalwart 1.x JMAP adapter."""

from mailforge.domains.stalwart_adapter import (
    JmapError,
    StalwartAccountResult,
    StalwartJmapAdapter,
    StalwartJmapConfig,
)
from mailforge.domains.verification import (
    DnsRecordSpec,
    DomainPolicyError,
    DomainVerificationResult,
    build_expected_dns_records,
    generate_verification_token,
    normalize_custom_domain,
    verify_domain_dns,
)

__all__ = [
    "DnsRecordSpec",
    "DomainPolicyError",
    "DomainVerificationResult",
    "JmapError",
    "StalwartAccountResult",
    "StalwartJmapAdapter",
    "StalwartJmapConfig",
    "build_expected_dns_records",
    "generate_verification_token",
    "normalize_custom_domain",
    "verify_domain_dns",
]
