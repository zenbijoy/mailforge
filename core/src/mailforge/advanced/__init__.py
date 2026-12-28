"""Phase 9 feature-flagged modules (pure Python stdlib, zero network access)."""

from .feature_flags import FeatureFlags, load_feature_flags
from .i18n import SUPPORTED_LOCALES, TRANSLATIONS, translate
from .leak_detector import (
    LeakCheckResult,
    evaluate_sender_leak,
    extract_sender_domain,
    normalize_registrable_domain,
)
from .privacy_shield import (
    LinkMismatchWarning,
    PrivacyInspectionResult,
    detect_link_mismatch,
    inspect_html_privacy,
    neutralize_remote_images,
    strip_tracking_params,
)
from .rules_engine import (
    VALID_ACTIONS,
    VALID_LIST_TYPES,
    VALID_MATCH_TYPES,
    RuleEvaluationResult,
    SenderRuleSpec,
    evaluate_rules,
)
from .trust_signals import (
    AuthSignals,
    TrustReport,
    detect_punycode_and_homoglyphs,
    evaluate_trust_signals,
    parse_authentication_results,
)

__all__ = [
    "SUPPORTED_LOCALES",
    "TRANSLATIONS",
    "VALID_ACTIONS",
    "VALID_LIST_TYPES",
    "VALID_MATCH_TYPES",
    "AuthSignals",
    "FeatureFlags",
    "LeakCheckResult",
    "LinkMismatchWarning",
    "PrivacyInspectionResult",
    "RuleEvaluationResult",
    "SenderRuleSpec",
    "TrustReport",
    "detect_link_mismatch",
    "detect_punycode_and_homoglyphs",
    "evaluate_rules",
    "evaluate_sender_leak",
    "evaluate_trust_signals",
    "extract_sender_domain",
    "inspect_html_privacy",
    "load_feature_flags",
    "neutralize_remote_images",
    "normalize_registrable_domain",
    "parse_authentication_results",
    "strip_tracking_params",
    "translate",
]
