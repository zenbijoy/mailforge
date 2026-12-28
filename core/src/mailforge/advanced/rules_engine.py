"""Safe per-alias allow/block sender rules engine (zero regex, ReDoS-proof)."""

from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from dataclasses import dataclass
from email.utils import parseaddr

VALID_LIST_TYPES = frozenset({"allow", "block"})
VALID_MATCH_TYPES = frozenset({"exact", "domain", "subdomain", "contains", "glob"})
VALID_ACTIONS = frozenset({"archive", "spam", "notify", "webhook"})

MAX_PATTERN_LENGTH = 256
MAX_GLOB_WILDCARDS = 6


@dataclass(frozen=True, slots=True)
class SenderRuleSpec:
    """Declarative sender rule attached to an alias."""

    rule_id: str
    list_type: str       # "allow" | "block"
    match_field: str     # "sender_email" | "sender_domain" | "subject"
    match_type: str      # "exact" | "domain" | "subdomain" | "contains" | "glob"
    pattern: str
    action: str = "spam"  # "archive" | "spam" | "notify" | "webhook"
    enabled: bool = True
    priority: int = 100


@dataclass(frozen=True, slots=True)
class RuleEvaluationResult:
    """Outcome of evaluating rules against one incoming message."""

    allowed: bool
    blocked: bool
    actions: tuple[str, ...]
    matched_rule_ids: tuple[str, ...]


def _validate_rule(rule: SenderRuleSpec) -> None:
    if rule.list_type not in VALID_LIST_TYPES:
        raise ValueError(f"Invalid list_type: {rule.list_type!r}")
    if rule.match_field not in ("sender_email", "sender_domain", "subject"):
        raise ValueError(f"Invalid match_field: {rule.match_field!r}")
    if rule.match_type not in VALID_MATCH_TYPES:
        raise ValueError(f"Invalid match_type: {rule.match_type!r}")
    if rule.action not in VALID_ACTIONS:
        raise ValueError(f"Invalid action: {rule.action!r}")
    if not rule.pattern or len(rule.pattern) > MAX_PATTERN_LENGTH:
        raise ValueError(f"Pattern must be 1..{MAX_PATTERN_LENGTH} chars")
    if rule.match_type == "glob":
        wc_count = rule.pattern.count("*") + rule.pattern.count("?")
        if wc_count > MAX_GLOB_WILDCARDS:
            raise ValueError(f"Glob pattern exceeds max {MAX_GLOB_WILDCARDS} wildcards")


def _extract_email_and_domain(sender: str) -> tuple[str, str]:
    _, addr = parseaddr(sender or "")
    email = (addr or sender or "").strip().lower()
    domain = email.rsplit("@", 1)[1].rstrip(".") if "@" in email else ""
    return email, domain


def _matches(rule: SenderRuleSpec, value: str) -> bool:
    if not value:
        return False
    val = value.strip().lower()
    pat = rule.pattern.strip().lower()

    if rule.match_type == "exact":
        return val == pat
    if rule.match_type == "domain":
        return val == pat
    if rule.match_type == "subdomain":
        return val == pat or val.endswith(f".{pat}")
    if rule.match_type == "contains":
        return pat in val
    if rule.match_type == "glob":
        return fnmatch.fnmatchcase(val, pat)
    return False


def evaluate_rules(
    rules: Sequence[SenderRuleSpec],
    *,
    sender: str,
    subject: str,
) -> RuleEvaluationResult:
    """Evaluate enabled rules sorted by priority (lower number runs first).

    Explicit `allow` matches override `block` spam/archive actions while still
    collecting `notify`/`webhook` actions from matching rules.
    """
    sender_email, sender_domain = _extract_email_and_domain(sender)
    field_values = {
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "subject": subject or "",
    }

    active_rules = sorted(
        (r for r in rules if r.enabled),
        key=lambda r: (r.priority, r.rule_id),
    )

    matched_allow: list[SenderRuleSpec] = []
    matched_block: list[SenderRuleSpec] = []
    matched_ids: list[str] = []

    for rule in active_rules:
        _validate_rule(rule)
        target_value = field_values[rule.match_field]
        if _matches(rule, target_value):
            matched_ids.append(rule.rule_id)
            if rule.list_type == "allow":
                matched_allow.append(rule)
            else:
                matched_block.append(rule)

    actions: list[str] = []
    seen_actions: set[str] = set()

    def _add_action(act: str) -> None:
        if act not in seen_actions:
            seen_actions.add(act)
            actions.append(act)

    if matched_allow:
        for rule in matched_allow:
            _add_action(rule.action)
        return RuleEvaluationResult(
            allowed=True,
            blocked=False,
            actions=tuple(actions),
            matched_rule_ids=tuple(matched_ids),
        )

    if matched_block:
        for rule in matched_block:
            _add_action(rule.action)
        return RuleEvaluationResult(
            allowed=False,
            blocked=True,
            actions=tuple(actions),
            matched_rule_ids=tuple(matched_ids),
        )

    return RuleEvaluationResult(
        allowed=False,
        blocked=False,
        actions=(),
        matched_rule_ids=(),
    )
