"""Phase 4 policy & Phase 9 feature-flagged module unit tests."""

from __future__ import annotations

import re
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mailforge.advanced import (
    SUPPORTED_LOCALES,
    TRANSLATIONS,
    SenderRuleSpec,
    detect_link_mismatch,
    detect_punycode_and_homoglyphs,
    evaluate_rules,
    evaluate_sender_leak,
    evaluate_trust_signals,
    inspect_html_privacy,
    load_feature_flags,
    neutralize_remote_images,
    normalize_registrable_domain,
    parse_authentication_results,
    strip_tracking_params,
    translate,
)
from mailforge.policy import (
    DEFAULT_TEMP_TTL_SECONDS,
    MAX_TEMP_TTL_SECONDS,
    MIN_TEMP_TTL_SECONDS,
    RESERVED_LOCAL_PARTS,
    AddressPolicyError,
    assert_not_reserved_local_part,
    extract_routing_target,
    generate_random_local_part,
    is_reserved_local_part,
    normalize_email_address,
    route_plus_tag,
    validate_alias_kind_and_expiry,
    validate_custom_local_part,
)

ROOT_DIR = Path(__file__).resolve().parents[2]


class TestPolicyAndReservedNames(unittest.TestCase):
    def test_exact_187_reserved_names_synced_with_lite(self) -> None:
        self.assertEqual(len(RESERVED_LOCAL_PARTS), 187)
        ts_path = ROOT_DIR / "lite" / "worker" / "src" / "utils" / "reserved_names.ts"
        ts_text = ts_path.read_text(encoding="utf-8")
        # Extract quoted lowercase tokens from the three const arrays
        arrays_section = ts_text.split("export const RESERVED_LOCAL_PARTS", 1)[0]
        ts_names = set(re.findall(r'"([a-z0-9-]+)"', arrays_section))
        self.assertEqual(ts_names, set(RESERVED_LOCAL_PARTS))

    def test_reserved_bypasses_blocked(self) -> None:
        for bad in (
            "admin",
            "ADMIN",
            "  Admin  ",
            "postmaster+test",
            "no_reply",
            "mail.forge",
            "g.o.o.g.l.e",
            "p-o-s-t-m-a-s-t-e-r",
            "bkash",
            "nagad",
            "rocket",
            "upay",
            "dutchbangla",
            "bracbank",
            "аdmin",  # Cyrillic 'а'
            "",
            None,
        ):
            self.assertTrue(is_reserved_local_part(bad), f"Expected blocked: {bad!r}")
            with self.assertRaises(ValueError):
                assert_not_reserved_local_part(bad)

        # Non-reserved normal name passes
        self.assertFalse(is_reserved_local_part("alice.dev"))
        self.assertFalse(is_reserved_local_part("k7m2p9x4"))

    def test_custom_local_part_pre_and_post_prefix(self) -> None:
        self.assertEqual(validate_custom_local_part("Alice.Dev"), "alice.dev")
        with self.assertRaises(AddressPolicyError):
            validate_custom_local_part("min", prefix="ad")  # becomes 'admin'
        with self.assertRaises(AddressPolicyError):
            validate_custom_local_part("admin", prefix="u_")
        with self.assertRaises(AddressPolicyError):
            validate_custom_local_part("alice+tag")
        with self.assertRaises(AddressPolicyError):
            validate_custom_local_part("аlice")  # non-ASCII

    def test_normalize_and_plus_tag_routing(self) -> None:
        addr = normalize_email_address("  Alice+Shop@Example.COM ", allowed_domains=["example.com"])
        self.assertEqual(addr.full_normalized, "alice+shop@example.com")
        self.assertEqual(addr.canonical_normalized, "alice@example.com")
        self.assertEqual(addr.tag, "shop")

        routed = extract_routing_target("Alice+Bank@example.com")
        self.assertEqual(routed.canonical_normalized, "alice@example.com")
        self.assertEqual(route_plus_tag("alice@example.com", "News"), "alice+news@example.com")

        with self.assertRaises(AddressPolicyError):
            normalize_email_address("alice@other.com", allowed_domains=["example.com"])
        with self.assertRaises(AddressPolicyError):
            normalize_email_address("alice+a+b@example.com")
        with self.assertRaises(AddressPolicyError):
            normalize_email_address("аlice@example.com")

    def test_random_local_part_40bit_entropy(self) -> None:
        samples = {generate_random_local_part() for _ in range(500)}
        self.assertEqual(len(samples), 500)
        for s in samples:
            self.assertGreaterEqual(len(s), 8)
            self.assertFalse(is_reserved_local_part(s))
        with self.assertRaises(AddressPolicyError):
            generate_random_local_part(num_bytes=4)

    def test_alias_kind_and_expiry(self) -> None:
        now = datetime(2026, 12, 27, 10, 0, tzinfo=UTC)
        kind, exp = validate_alias_kind_and_expiry("permanent", now=now)
        self.assertEqual((kind, exp), ("permanent", None))
        with self.assertRaises(AddressPolicyError):
            validate_alias_kind_and_expiry("permanent", ttl_seconds=3600, now=now)

        kind, exp = validate_alias_kind_and_expiry("temporary", now=now)
        self.assertEqual(kind, "temporary")
        self.assertEqual(exp, now + timedelta(seconds=DEFAULT_TEMP_TTL_SECONDS))

        _, exp_min = validate_alias_kind_and_expiry(
            "temporary", ttl_seconds=MIN_TEMP_TTL_SECONDS, now=now
        )
        self.assertEqual(exp_min, now + timedelta(seconds=MIN_TEMP_TTL_SECONDS))
        _, exp_max = validate_alias_kind_and_expiry(
            "temporary", ttl_seconds=MAX_TEMP_TTL_SECONDS, now=now
        )
        self.assertEqual(exp_max, now + timedelta(seconds=MAX_TEMP_TTL_SECONDS))

        with self.assertRaises(AddressPolicyError):
            validate_alias_kind_and_expiry(
                "temporary", ttl_seconds=MIN_TEMP_TTL_SECONDS - 1, now=now
            )
        with self.assertRaises(AddressPolicyError):
            validate_alias_kind_and_expiry(
                "temporary", ttl_seconds=MAX_TEMP_TTL_SECONDS + 1, now=now
            )


class TestLeakDetector(unittest.TestCase):
    def test_registrable_domain_and_leak_detection(self) -> None:
        self.assertEqual(normalize_registrable_domain("mail.news.example.com"), "example.com")
        self.assertEqual(normalize_registrable_domain("alerts.shop.co.uk"), "shop.co.uk")
        self.assertEqual(normalize_registrable_domain("otp.bank.com.bd"), "bank.com.bd")

        first = evaluate_sender_leak(None, "GitHub <noreply@github.com>")
        self.assertTrue(first.should_record_first)
        self.assertFalse(first.is_leak_flagged)
        self.assertEqual(first.first_sender_domain, "github.com")

        same_sub = evaluate_sender_leak("github.com", "alerts@mail.github.com")
        self.assertFalse(same_sub.should_record_first)
        self.assertFalse(same_sub.is_leak_flagged)

        leaked = evaluate_sender_leak("github.com", "promo@spammer-broker.net")
        self.assertTrue(leaked.is_leak_flagged)
        self.assertIsNotNone(leaked.warning)
        self.assertIn("spammer-broker.net", leaked.warning or "")


class TestRulesEngine(unittest.TestCase):
    def test_allow_block_priority_and_safe_glob(self) -> None:
        rules = [
            SenderRuleSpec(
                "r1", "block", "sender_domain", "subdomain", "ads.example.com", "spam", priority=10
            ),
            SenderRuleSpec(
                "r2",
                "allow",
                "sender_email",
                "exact",
                "billing@sub.ads.example.com",
                "notify",
                priority=20,
            ),
            SenderRuleSpec(
                "r3", "block", "subject", "contains", "crypto giveaway", "archive", priority=30
            ),
            SenderRuleSpec(
                "r4", "block", "sender_email", "glob", "*@spam-*.test", "spam", priority=40
            ),
            SenderRuleSpec(
                "r5", "block", "sender_domain", "exact", "disabled.test", "spam", enabled=False
            ),
        ]

        res_allow = evaluate_rules(rules, sender="billing@sub.ads.example.com", subject="Invoice")
        self.assertTrue(res_allow.allowed)
        self.assertFalse(res_allow.blocked)
        self.assertEqual(res_allow.actions, ("notify",))

        res_block_sub = evaluate_rules(rules, sender="promo@trk.ads.example.com", subject="Hi")
        self.assertTrue(res_block_sub.blocked)
        self.assertEqual(res_block_sub.actions, ("spam",))

        res_glob = evaluate_rules(rules, sender="bot@spam-99.test", subject="Hello")
        self.assertTrue(res_glob.blocked)
        self.assertIn("r4", res_glob.matched_rule_ids)

        res_disabled = evaluate_rules(rules, sender="user@disabled.test", subject="Hello")
        self.assertFalse(res_disabled.blocked)
        self.assertFalse(res_disabled.allowed)

        # Reject excessive wildcards (ReDoS prevention)
        with self.assertRaises(ValueError):
            evaluate_rules(
                [SenderRuleSpec("bad", "block", "subject", "glob", "a*b*c*d*e*f*g*h")],
                sender="a@b.com",
                subject="test",
            )


class TestPrivacyShield(unittest.TestCase):
    def test_strip_tracking_params(self) -> None:
        cleaned, count = strip_tracking_params(
            "https://example.com/item?id=42&utm_source=mail&utm_campaign=x&fbclid=abc&gclid=xyz&mc_eid=123&igshid=qq&msclkid=m"
        )
        self.assertEqual(cleaned, "https://example.com/item?id=42")
        self.assertEqual(count, 7)

    def test_link_mismatch_and_remote_images(self) -> None:
        mismatch = detect_link_mismatch("paypal.com", "https://evil-login.example.net/steal")
        self.assertIsNotNone(mismatch)
        self.assertEqual(mismatch.displayed_host, "paypal.com")
        self.assertEqual(mismatch.actual_host, "evil-login.example.net")

        self.assertIsNone(detect_link_mismatch("docs.example.com", "https://example.com/docs"))

        html_in = (
            '<p><a href="https://evil.test/login?utm_source=email&keep=1">bank.com</a></p>'
            '<img src="https://track.test/pixel.png" alt="tracker" />'
        )
        result = inspect_html_privacy(html_in)
        self.assertEqual(result.remote_images_blocked, 1)
        self.assertEqual(result.tracking_params_stripped, 1)
        self.assertEqual(len(result.link_mismatches), 1)
        self.assertIn("data-blocked-remote-src=", result.sanitized_html)
        self.assertNotIn(' src="https://track.test', result.sanitized_html)
        self.assertNotIn("utm_source=", result.sanitized_html)
        self.assertIn("keep=1", result.sanitized_html)

        neutralized, blocked_n = neutralize_remote_images('<img src="http://a.test/1.gif">')
        self.assertEqual(blocked_n, 1)
        self.assertIn("blocked-remote-image", neutralized)


class TestTrustSignals(unittest.TestCase):
    def test_auth_results_parsing(self) -> None:
        header = "mx.cloudflare.net; spf=pass smtp.mailfrom=github.com; dkim=pass; dmarc=pass"
        auth = parse_authentication_results(header)
        self.assertEqual((auth.spf, auth.dkim, auth.dmarc), ("pass", "pass", "pass"))

        report_ok = evaluate_trust_signals(
            sender="notifications@github.com",
            authentication_results=header,
            reply_to="reply@github.com",
        )
        self.assertEqual(report_ok.overall_level, "trusted")
        self.assertFalse(report_ok.reply_to_mismatch)

    def test_homoglyph_punycode_and_reply_to_mismatch(self) -> None:
        is_puny, is_risk, warns = detect_punycode_and_homoglyphs("xn--pple-43d.com")
        self.assertTrue(is_puny)
        self.assertTrue(is_risk)
        self.assertGreaterEqual(len(warns), 1)

        is_puny2, is_risk2, _ = detect_punycode_and_homoglyphs("pаypal.com")  # Cyrillic 'а'
        self.assertFalse(is_puny2)
        self.assertTrue(is_risk2)

        report_bad = evaluate_trust_signals(
            sender="billing@pаypal.com",
            authentication_results="spf=fail; dkim=none; dmarc=fail",
            reply_to="attacker@evil-collector.net",
        )
        self.assertEqual(report_bad.overall_level, "warning")
        self.assertTrue(report_bad.reply_to_mismatch)
        self.assertTrue(report_bad.has_homoglyph_risk)


class TestI18nAndFeatureFlags(unittest.TestCase):
    def test_i18n_en_bn_exact_parity(self) -> None:
        self.assertEqual(SUPPORTED_LOCALES, ("en", "bn"))
        en_keys = set(TRANSLATIONS["en"].keys())
        bn_keys = set(TRANSLATIONS["bn"].keys())
        self.assertEqual(en_keys, bn_keys)
        for key in en_keys:
            self.assertTrue(TRANSLATIONS["en"][key].strip())
            self.assertTrue(TRANSLATIONS["bn"][key].strip())
        self.assertEqual(translate("nav.inbox", "bn"), "ইনবক্স")
        self.assertEqual(translate("nav.inbox", "fr"), "Inbox")  # fallback EN

    def test_feature_flags_env_parsing(self) -> None:
        defaults = load_feature_flags({})
        self.assertTrue(defaults.leak_detector)
        self.assertTrue(defaults.bangla_ui)
        self.assertFalse(defaults.telegram_bot)
        self.assertFalse(defaults.passkeys)

        custom = load_feature_flags(
            {
                "MF_FF_LEAK_DETECTOR": "false",
                "MF_FF_PASSKEYS": "1",
                "MF_FF_TELEGRAM_BOT": "yes",
                "MF_FF_PRIVACY_SHIELD": "invalid_value",
            }
        )
        self.assertFalse(custom.leak_detector)
        self.assertTrue(custom.passkeys)
        self.assertTrue(custom.telegram_bot)
        self.assertTrue(custom.privacy_shield)  # invalid falls back to default
        self.assertIn("bangla_ui", custom.as_dict())


if __name__ == "__main__":
    unittest.main()
