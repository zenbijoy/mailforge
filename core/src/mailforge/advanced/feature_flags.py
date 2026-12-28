"""Environment-driven feature flags for Phase 9 modules."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in _TRUTHY:
        return True
    if cleaned in _FALSY:
        return False
    return default


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Toggleable Phase 9 capabilities (safe defaults, zero hidden paid integrations)."""

    leak_detector: bool = True
    rules: bool = True
    privacy_shield: bool = True
    trust_signals: bool = True
    bangla_ui: bool = True
    web_push: bool = False
    telegram_bot: bool = False
    passkeys: bool = False
    data_export: bool = True
    browser_extension: bool = False

    def as_dict(self) -> dict[str, bool]:
        return {
            "leak_detector": self.leak_detector,
            "rules": self.rules,
            "privacy_shield": self.privacy_shield,
            "trust_signals": self.trust_signals,
            "bangla_ui": self.bangla_ui,
            "web_push": self.web_push,
            "telegram_bot": self.telegram_bot,
            "passkeys": self.passkeys,
            "data_export": self.data_export,
            "browser_extension": self.browser_extension,
        }


def load_feature_flags(env: Mapping[str, str] | None = None) -> FeatureFlags:
    """Load `FeatureFlags` from `MF_FF_*` environment variables."""
    source = os.environ if env is None else env
    return FeatureFlags(
        leak_detector=_parse_bool(source.get("MF_FF_LEAK_DETECTOR"), True),
        rules=_parse_bool(source.get("MF_FF_RULES"), True),
        privacy_shield=_parse_bool(source.get("MF_FF_PRIVACY_SHIELD"), True),
        trust_signals=_parse_bool(source.get("MF_FF_TRUST_SIGNALS"), True),
        bangla_ui=_parse_bool(source.get("MF_FF_BANGLA_UI"), True),
        web_push=_parse_bool(source.get("MF_FF_WEB_PUSH"), False),
        telegram_bot=_parse_bool(source.get("MF_FF_TELEGRAM_BOT"), False),
        passkeys=_parse_bool(source.get("MF_FF_PASSKEYS"), False),
        data_export=_parse_bool(source.get("MF_FF_DATA_EXPORT"), True),
        browser_extension=_parse_bool(source.get("MF_FF_BROWSER_EXTENSION"), False),
    )
