"""MailForge Python SDK."""

from mailforge_sdk.client import (
    AsyncMailForgeClient,
    MailForgeAPIError,
    MailForgeClient,
    verify_webhook_signature,
)
from mailforge_sdk.models import (
    Alias,
    ApiKey,
    MessageDetail,
    MessageSummary,
    OtpResult,
    PaginatedMessages,
    TemporaryInbox,
    UsageSummary,
    Webhook,
    WebhookDelivery,
)

__all__ = [
    "Alias",
    "ApiKey",
    "AsyncMailForgeClient",
    "MailForgeAPIError",
    "MailForgeClient",
    "MessageDetail",
    "MessageSummary",
    "OtpResult",
    "PaginatedMessages",
    "TemporaryInbox",
    "UsageSummary",
    "Webhook",
    "WebhookDelivery",
    "verify_webhook_signature",
]
