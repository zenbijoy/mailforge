// Complete normalized reserved-name list from mailforge/docs/LITE_HARDENING_SPEC.md Section 3.1.
// Stored lowercase ASCII. Matching checks exact base local-part (with +tag stripped)
// AND folded form (with '.', '-', '_' removed) to block impersonation variants without
// breaking legitimate random addresses via loose substring matching.

const ROLE_SYSTEM_RFC_NAMES = [
    "abuse", "account", "accounts", "admin", "administrator", "alert", "alerts", "api", "app",
    "assets", "auth", "auto", "automated", "billing", "bounce", "bounces", "careers", "catchall",
    "cdn", "cert", "compliance", "console", "contact", "daemon", "dashboard", "demo", "dev", "devops",
    "dkim", "dmarc", "dns", "do-not-reply", "donotreply", "example", "feedback", "finance", "ftp",
    "graphql", "health", "help", "hostmaster", "hr", "imap", "info", "internal", "invoice", "invoices",
    "it", "jobs", "legal", "localhost", "login", "logout", "mail", "mailer-daemon", "media", "mx",
    "news", "newsletter", "noc", "no-reply", "nobody", "noreply", "notification", "notifications",
    "ns", "ns1", "ns2", "null", "official", "operator", "ops", "owner", "password", "payments",
    "phishing", "pop", "pop3", "portal", "postmaster", "press", "privacy", "prod", "public",
    "refunds", "report", "reports", "reset", "rest", "root", "safety", "sales", "security", "service",
    "services", "shared", "signin", "signup", "smtp", "soc", "spam", "spf", "ssl", "staff", "staging",
    "static", "status", "support", "sysadmin", "system", "team", "temp", "terms", "test", "tls",
    "trash", "trust", "updates", "verification", "verify", "webhook", "webhooks", "webmaster",
    "wildcard", "www",
] as const;

const PRODUCT_NAMES = [
    "mailforge", "mail-forge", "mailforgesupport", "mailforgeadmin", "cloudflare-temp-email",
] as const;

const BRAND_NAMES = [
    "amazon", "android", "anthropic", "apple", "aws", "azure", "binance", "bkash", "bracbank",
    "brevo", "chatgpt", "chrome", "claude", "cloudflare", "coinbase", "discord", "dutchbangla",
    "facebook", "gemini", "github", "gitlab", "gmail", "google", "hotmail", "icloud", "instagram",
    "linkedin", "mastercard", "meta", "microsoft", "nagad", "netflix", "office", "office365",
    "openai", "oracle", "outlook", "paypal", "reddit", "resend", "revolut", "rocket", "slack",
    "snapchat", "spotify", "stripe", "telegram", "threads", "tiktok", "twitter", "upay", "visa",
    "whatsapp", "wise", "x", "youtube", "zoom",
] as const;

export const RESERVED_LOCAL_PARTS: ReadonlySet<string> = new Set([
    ...ROLE_SYSTEM_RFC_NAMES,
    ...PRODUCT_NAMES,
    ...BRAND_NAMES,
]);

export const foldLocalPart = (localPart: string): string => {
    return localPart.replace(/[._-]/g, "");
};

export const RESERVED_LOCAL_PARTS_FOLDED: ReadonlySet<string> = new Set(
    [...RESERVED_LOCAL_PARTS].map((name) => foldLocalPart(name))
);

export const containsNonAscii = (value: string): boolean => {
    for (let i = 0; i < value.length; i++) {
        if (value.charCodeAt(i) > 0x7f) {
            return true;
        }
    }
    return false;
};

export const stripPlusTag = (localPart: string): string => {
    const plusIndex = localPart.indexOf("+");
    return plusIndex >= 0 ? localPart.slice(0, plusIndex) : localPart;
};

/**
 * Returns true if the local-part is reserved (or contains non-ASCII characters).
 * Checks exact normalized base local-part (after trim, lowercase, +tag strip)
 * and exact folded form (dots, hyphens, underscores removed).
 */
export const isReservedLocalPart = (rawLocalPart: string | undefined | null): boolean => {
    if (typeof rawLocalPart !== "string") {
        return true;
    }
    const trimmed = rawLocalPart.trim();
    if (!trimmed || containsNonAscii(trimmed)) {
        return true;
    }
    const lower = trimmed.toLowerCase();
    const baseLocalPart = stripPlusTag(lower);
    if (!baseLocalPart) {
        return true;
    }
    const folded = foldLocalPart(baseLocalPart);
    return RESERVED_LOCAL_PARTS.has(lower)
        || RESERVED_LOCAL_PARTS.has(baseLocalPart)
        || RESERVED_LOCAL_PARTS_FOLDED.has(folded);
};

export const assertNotReservedLocalPart = (rawLocalPart: string | undefined | null): void => {
    if (typeof rawLocalPart !== "string") {
        throw new Error("Name is reserved");
    }
    const trimmed = rawLocalPart.trim();
    if (!trimmed) {
        throw new Error("Name is required");
    }
    if (containsNonAscii(trimmed)) {
        throw new Error(`Name[${trimmed}]is blocked (non-ASCII characters are not allowed)`);
    }
    if (isReservedLocalPart(trimmed)) {
        throw new Error(`Name[${trimmed}]is blocked (reserved name)`);
    }
};
