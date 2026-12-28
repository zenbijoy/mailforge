import { containsNonAscii, isReservedLocalPart, stripPlusTag } from "./reserved_names.ts";

// 1.5 MB buffer strictly below D1's verified 2,000,000-byte row/BLOB limit.
export const LITE_MAX_RAW_EMAIL_BYTES = 1_500_000;

export const OUTBOUND_DISABLED_MESSAGE = "Outbound email is disabled in MailForge Lite";

export type TombstoneReason = "deleted" | "expired" | "banned" | "reserved_migration";

export type NormalizedAddress = {
    /** Full ASCII lowercased address with +tag preserved (e.g. "alice+shop@example.com"). */
    fullNormalized: string;
    /** Canonical key with +tag stripped (e.g. "alice@example.com"). */
    addressNormalized: string;
    /** Full lowercased local-part with +tag preserved. */
    localPart: string;
    /** Lowercased local-part with +tag stripped. */
    baseLocalPart: string;
    /** Lowercased domain. */
    domain: string;
};

const LOCAL_PART_RE = /^[a-z0-9._+-]+$/;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/;

/**
 * Normalize an email address per LITE_HARDENING_SPEC.md Section 2.2:
 * 1. Trim whitespace
 * 2. Reject non-ASCII characters (prevents homograph/spoofing bypasses)
 * 3. Lowercase ASCII
 * 4. Split on the single '@'
 * 5. Validate local-part characters [a-z0-9._+-] and domain format
 * 6. Compute baseLocalPart by stripping +tag suffix
 * 7. Return canonical addressNormalized = "${baseLocalPart}@${domain}"
 */
export const normalizeAddress = (raw: string | undefined | null): NormalizedAddress | null => {
    if (typeof raw !== "string") {
        return null;
    }
    const trimmed = raw.trim();
    if (!trimmed || containsNonAscii(trimmed)) {
        return null;
    }
    const lower = trimmed.toLowerCase();
    const atIndex = lower.indexOf("@");
    if (atIndex <= 0 || atIndex !== lower.lastIndexOf("@")) {
        return null;
    }
    const localPart = lower.slice(0, atIndex);
    const domain = lower.slice(atIndex + 1);
    if (!localPart || !domain || !LOCAL_PART_RE.test(localPart)) {
        return null;
    }
    if (!DOMAIN_RE.test(domain) || domain.includes("..")) {
        return null;
    }
    const baseLocalPart = stripPlusTag(localPart);
    if (!baseLocalPart) {
        return null;
    }
    return {
        fullNormalized: `${localPart}@${domain}`,
        addressNormalized: `${baseLocalPart}@${domain}`,
        localPart,
        baseLocalPart,
        domain,
    };
};

export const buildTombstoneRecord = (
    rawAddress: string,
    sourceAddressId: number | string | null = null,
    reason: TombstoneReason = "deleted",
): {
    addressNormalized: string;
    localPart: string;
    domain: string;
    sourceAddressId: string | null;
    reason: TombstoneReason;
} | null => {
    const parsed = normalizeAddress(rawAddress);
    if (!parsed) {
        return null;
    }
    return {
        addressNormalized: parsed.addressNormalized,
        localPart: parsed.baseLocalPart,
        domain: parsed.domain,
        sourceAddressId: sourceAddressId === null || sourceAddressId === undefined
            ? null
            : String(sourceAddressId),
        reason,
    };
};

export const isDisabledOutboundRoute = (rawPath: string): boolean => {
    const path = rawPath.replace(/\/+$/, "") || "/";
    if (
        path === "/api/send_mail" || path.startsWith("/api/send_mail/")
        || path === "/external/api/send_mail" || path.startsWith("/external/api/send_mail/")
        || path === "/api/request_send_mail_access" || path.startsWith("/api/request_send_mail_access/")
        || path === "/api/send_balance" || path.startsWith("/api/send_balance/")
        || path === "/api/sendbox" || path.startsWith("/api/sendbox/")
        || path === "/api/auto_reply" || path.startsWith("/api/auto_reply/")
        || path === "/user_api/sendbox" || path.startsWith("/user_api/sendbox/")
        || path === "/admin/send_mail" || path.startsWith("/admin/send_mail/") || path.startsWith("/admin/send_mail_")
        || path === "/admin/sendbox" || path.startsWith("/admin/sendbox/")
    ) {
        return true;
    }
    if (/^\/user_api\/address\/[^/]+\/(?:send_mail|request_send_mail_access)(?:\/.*)?$/.test(path)) {
        return true;
    }
    return false;
};

export type RecipientLookupResult =
    | { allowed: true; normalized: NormalizedAddress; addressId: number }
    | { allowed: false; reason: string; normalized?: NormalizedAddress };

export type RecipientDbChecks = {
    isTombstoned: (addressNormalized: string) => Promise<boolean>;
    findActiveAddressId: (normalized: NormalizedAddress) => Promise<number | null>;
};

/**
 * Pure Rule 8 inbound recipient policy helper (fail-closed):
 * - Enforces raw message size cap (1.5 MB)
 * - Normalizes recipient (ASCII lowercase, +tag stripped for tombstone/mailbox lookup)
 * - Rejects reserved/invalid/non-ASCII recipients
 * - Rejects tombstoned or unknown recipients
 * - Rejects (fails closed) on any lookup error
 */
export const evaluateInboundRecipient = async (
    rawTo: string | undefined | null,
    rawSize: number | undefined | null,
    checks: RecipientDbChecks,
    maxRawBytes: number = LITE_MAX_RAW_EMAIL_BYTES,
): Promise<RecipientLookupResult> => {
    if (typeof rawSize === "number" && rawSize > maxRawBytes) {
        return { allowed: false, reason: "Message too large" };
    }
    const normalized = normalizeAddress(rawTo);
    if (!normalized) {
        return { allowed: false, reason: "Recipient address does not exist" };
    }
    try {
        if (await checks.isTombstoned(normalized.addressNormalized)) {
            return { allowed: false, reason: "Recipient address does not exist", normalized };
        }
        const addressId = await checks.findActiveAddressId(normalized);
        if (!addressId) {
            return { allowed: false, reason: "Recipient address does not exist", normalized };
        }
        return { allowed: true, normalized, addressId };
    } catch {
        return { allowed: false, reason: "Recipient lookup unavailable", normalized };
    }
};

export const checkCreationNamePolicy = (rawName: string | undefined | null): string | null => {
    if (typeof rawName !== "string") {
        return "Name is required";
    }
    const trimmed = rawName.trim();
    if (!trimmed) {
        return "Name is required";
    }
    if (containsNonAscii(trimmed)) {
        return `Name[${trimmed}]is blocked (non-ASCII characters are not allowed)`;
    }
    if (isReservedLocalPart(trimmed)) {
        return `Name[${trimmed}]is blocked (reserved name)`;
    }
    return null;
};

const NORMALIZED_LOCAL_EXPR =
    "CASE WHEN instr(lower(trim(substr(name, 1, instr(name, '@') - 1))), '+') > 0 "
    + "THEN substr(lower(trim(substr(name, 1, instr(name, '@') - 1))), 1, "
    + "instr(lower(trim(substr(name, 1, instr(name, '@') - 1))), '+') - 1) "
    + "ELSE lower(trim(substr(name, 1, instr(name, '@') - 1))) END";

const NORMALIZED_DOMAIN_EXPR = "lower(trim(substr(name, instr(name, '@') + 1)))";

/**
 * Build a D1 SQL statement that atomically copies matching `address` rows into
 * `address_tombstone` before they are deleted in the same `env.DB.batch([...])`.
 */
export const buildTombstoneInsertSql = (condition: string): string => {
    return `INSERT OR IGNORE INTO address_tombstone `
        + `(address_normalized, local_part, domain, source_address_id, reason) `
        + `SELECT ${NORMALIZED_LOCAL_EXPR} || '@' || ${NORMALIZED_DOMAIN_EXPR}, `
        + `${NORMALIZED_LOCAL_EXPR}, `
        + `${NORMALIZED_DOMAIN_EXPR}, `
        + `CAST(id AS TEXT), ? `
        + `FROM address WHERE ${condition} AND instr(name, '@') > 1`;
};
