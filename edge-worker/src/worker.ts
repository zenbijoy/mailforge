import { buildIdempotencyKey, buildIngestHeaders, sha256Hex, signIngestRequest } from "./signer.ts";

export const DEFAULT_MAX_MESSAGE_BYTES = 1_500_000; // D1 buffer safe cap (< 2 MB row limit)
export const DEFAULT_INGEST_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_ATTEMPTS = 10;
export const DEFAULT_SWEEPER_BATCH_SIZE = 25;
export const HMAC_ALERT_KEY = "hmac_auth_error";

export type PendingStatus = "pending" | "retrying" | "dead_letter" | "auth_error";

export interface D1StatementLike {
    bind(...values: unknown[]): D1StatementLike;
    first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
    all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
    run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
    prepare(query: string): D1StatementLike;
}

export interface EmailMessageLike {
    from: string;
    to: string;
    rawSize?: number;
    raw: ReadableStream<Uint8Array>;
    setReject(reason: string): void;
}

export interface EdgeWorkerEnv {
    CORE_INGEST_URL: string;
    INGEST_HMAC_SECRET: string;
    PENDING_DB: D1DatabaseLike;
    MAX_MESSAGE_BYTES?: string | number;
    INGEST_TIMEOUT_MS?: string | number;
    INGEST_MAX_ATTEMPTS?: string | number;
    SWEEPER_BATCH_SIZE?: string | number;
    ENABLE_R2_BUFFER?: string;
}

export interface RuntimeDeps {
    fetchImpl?: typeof fetch;
    nowSeconds?: () => number;
}

interface PendingRow {
    id: number;
    idempotency_key: string;
    recipient: string;
    sender: string;
    body_sha256: string;
    size_bytes: number;
    raw_eml?: Uint8Array | ArrayBuffer;
    attempts: number;
    next_retry_at: number;
    status: PendingStatus;
    error_code: string | null;
}

// Hard ceilings: the D1 buffer row limit is 2,000,000 bytes, so a larger
// MAX_MESSAGE_BYTES could never be buffered (insert would fail and mail
// would be lost). Batch/timeout/attempts are capped so a misconfiguration
// cannot make one sweeper run load unbounded rows into memory.
export const MAX_MESSAGE_BYTES_CEILING = 1_900_000;
export const MAX_SWEEPER_BATCH_SIZE = 100;
export const MAX_INGEST_TIMEOUT_MS = 30_000;
export const MAX_INGEST_ATTEMPTS = 50;

const parsePositiveInt = (
    value: string | number | undefined,
    fallback: number,
    ceiling: number = Number.MAX_SAFE_INTEGER,
): number => {
    // Strict parse: "1500000abc" / "1e9" must not silently become a cap.
    const parsed = typeof value === "number"
        ? value
        : (/^\d+$/.test(String(value ?? "").trim()) ? Number(String(value).trim()) : NaN);
    return Number.isFinite(parsed) && parsed > 0
        ? Math.min(Math.trunc(parsed), ceiling)
        : fallback;
};

const ENVELOPE_LOCAL_RE = /^[A-Za-z0-9._+-]+$/;
const ENVELOPE_DOMAIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;

/**
 * Envelope addresses go into HTTP headers and the HMAC canonical string.
 * Anything with whitespace/control/non-ASCII bytes would make fetch throw
 * (buffered forever, then dead-lettered) instead of a clean SMTP reject,
 * and Core would reject it as an invalid recipient anyway.
 */
export const isValidEnvelopeAddress = (value: string, allowEmpty = false): boolean => {
    if (!value) return allowEmpty;
    if (value.length > 254) return false;
    const atIndex = value.indexOf("@");
    if (atIndex <= 0 || atIndex !== value.lastIndexOf("@")) return false;
    const local = value.slice(0, atIndex);
    const domain = value.slice(atIndex + 1);
    return ENVELOPE_LOCAL_RE.test(local)
        && !local.startsWith(".") && !local.endsWith(".") && !local.includes("..")
        && ENVELOPE_DOMAIN_RE.test(domain)
        && !domain.includes("..") && !domain.includes("-.") && !domain.includes(".-");
};

export const computeBackoffSeconds = (attempts: number): number => {
    const exp = Math.max(0, attempts - 1);
    return Math.min(60 * (2 ** exp), 3600);
};

const readStreamBytes = async (stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array | null> => {
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;
            total += value.byteLength;
            if (total > maxBytes) {
                await reader.cancel().catch(() => undefined);
                return null;
            }
            chunks.push(value);
        }
    } finally {
        reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
    }
    return merged;
};

const toUint8Array = (raw: Uint8Array | ArrayBuffer): Uint8Array => {
    return raw instanceof Uint8Array ? raw : new Uint8Array(raw);
};

/**
 * Validate CORE_INGEST_URL. Mail bodies and the HMAC signature must never
 * travel over plaintext HTTP to a public host, and credentials/query/
 * fragment in the configured URL would corrupt the ingest path (the old
 * string concatenation appended /internal/v1/ingest after a query string).
 * Plain HTTP is allowed only for loopback development endpoints.
 * Returns null for any invalid configuration (caller buffers + alerts).
 */
export const buildIngestUrl = (baseUrl: string | undefined): string | null => {
    if (!baseUrl || typeof baseUrl !== "string") return null;
    let url: URL;
    try {
        url = new URL(baseUrl.trim());
    } catch {
        return null;
    }
    if (url.username || url.password || url.search || url.hash) return null;
    const host = url.hostname.toLowerCase();
    const loopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
    if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) return null;
    const prefix = url.pathname.replace(/\/+$/, "");
    return `${url.origin}${prefix}/internal/v1/ingest`;
};

const setAlert = async (db: D1DatabaseLike, key: string, value: string, nowSec: number): Promise<void> => {
    await db.prepare(
        `INSERT INTO worker_alerts (key, value, updated_at) VALUES (?, ?, ?) `
        + `ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
    ).bind(key, value, nowSec).run();
};

const clearAlert = async (db: D1DatabaseLike, key: string): Promise<void> => {
    await db.prepare(`DELETE FROM worker_alerts WHERE key = ?`).bind(key).run();
};

const bufferInbound = async (
    db: D1DatabaseLike,
    {
        recipient,
        sender,
        bodySha256,
        body,
        status,
        errorCode,
        nowSec,
        retryDelaySec,
    }: {
        recipient: string;
        sender: string;
        bodySha256: string;
        body: Uint8Array;
        status: PendingStatus;
        errorCode: string;
        nowSec: number;
        retryDelaySec: number;
    },
): Promise<boolean> => {
    const idempotencyKey = buildIdempotencyKey(recipient, bodySha256);
    // Revive a dead-lettered/auth-error row on redelivery of the same
    // message: INSERT OR IGNORE would report "buffered" while the only
    // copy sits in a status the sweeper will never deliver from.
    // A live pending/retrying row is left untouched (true duplicate).
    const result = await db.prepare(
        `INSERT INTO pending_inbound `
        + `(idempotency_key, recipient, sender, body_sha256, size_bytes, raw_eml, attempts, next_retry_at, status, error_code, created_at, updated_at) `
        + `VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) `
        + `ON CONFLICT(idempotency_key) DO UPDATE SET `
        + `sender = excluded.sender, size_bytes = excluded.size_bytes, raw_eml = excluded.raw_eml, `
        + `attempts = 0, next_retry_at = excluded.next_retry_at, status = excluded.status, `
        + `error_code = excluded.error_code, updated_at = excluded.updated_at `
        + `WHERE pending_inbound.status IN ('dead_letter', 'auth_error')`
    ).bind(
        idempotencyKey,
        recipient,
        sender,
        bodySha256,
        body.byteLength,
        body,
        0,
        nowSec + retryDelaySec,
        status,
        errorCode,
        nowSec,
        nowSec,
    ).run();
    if (!result.success) {
        // Never report "buffered" for mail we did not store: throwing makes
        // the sending MTA temp-fail and retry instead of us silently
        // accepting and losing the only copy.
        throw new Error("PENDING_DB buffer write failed");
    }
    return true;
};

/** Alerts are observability, never a reason to lose or strand mail. */
const setAlertBestEffort = async (db: D1DatabaseLike, nowSec: number): Promise<void> => {
    try {
        await setAlert(db, HMAC_ALERT_KEY, "invalid_or_stale_signature", nowSec);
    } catch {
        // Buffering/retry proceeds without the alert row.
    }
};

const postToCoreIngest = async ({
    env,
    recipient,
    sender,
    body,
    bodySha256,
    nowSec,
    fetchImpl,
}: {
    env: EdgeWorkerEnv;
    recipient: string;
    sender: string;
    body: Uint8Array;
    bodySha256?: string;
    nowSec: number;
    fetchImpl: typeof fetch;
}): Promise<{ ok: true; status: number; bodySha256: string } | { ok: false; status: number | null; errorCode: string; bodySha256: string }> => {
    const digest = bodySha256 ?? await sha256Hex(body);
    const timeoutMs = parsePositiveInt(env.INGEST_TIMEOUT_MS, DEFAULT_INGEST_TIMEOUT_MS, MAX_INGEST_TIMEOUT_MS);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        // Signing inside the try: a missing/empty INGEST_HMAC_SECRET makes
        // WebCrypto throw, and that must buffer + alert like a 401, never
        // escape handleEmail (mail lost) or abort the whole sweeper batch.
        if (!env.INGEST_HMAC_SECRET) {
            return { ok: false, status: 401, errorCode: "CONFIG_MISSING_SECRET", bodySha256: digest };
        }
        const ingestUrl = buildIngestUrl(env.CORE_INGEST_URL);
        if (!ingestUrl) {
            return { ok: false, status: 401, errorCode: "CONFIG_INVALID_URL", bodySha256: digest };
        }
        const signed = await signIngestRequest({
            secret: env.INGEST_HMAC_SECRET,
            timestamp: nowSec,
            recipient,
            sender,
            body,
            bodySha256: digest,
        });
        const res = await fetchImpl(ingestUrl, {
            method: "POST",
            headers: buildIngestHeaders({
                recipient,
                sender,
                timestamp: nowSec,
                signature: signed.signature,
            }),
            body: body as unknown as BodyInit,
            signal: controller.signal,
            // Never follow redirects: a 301/302 would turn the POST into a
            // GET and a final 200 would be misread as "stored/duplicate".
            redirect: "manual",
        });
        // Free the connection; the ingest response body is never needed.
        await res.body?.cancel().catch(() => undefined);
        if (res.status === 200 || res.status === 202) {
            return { ok: true, status: res.status, bodySha256: digest };
        }
        return { ok: false, status: res.status, errorCode: `HTTP_${res.status}`, bodySha256: digest };
    } catch (error) {
        const isAbort = error instanceof Error && error.name === "AbortError";
        return {
            ok: false,
            status: null,
            errorCode: isAbort ? "TIMEOUT" : "NETWORK_ERROR",
            bodySha256: digest,
        };
    } finally {
        clearTimeout(timer);
    }
};

// Only permanent failures are SMTP-rejected. 429 (rate limit) and 507
// (mailbox quota) are transient: rejecting them permanently bounces mail
// that would deliver minutes later, so they are buffered and retried
// like 5xx until the attempt cap dead-letters them.
const REJECT_REASONS: Record<number, string> = {
    404: "Recipient address does not exist",
    413: "Message exceeds size limit",
};
const TRANSIENT_STATUSES = new Set([429, 507]);

export const handleEmail = async (
    message: EmailMessageLike,
    env: EdgeWorkerEnv,
    deps: RuntimeDeps = {},
): Promise<{ action: "accepted" | "rejected" | "buffered"; status?: number; errorCode?: string }> => {
    const maxBytes = parsePositiveInt(env.MAX_MESSAGE_BYTES, DEFAULT_MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES_CEILING);
    if (!isValidEnvelopeAddress(message.to.trim())) {
        message.setReject("Recipient address does not exist");
        return { action: "rejected", status: 404, errorCode: "INVALID_RECIPIENT" };
    }
    // Empty sender is the null reverse-path (bounces); anything else must
    // be a plain ASCII envelope address (see isValidEnvelopeAddress).
    if (!isValidEnvelopeAddress(message.from.trim(), true)) {
        message.setReject("Invalid sender address");
        return { action: "rejected", status: 400, errorCode: "INVALID_SENDER" };
    }
    if (typeof message.rawSize === "number" && message.rawSize > maxBytes) {
        message.setReject("Message exceeds size limit");
        return { action: "rejected", status: 413, errorCode: "SIZE_CAP" };
    }

    const body = await readStreamBytes(message.raw, maxBytes);
    if (body === null) {
        message.setReject("Message exceeds size limit");
        return { action: "rejected", status: 413, errorCode: "SIZE_CAP" };
    }

    const nowSec = (deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000)))();
    const fetchImpl = deps.fetchImpl ?? fetch;
    const recipient = message.to.trim();
    const sender = message.from.trim();
    const digest = await sha256Hex(body);

    const outcome = await postToCoreIngest({
        env,
        recipient,
        sender,
        body,
        bodySha256: digest,
        nowSec,
        fetchImpl,
    });

    if (outcome.ok) {
        return { action: "accepted", status: outcome.status };
    }

    if (outcome.status !== null && outcome.status in REJECT_REASONS) {
        message.setReject(REJECT_REASONS[outcome.status]);
        return { action: "rejected", status: outcome.status, errorCode: outcome.errorCode };
    }

    if (outcome.status === 401) {
        await bufferInbound(env.PENDING_DB, {
            recipient,
            sender,
            bodySha256: digest,
            body,
            status: "auth_error",
            errorCode: outcome.errorCode,
            nowSec,
            retryDelaySec: 300,
        });
        await setAlertBestEffort(env.PENDING_DB, nowSec);
        return { action: "buffered", status: 401, errorCode: outcome.errorCode };
    }

    // Timeout, network error, 5xx, or unexpected status -> buffer in D1 (never drop silently).
    await bufferInbound(env.PENDING_DB, {
        recipient,
        sender,
        bodySha256: digest,
        body,
        status: "pending",
        errorCode: outcome.errorCode,
        nowSec,
        retryDelaySec: outcome.status !== null && TRANSIENT_STATUSES.has(outcome.status) ? 300 : 60,
    });
    return { action: "buffered", status: outcome.status ?? undefined, errorCode: outcome.errorCode };
};

export const handleScheduled = async (
    env: EdgeWorkerEnv,
    deps: RuntimeDeps = {},
): Promise<{ processed: number; delivered: number; retried: number; deadLettered: number; authErrors: number }> => {
    const nowSec = (deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000)))();
    const fetchImpl = deps.fetchImpl ?? fetch;
    const maxAttempts = parsePositiveInt(env.INGEST_MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS, MAX_INGEST_ATTEMPTS);
    const batchSize = parsePositiveInt(env.SWEEPER_BATCH_SIZE, DEFAULT_SWEEPER_BATCH_SIZE, MAX_SWEEPER_BATCH_SIZE);
    const timeoutMs = parsePositiveInt(env.INGEST_TIMEOUT_MS, DEFAULT_INGEST_TIMEOUT_MS, MAX_INGEST_TIMEOUT_MS);
    // Lease claimed rows past one ingest timeout so an overlapping cron
    // invocation (batch x timeout can exceed the 1-minute interval) does
    // not deliver/count the same row twice.
    const nowFn = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

    // auth_error rows MUST be retried too: they carry a next_retry_at, and
    // excluding them stranded buffered mail forever after a secret fix.
    const { results } = await env.PENDING_DB.prepare(
        // Metadata only: selecting raw_eml for a whole batch loads up to
        // batchSize x 1.9 MB into memory at once. Bodies are fetched one
        // at a time after the row is claimed.
        `SELECT id, idempotency_key, recipient, sender, body_sha256, size_bytes, attempts, next_retry_at, status, error_code `
        + `FROM pending_inbound `
        + `WHERE status IN ('pending', 'retrying', 'auth_error') AND next_retry_at <= ? `
        + `ORDER BY next_retry_at, id LIMIT ?`
    ).bind(nowSec, batchSize).all<PendingRow>();

    const stats = {
        processed: 0,
        delivered: 0,
        retried: 0,
        deadLettered: 0,
        authErrors: 0,
    };

    for (const row of results || []) {
        // Per-row isolation: one poison row (bad blob, DB error) must not
        // abort the batch and block every row behind it every minute.
        try {
            // Fresh clock per row: signing every row with the batch start
            // time makes later rows exceed Core's 300 s timestamp skew
            // (batch x timeout), 401ing good mail until it dead-letters.
            const rowNowSec = nowFn();
            const leaseUntil = rowNowSec + Math.ceil(timeoutMs / 1000) + 60;
            const claim = await env.PENDING_DB.prepare(
                `UPDATE pending_inbound SET next_retry_at = ?, updated_at = ? `
                + `WHERE id = ? AND status IN ('pending', 'retrying', 'auth_error') AND next_retry_at <= ?`
            ).bind(leaseUntil, rowNowSec, row.id, rowNowSec).run();
            if ((claim.meta?.changes ?? 0) !== 1) {
                continue; // another sweeper claimed it
            }
            stats.processed += 1;
            const bodyRow = await env.PENDING_DB.prepare(
                `SELECT raw_eml FROM pending_inbound WHERE id = ?`
            ).bind(row.id).first<{ raw_eml: Uint8Array | ArrayBuffer }>();
            if (!bodyRow) continue; // deleted concurrently; nothing to deliver
            const body = toUint8Array(bodyRow.raw_eml);
            const outcome = await postToCoreIngest({
                env,
                recipient: row.recipient,
                sender: row.sender,
                body,
                bodySha256: row.body_sha256,
                nowSec: rowNowSec,
                fetchImpl,
            });

            if (outcome.ok) {
                await env.PENDING_DB.prepare(`DELETE FROM pending_inbound WHERE id = ?`).bind(row.id).run();
                // Only clear the HMAC alert when no auth_error rows remain.
                const remaining = await env.PENDING_DB.prepare(
                    `SELECT COUNT(*) AS count FROM pending_inbound WHERE status = ?`
                ).bind("auth_error").first<{ count: number }>();
                if (Number(remaining?.count ?? 0) === 0) {
                    await clearAlert(env.PENDING_DB, HMAC_ALERT_KEY);
                }
                stats.delivered += 1;
                continue;
            }

            const nextAttempts = row.attempts + 1;
            if (outcome.status !== null && outcome.status in REJECT_REASONS) {
                await env.PENDING_DB.prepare(
                    `UPDATE pending_inbound SET attempts = ?, status = 'dead_letter', error_code = ?, updated_at = ? WHERE id = ?`
                ).bind(nextAttempts, outcome.errorCode, rowNowSec, row.id).run();
                stats.deadLettered += 1;
                continue;
            }

            if (outcome.status === 401) {
                await setAlertBestEffort(env.PENDING_DB, rowNowSec);
                if (nextAttempts >= maxAttempts) {
                    await env.PENDING_DB.prepare(
                        `UPDATE pending_inbound SET attempts = ?, status = 'dead_letter', error_code = ?, updated_at = ? WHERE id = ?`
                    ).bind(nextAttempts, outcome.errorCode, rowNowSec, row.id).run();
                    stats.deadLettered += 1;
                } else {
                    await env.PENDING_DB.prepare(
                        `UPDATE pending_inbound SET attempts = ?, status = 'auth_error', error_code = ?, next_retry_at = ?, updated_at = ? WHERE id = ?`
                    ).bind(nextAttempts, outcome.errorCode, rowNowSec + computeBackoffSeconds(nextAttempts), rowNowSec, row.id).run();
                    stats.authErrors += 1;
                }
                continue;
            }

            if (nextAttempts >= maxAttempts) {
                await env.PENDING_DB.prepare(
                    `UPDATE pending_inbound SET attempts = ?, status = 'dead_letter', error_code = ?, updated_at = ? WHERE id = ?`
                ).bind(nextAttempts, outcome.errorCode, rowNowSec, row.id).run();
                stats.deadLettered += 1;
                continue;
            }

            await env.PENDING_DB.prepare(
                `UPDATE pending_inbound SET attempts = ?, status = 'retrying', error_code = ?, next_retry_at = ?, updated_at = ? WHERE id = ?`
            ).bind(nextAttempts, outcome.errorCode, rowNowSec + computeBackoffSeconds(nextAttempts), rowNowSec, row.id).run();
            stats.retried += 1;
        } catch {
            // Row keeps its lease; it becomes due again after leaseUntil.
            stats.retried += 1;
        }
    }

    return stats;
};

export const handleFetch = async (request: Request, env: EdgeWorkerEnv): Promise<Response> => {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
        const countByStatus = async (status: PendingStatus): Promise<number> => {
            const row = await env.PENDING_DB.prepare(
                `SELECT COUNT(*) AS count FROM pending_inbound WHERE status = ?`
            ).bind(status).first<{ count: number }>();
            return Number(row?.count ?? 0);
        };
        const [pending, retrying, authError, deadLetter, alertRow] = await Promise.all([
            countByStatus("pending"),
            countByStatus("retrying"),
            countByStatus("auth_error"),
            countByStatus("dead_letter"),
            env.PENDING_DB.prepare(
                `SELECT value FROM worker_alerts WHERE key = ?`
            ).bind(HMAC_ALERT_KEY).first<{ value: string }>(),
        ]);
        return new Response(
            JSON.stringify({
                status: "ok",
                buffer: {
                    pending,
                    retrying,
                    authError,
                    deadLetter,
                },
                hmacAlert: Boolean(alertRow),
            }),
            {
                status: 200,
                headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
            },
        );
    }
    return new Response("Not Found", { status: 404 });
};

export default {
    async email(message: EmailMessageLike, env: EdgeWorkerEnv): Promise<void> {
        await handleEmail(message, env);
    },
    async scheduled(_event: unknown, env: EdgeWorkerEnv): Promise<void> {
        await handleScheduled(env);
    },
    async fetch(request: Request, env: EdgeWorkerEnv): Promise<Response> {
        return await handleFetch(request, env);
    },
};
