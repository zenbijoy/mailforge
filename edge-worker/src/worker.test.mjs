import assert from "node:assert/strict";
import test from "node:test";

import { sha256Hex, signIngestRequest } from "./signer.ts";
import { buildIngestUrl, handleEmail, handleFetch, handleScheduled, HMAC_ALERT_KEY } from "./worker.ts";

// Shared cross-language test vector — MUST match mailforge/core/tests/test_phase3_ingest.py byte-for-byte.
const VECTOR = {
    secret: "mf-test-hmac-secret-2026",
    timestamp: 1766830000,
    recipient: "alice@example.com",
    sender: "noreply@sender.example",
    bodyText: "From: noreply@sender.example\r\nTo: alice@example.com\r\nSubject: Hi\r\n\r\nYour code is 482910.\r\n",
    expectedBodySha256: "6baf2e2e8ece7cc02703188b1f114bfeff608fe72f9c0e9969f3608127a084bc",
    expectedSignature: "v1=ab5acc8bb5c5aa0ce018e4a3f8b6920c9acebeaa67bb76c53057f8a42e106c9f",
};

function createFakeD1() {
    let nextId = 1;
    const rows = [];
    const alerts = new Map();

    return {
        rows,
        alerts,
        prepare(sql) {
            let params = [];
            const stmt = {
                bind(...values) {
                    params = values;
                    return stmt;
                },
                async first() {
                    if (sql.includes("SELECT COUNT(*) AS count FROM pending_inbound WHERE status = ?")) {
                        const status = params[0];
                        return { count: rows.filter((r) => r.status === status).length };
                    }
                    if (sql.includes("SELECT raw_eml FROM pending_inbound WHERE id = ?")) {
                        const row = rows.find((r) => r.id === params[0]);
                        return row ? { raw_eml: row.raw_eml } : null;
                    }
                    if (sql.includes("SELECT value FROM worker_alerts WHERE key = ?")) {
                        const val = alerts.get(params[0]);
                        return val ? { value: val } : null;
                    }
                    return null;
                },
                async all() {
                    if (sql.includes("FROM pending_inbound")) {
                        const [nowSec, limit] = params;
                        const results = rows
                            .filter((r) => ["pending", "retrying", "auth_error"].includes(r.status) && r.next_retry_at <= nowSec)
                            .sort((a, b) => a.next_retry_at - b.next_retry_at || a.id - b.id)
                            .slice(0, limit);
                        return { results };
                    }
                    return { results: [] };
                },
                async run() {
                    if (sql.includes("INSERT INTO pending_inbound")) {
                        const [
                            idempotency_key, recipient, sender, body_sha256, size_bytes, raw_eml,
                            attempts, next_retry_at, status, error_code, created_at, updated_at,
                        ] = params;
                        const existing = rows.find((r) => r.idempotency_key === idempotency_key);
                        if (existing) {
                            // ON CONFLICT ... WHERE status IN (dead_letter, auth_error)
                            if (existing.status === "dead_letter" || existing.status === "auth_error") {
                                Object.assign(existing, {
                                    sender, size_bytes, raw_eml, attempts: 0,
                                    next_retry_at, status, error_code, updated_at,
                                });
                                return { success: true, meta: { changes: 1 } };
                            }
                            return { success: true, meta: { changes: 0 } };
                        }
                        rows.push({
                            id: nextId++,
                            idempotency_key, recipient, sender, body_sha256, size_bytes, raw_eml,
                            attempts, next_retry_at, status, error_code, created_at, updated_at,
                        });
                        return { success: true, meta: { changes: 1 } };
                    }
                    if (sql.includes("DELETE FROM pending_inbound WHERE id = ?")) {
                        const idx = rows.findIndex((r) => r.id === params[0]);
                        if (idx >= 0) rows.splice(idx, 1);
                        return { success: true, meta: { changes: idx >= 0 ? 1 : 0 } };
                    }
                    if (sql.includes("UPDATE pending_inbound SET attempts = ?, status = 'dead_letter'")) {
                        const [attempts, error_code, updated_at, id] = params;
                        const row = rows.find((r) => r.id === id);
                        if (row) Object.assign(row, { attempts, status: "dead_letter", error_code, updated_at });
                        return { success: true, meta: { changes: row ? 1 : 0 } };
                    }
                    if (sql.includes("UPDATE pending_inbound SET next_retry_at = ?")) {
                        const [next_retry_at, updated_at, id, nowSec] = params;
                        const row = rows.find((r) => r.id === id
                            && ["pending", "retrying", "auth_error"].includes(r.status)
                            && r.next_retry_at <= nowSec);
                        if (row) Object.assign(row, { next_retry_at, updated_at });
                        return { success: true, meta: { changes: row ? 1 : 0 } };
                    }
                    if (sql.includes("UPDATE pending_inbound SET attempts = ?, status = 'auth_error'")) {
                        const [attempts, error_code, next_retry_at, updated_at, id] = params;
                        const row = rows.find((r) => r.id === id);
                        if (row) Object.assign(row, { attempts, status: "auth_error", error_code, next_retry_at, updated_at });
                        return { success: true, meta: { changes: row ? 1 : 0 } };
                    }
                    if (sql.includes("UPDATE pending_inbound SET attempts = ?, status = 'retrying'")) {
                        const [attempts, error_code, next_retry_at, updated_at, id] = params;
                        const row = rows.find((r) => r.id === id);
                        if (row) Object.assign(row, { attempts, status: "retrying", error_code, next_retry_at, updated_at });
                        return { success: true, meta: { changes: row ? 1 : 0 } };
                    }
                    if (sql.includes("INSERT INTO worker_alerts")) {
                        alerts.set(params[0], params[1]);
                        return { success: true, meta: { changes: 1 } };
                    }
                    if (sql.includes("DELETE FROM worker_alerts WHERE key = ?")) {
                        alerts.delete(params[0]);
                        return { success: true, meta: { changes: 1 } };
                    }
                    throw new Error(`Unhandled fake D1 query: ${sql}`);
                },
            };
            return stmt;
        },
    };
}

function makeMessage(rawBytes, overrides = {}) {
    let rejectedReason = null;
    const raw = new ReadableStream({
        start(controller) {
            controller.enqueue(rawBytes);
            controller.close();
        },
    });
    return {
        from: VECTOR.sender,
        to: VECTOR.recipient,
        rawSize: rawBytes.byteLength,
        raw,
        setReject(reason) {
            rejectedReason = reason;
        },
        get rejectedReason() {
            return rejectedReason;
        },
        ...overrides,
    };
}

function makeEnv(db, overrides = {}) {
    return {
        CORE_INGEST_URL: "https://core.example.com",
        INGEST_HMAC_SECRET: VECTOR.secret,
        PENDING_DB: db,
        MAX_MESSAGE_BYTES: "1500000",
        INGEST_TIMEOUT_MS: "2000",
        INGEST_MAX_ATTEMPTS: "3",
        SWEEPER_BATCH_SIZE: "25",
        ...overrides,
    };
}

test("HMAC signer matches shared cross-language test vector", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const digest = await sha256Hex(body);
    const signed = await signIngestRequest({
        secret: VECTOR.secret,
        timestamp: VECTOR.timestamp,
        recipient: VECTOR.recipient,
        sender: VECTOR.sender,
        body,
    });
    assert.equal(digest, signed.bodySha256);
    assert.equal(signed.canonical, `${VECTOR.timestamp}\n${VECTOR.recipient}\n${VECTOR.sender}\n${digest}`);
    assert.match(signed.signature, /^v1=[0-9a-f]{64}$/);
    // Deterministic output for Python parity check printed below if needed:
    if (VECTOR.expectedBodySha256 && VECTOR.expectedSignature) {
        assert.equal(digest, VECTOR.expectedBodySha256);
        assert.equal(signed.signature, VECTOR.expectedSignature);
    }
});

test("handleEmail rejects oversize messages before and during stream read", async () => {
    const db = createFakeD1();
    const env = makeEnv(db, { MAX_MESSAGE_BYTES: "10" });
    const msg1 = makeMessage(new Uint8Array(20));
    const res1 = await handleEmail(msg1, env, { fetchImpl: async () => { throw new Error("should not fetch"); } });
    assert.equal(res1.action, "rejected");
    assert.equal(msg1.rejectedReason, "Message exceeds size limit");

    const msg2 = makeMessage(new Uint8Array(20), { rawSize: undefined });
    const res2 = await handleEmail(msg2, env, { fetchImpl: async () => { throw new Error("should not fetch"); } });
    assert.equal(res2.action, "rejected");
    assert.equal(msg2.rejectedReason, "Message exceeds size limit");
    assert.equal(db.rows.length, 0);
});

test("handleEmail accepts 202 and 200 without buffering", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    for (const status of [202, 200]) {
        const db = createFakeD1();
        const env = makeEnv(db);
        const seen = {};
        const msg = makeMessage(body);
        const res = await handleEmail(msg, env, {
            nowSeconds: () => VECTOR.timestamp,
            fetchImpl: async (url, init) => {
                seen.url = url;
                seen.headers = init.headers;
                return new Response("", { status });
            },
        });
        assert.equal(res.action, "accepted");
        assert.equal(res.status, status);
        assert.equal(msg.rejectedReason, null);
        assert.equal(db.rows.length, 0);
        assert.equal(seen.url, "https://core.example.com/internal/v1/ingest");
        assert.equal(seen.headers["X-MF-Recipient"], VECTOR.recipient);
        assert.equal(seen.headers["X-MF-Sender"], VECTOR.sender);
        assert.equal(seen.headers["X-MF-Timestamp"], String(VECTOR.timestamp));
        assert.match(seen.headers["X-MF-Signature"], /^v1=[0-9a-f]{64}$/);
    }
});

test("handleEmail rejects 404/413 but buffers transient 429/507", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    for (const status of [404, 413]) {
        const db = createFakeD1();
        const msg = makeMessage(body);
        const res = await handleEmail(msg, makeEnv(db), {
            nowSeconds: () => VECTOR.timestamp,
            fetchImpl: async () => new Response("", { status }),
        });
        assert.equal(res.action, "rejected");
        assert.equal(res.status, status);
        assert.ok(msg.rejectedReason && msg.rejectedReason.length > 5);
        assert.equal(db.rows.length, 0);
    }
    // Rate-limit / quota are transient: permanent SMTP reject would lose
    // mail that delivers once the limit window / quota frees up.
    for (const status of [429, 507]) {
        const db = createFakeD1();
        const msg = makeMessage(body);
        const res = await handleEmail(msg, makeEnv(db), {
            nowSeconds: () => VECTOR.timestamp,
            fetchImpl: async () => new Response("", { status }),
        });
        assert.equal(res.action, "buffered");
        assert.equal(msg.rejectedReason, null);
        assert.equal(db.rows.length, 1);
        assert.equal(db.rows[0].status, "pending");
        assert.equal(db.rows[0].next_retry_at, VECTOR.timestamp + 300);
    }
});

test("handleEmail buffers 401 with alert flag, and buffers 5xx/timeout with dedupe", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const env = makeEnv(db);

    // 401 -> auth_error + alert flag
    const msg401 = makeMessage(body);
    const res401 = await handleEmail(msg401, env, {
        nowSeconds: () => VECTOR.timestamp,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    assert.equal(res401.action, "buffered");
    assert.equal(msg401.rejectedReason, null);
    assert.equal(db.rows.length, 1);
    assert.equal(db.rows[0].status, "auth_error");
    assert.equal(db.alerts.has(HMAC_ALERT_KEY), true);

    // Duplicate delivery of same body -> deduped cleanly via idempotency_key
    const msg503 = makeMessage(body);
    const res503 = await handleEmail(msg503, env, {
        nowSeconds: () => VECTOR.timestamp + 10,
        fetchImpl: async () => new Response("", { status: 503 }),
    });
    assert.equal(res503.action, "buffered");
    assert.equal(db.rows.length, 1);

    // New message hitting AbortError (timeout) -> buffered pending
    const body2 = new TextEncoder().encode("Subject: Second\r\n\r\nHello world\r\n");
    const msgTimeout = makeMessage(body2);
    const resTimeout = await handleEmail(msgTimeout, env, {
        nowSeconds: () => VECTOR.timestamp + 20,
        fetchImpl: async () => {
            const err = new Error("aborted");
            err.name = "AbortError";
            throw err;
        },
    });
    assert.equal(resTimeout.action, "buffered");
    assert.equal(resTimeout.errorCode, "TIMEOUT");
    assert.equal(db.rows.length, 2);
    assert.equal(db.rows[1].status, "pending");
});

test("handleScheduled retries pending rows, dead-letters after max attempts, and /health returns counts only", async () => {
    const bodyOk = new TextEncoder().encode(VECTOR.bodyText);
    const bodyFail = new TextEncoder().encode("Subject: Fail\r\n\r\nRetry me\r\n");
    const db = createFakeD1();
    const env = makeEnv(db, { INGEST_MAX_ATTEMPTS: "2" });

    // Seed two pending rows via 502 responses
    await handleEmail(makeMessage(bodyOk), env, {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 502 }),
    });
    await handleEmail(makeMessage(bodyFail), env, {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 502 }),
    });
    assert.equal(db.rows.length, 2);

    // First sweep at t=1060: first row delivers (202), second row gets 500 -> retrying
    let call = 0;
    const sweep1 = await handleScheduled(env, {
        nowSeconds: () => 1060,
        fetchImpl: async () => {
            call += 1;
            return new Response("", { status: call === 1 ? 202 : 500 });
        },
    });
    assert.deepEqual(sweep1, { processed: 2, delivered: 1, retried: 1, deadLettered: 0, authErrors: 0 });
    assert.equal(db.rows.length, 1);
    assert.equal(db.rows[0].status, "retrying");

    // Second sweep at t=2000: second row gets 500 again -> dead_letter (not dropped!)
    const sweep2 = await handleScheduled(env, {
        nowSeconds: () => 2000,
        fetchImpl: async () => new Response("", { status: 500 }),
    });
    assert.deepEqual(sweep2, { processed: 1, delivered: 0, retried: 0, deadLettered: 1, authErrors: 0 });
    assert.equal(db.rows.length, 1);
    assert.equal(db.rows[0].status, "dead_letter");

    // /health returns counts only (no bodies or secrets)
    const healthRes = await handleFetch(new Request("https://worker.example.com/health"), env);
    assert.equal(healthRes.status, 200);
    const jsonText = await healthRes.text();
    const health = JSON.parse(jsonText);
    assert.deepEqual(health, {
        status: "ok",
        buffer: { pending: 0, retrying: 0, authError: 0, deadLetter: 1 },
        hmacAlert: false,
    });
    assert.ok(!jsonText.includes(VECTOR.secret));
    assert.ok(!jsonText.includes("482910"));
    assert.ok(!jsonText.includes("Retry me"));
});

test("auth_error rows are retried by the sweeper and dead-letter at max attempts", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const env = makeEnv(db, { INGEST_MAX_ATTEMPTS: "2" });
    await handleEmail(makeMessage(body), env, {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    assert.equal(db.rows[0].status, "auth_error");
    // Secret fixed: sweeper must pick the auth_error row up and deliver it.
    const sweep = await handleScheduled(env, {
        nowSeconds: () => 2000,
        fetchImpl: async () => new Response("", { status: 202 }),
    });
    assert.deepEqual(sweep, { processed: 1, delivered: 1, retried: 0, deadLettered: 0, authErrors: 0 });
    assert.equal(db.rows.length, 0);
    assert.equal(db.alerts.has(HMAC_ALERT_KEY), false);

    // Persistent 401 dead-letters instead of retrying forever.
    await handleEmail(makeMessage(body), env, {
        nowSeconds: () => 3000,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    await handleScheduled(env, {
        nowSeconds: () => 4000,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    assert.equal(db.rows[0].status, "auth_error");
    const sweep2 = await handleScheduled(env, {
        nowSeconds: () => 5000,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    assert.equal(sweep2.deadLettered, 1);
    assert.equal(db.rows[0].status, "dead_letter");
});

test("redirects are not followed and missing secret buffers instead of throwing", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    let seenRedirect = null;
    const res = await handleEmail(makeMessage(body), makeEnv(db), {
        nowSeconds: () => 1000,
        fetchImpl: async (url, init) => {
            seenRedirect = init.redirect;
            return new Response("", { status: 302, headers: { Location: "https://elsewhere.example/" } });
        },
    });
    assert.equal(seenRedirect, "manual");
    assert.equal(res.action, "buffered");
    assert.equal(db.rows.length, 1);
    assert.equal(db.rows[0].status, "pending");

    const db2 = createFakeD1();
    const res2 = await handleEmail(makeMessage(body), makeEnv(db2, { INGEST_HMAC_SECRET: "" }), {
        nowSeconds: () => 1000,
        fetchImpl: async () => { throw new Error("should not fetch without secret"); },
    });
    assert.equal(res2.action, "buffered");
    assert.equal(res2.errorCode, "CONFIG_MISSING_SECRET");
    assert.equal(db2.rows[0].status, "auth_error");
    assert.equal(db2.alerts.has(HMAC_ALERT_KEY), true);
});

test("invalid envelope addresses are rejected, empty sender is allowed", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const bad = makeMessage(body, { to: "alice@example.com\r\nX-Injected: 1" });
    const res = await handleEmail(bad, makeEnv(db), {
        fetchImpl: async () => { throw new Error("should not fetch"); },
    });
    assert.equal(res.action, "rejected");
    assert.equal(res.errorCode, "INVALID_RECIPIENT");

    const bounce = makeMessage(body, { from: "" });
    const res2 = await handleEmail(bounce, makeEnv(db), {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 202 }),
    });
    assert.equal(res2.action, "accepted");
});

test("redelivery revives a dead-lettered buffer row", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const env = makeEnv(db, { INGEST_MAX_ATTEMPTS: "1" });
    await handleEmail(makeMessage(body), env, {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 503 }),
    });
    await handleScheduled(env, {
        nowSeconds: () => 2000,
        fetchImpl: async () => new Response("", { status: 503 }),
    });
    assert.equal(db.rows[0].status, "dead_letter");
    const res = await handleEmail(makeMessage(body), env, {
        nowSeconds: () => 3000,
        fetchImpl: async () => new Response("", { status: 503 }),
    });
    assert.equal(res.action, "buffered");
    assert.equal(db.rows.length, 1);
    assert.equal(db.rows[0].status, "pending");
    assert.equal(db.rows[0].attempts, 0);
});

test("oversized MAX_MESSAGE_BYTES config is clamped to the D1-safe ceiling", async () => {
    const db = createFakeD1();
    const env = makeEnv(db, { MAX_MESSAGE_BYTES: "10485760" });
    const msg = makeMessage(new Uint8Array(10), { rawSize: 1_900_001 });
    const res = await handleEmail(msg, env, {
        fetchImpl: async () => { throw new Error("should not fetch"); },
    });
    assert.equal(res.action, "rejected");
    assert.equal(res.errorCode, "SIZE_CAP");
});

test("invalid or plaintext CORE_INGEST_URL buffers as config error, never fetches", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    for (const url of ["http://core.example.com", "https://user:pass@core.example.com",
        "https://core.example.com/?x=1", "not a url", ""]) {
        const db = createFakeD1();
        const res = await handleEmail(makeMessage(body), makeEnv(db, { CORE_INGEST_URL: url }), {
            nowSeconds: () => 1000,
            fetchImpl: async () => { throw new Error("must not fetch invalid config"); },
        });
        assert.equal(res.action, "buffered", url);
        assert.equal(res.errorCode, "CONFIG_INVALID_URL", url);
        assert.equal(db.rows[0].status, "auth_error");
    }
    assert.equal(buildIngestUrl("https://core.example.com/prefix/"),
        "https://core.example.com/prefix/internal/v1/ingest");
    assert.equal(buildIngestUrl("http://127.0.0.1:8000"),
        "http://127.0.0.1:8000/internal/v1/ingest");
});

test("buffer write failure throws (sender temp-fails) instead of silent loss", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const realPrepare = db.prepare.bind(db);
    db.prepare = (sql) => sql.includes("INSERT INTO pending_inbound")
        ? { bind: () => ({ run: async () => ({ success: false, meta: { changes: 0 } }) }) }
        : realPrepare(sql);
    await assert.rejects(
        handleEmail(makeMessage(body), makeEnv(db), {
            nowSeconds: () => 1000,
            fetchImpl: async () => new Response("", { status: 503 }),
        }),
        /buffer write failed/,
    );
});

test("alert write failure does not block buffering", async () => {
    const body = new TextEncoder().encode(VECTOR.bodyText);
    const db = createFakeD1();
    const realPrepare = db.prepare.bind(db);
    db.prepare = (sql) => sql.includes("INSERT INTO worker_alerts")
        ? { bind: () => ({ run: async () => { throw new Error("alerts table missing"); } }) }
        : realPrepare(sql);
    const res = await handleEmail(makeMessage(body), makeEnv(db), {
        nowSeconds: () => 1000,
        fetchImpl: async () => new Response("", { status: 401 }),
    });
    assert.equal(res.action, "buffered");
    assert.equal(db.rows[0].status, "auth_error");
});

test("sweeper signs each row with a fresh timestamp", async () => {
    const db = createFakeD1();
    const env = makeEnv(db);
    for (const text of ["Subject: A\r\n\r\n1\r\n", "Subject: B\r\n\r\n2\r\n"]) {
        await handleEmail(makeMessage(new TextEncoder().encode(text)), env, {
            nowSeconds: () => 1000,
            fetchImpl: async () => new Response("", { status: 503 }),
        });
    }
    let clock = 2000;
    const stamps = [];
    const sweep = await handleScheduled(env, {
        nowSeconds: () => (clock += 200),
        fetchImpl: async (url, init) => {
            stamps.push(Number(init.headers["X-MF-Timestamp"]));
            return new Response("", { status: 202 });
        },
    });
    assert.equal(sweep.delivered, 2);
    assert.equal(stamps.length, 2);
    assert.ok(stamps[1] > stamps[0], `timestamps must advance per row: ${stamps}`);
});
