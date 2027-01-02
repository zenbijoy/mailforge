import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";

import { MailForgeAPIError, MailForgeClient, verifyWebhookSignature } from "./index.ts";

test("MailForgeClient calls /api/v1 endpoints with bearer auth and handles problem+json errors", async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
        calls.push({ url, method: init.method, auth: init.headers.Authorization, idem: init.headers["Idempotency-Key"] });
        if (url.endsWith("/api/v1/temporary-inboxes") && init.method === "POST") {
            return new Response(JSON.stringify({ id: "in-1", address: "xyz@temp.example.com" }), { status: 201 });
        }
        if (url.includes("/api/v1/temporary-inboxes/in-1/wait?")) {
            return new Response(JSON.stringify({ detected: true, code: "482910", confidence: 0.97, status: "confirmed", untrusted_data: true }), { status: 200 });
        }
        if (url.endsWith("/api/v1/aliases") && init.method === "POST") {
            const parsed = JSON.parse(init.body);
            assert.equal(parsed.local_part, "shop");
            assert.equal("name" in parsed, false);
            return new Response(JSON.stringify({ id: "al-1", address: "shop@example.com" }), { status: 201 });
        }
        if (url.includes("/api/v1/messages?")) {
            assert.ok(url.includes("alias_id=in-1"));
            assert.ok(!url.includes("inbox_id="));
            return new Response(JSON.stringify({ items: [] }), { status: 200 });
        }
        if (url.endsWith("/api/v1/api-keys") && init.method === "POST") {
            const parsed = JSON.parse(init.body);
            assert.equal(parsed.name, "ci-key");
            assert.equal(parsed.expires_in_days, 30);
            assert.equal("expires_at" in parsed, false);
            return new Response(JSON.stringify({ id: "k-1", prefix: "mf_live_x", scopes: ["otp:read"] }), { status: 201 });
        }
        if (url.endsWith("/api/v1/aliases/missing")) {
            return new Response(JSON.stringify({ title: "Not Found", detail: "Alias not found" }), { status: 404 });
        }
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
    };

    const client = new MailForgeClient({
        baseUrl: "https://api.example.com/",
        apiKey: "mf_live_demo",
        fetchImpl,
    });
    const inbox = await client.createTemporaryInbox(3600, "idem-ts");
    assert.equal(inbox.id, "in-1");

    const otp = await client.waitForOtp("in-1", 15);
    assert.equal(otp.code, "482910");
    assert.equal(otp.untrusted_data, true);

    await client.createAlias({ local_part: "shop", notes: "Shopping" });
    await client.listMessages({ inboxId: "in-1" });
    await client.createApiKey({ name: "ci-key", scopes: ["otp:read"], expires_in_days: 30 });

    await assert.rejects(
        () => client.deleteAlias("missing"),
        (err) => err instanceof MailForgeAPIError && err.statusCode === 404 && err.detail === "Alias not found",
    );

    assert.equal(calls[0].auth, "Bearer mf_live_demo");
    assert.equal(calls[0].idem, "idem-ts");
    assert.ok(calls[1].url.includes("for=otp"));
    assert.ok(calls[1].url.includes("timeout=15"));
});

test("verifyWebhookSignature validates Standard Webhooks HMAC-SHA256 headers", async () => {
    const rawSecret = Buffer.from("ts-webhook-secret-key-bytes-1234");
    const whsec = `whsec_${rawSecret.toString("base64")}`;
    const webhookId = "msg_ts_1";
    const webhookTimestamp = "1766830000";
    const payload = JSON.stringify({ event: "message.received", message_id: "m1" });
    const sigB64 = createHmac("sha256", rawSecret)
        .update(`${webhookId}.${webhookTimestamp}.${payload}`)
        .digest("base64");

    assert.equal(
        await verifyWebhookSignature({
            secret: whsec,
            payload,
            webhookId,
            webhookTimestamp,
            webhookSignature: `v1,stale== v1,${sigB64}`,
            nowSeconds: 1766830050,
        }),
        true,
    );
    assert.equal(
        await verifyWebhookSignature({
            secret: whsec,
            payload,
            webhookId,
            webhookTimestamp,
            webhookSignature: "v1,bad==",
            nowSeconds: 1766830050,
        }),
        false,
    );
    assert.equal(
        await verifyWebhookSignature({
            secret: whsec,
            payload,
            webhookId,
            webhookTimestamp,
            webhookSignature: `v1,${sigB64}`,
            nowSeconds: 1766830500,
        }),
        false,
    );
});

test("error detail survives non-JSON bodies; config validated; IDs quoted", async () => {
    assert.throws(
        () => new MailForgeClient({ baseUrl: "https://api.example.com", apiKey: "  " }),
        /apiKey is required/,
    );
    const seen = [];
    const client = new MailForgeClient({
        baseUrl: "https://api.example.com",
        apiKey: "mf_live_demo",
        fetchImpl: async (url) => {
            seen.push(url);
            return new Response("plain text failure detail", { status: 502 });
        },
    });
    await assert.rejects(
        () => client.getUsage(),
        (err) =>
            err instanceof MailForgeAPIError &&
            err.statusCode === 502 &&
            err.detail === "plain text failure detail",
    );
    await assert.rejects(() => client.waitForOtp("../../aliases", 5));
    assert.ok(seen[1].includes("/api/v1/temporary-inboxes/..%2F..%2Faliases/wait"));
});

test("verifyWebhookSignature fails closed on malformed whsec_ secret", async () => {
    assert.equal(
        await verifyWebhookSignature({
            secret: "whsec_!!!not-base64!!!",
            payload: "{}",
            webhookId: "msg_1",
            webhookTimestamp: "1766830000",
            webhookSignature: "v1,abc",
            nowSeconds: 1766830000,
        }),
        false,
    );
});

test("additional endpoint parity uses Core paths", async () => {
    const calls = [];
    const client = new MailForgeClient({
        baseUrl: "https://api.example.com",
        apiKey: "mf_live_demo",
        fetchImpl: async (url, init) => {
            calls.push(`${init.method} ${new URL(url).pathname}`);
            if (url.includes("/api/v1/otps")) {
                return new Response(
                    JSON.stringify({ items: [{ detected: true, code: "111222" }] }),
                    { status: 200 },
                );
            }
            if (url.endsWith("/rotate-secret")) {
                return new Response(
                    JSON.stringify({ id: "wh-1", signing_secret: "whsec_new" }),
                    { status: 200 },
                );
            }
            return new Response(JSON.stringify({ items: [] }), { status: 200 });
        },
    });
    assert.equal((await client.listOtps({ status: "confirmed" }))[0].code, "111222");
    assert.equal((await client.rotateWebhookSecret("wh-1")).signing_secret, "whsec_new");
    await client.updateMessage("m1", { is_read: true });
    await client.deleteWebhook("wh-1");
    await client.deleteApiKey("k1");
    await client.listApiKeys();
    assert.ok(calls.includes("PATCH /api/v1/messages/m1"));
    assert.ok(calls.includes("DELETE /api/v1/webhooks/wh-1"));
    assert.ok(calls.includes("DELETE /api/v1/api-keys/k1"));
    assert.ok(calls.includes("GET /api/v1/api-keys"));
});

test("config validation, redirect manual, timeout signal, domains, attachment", async () => {
    for (const baseUrl of ["ftp://x.example", "https://u:p@x.example", "https://x.example/?q=1"]) {
        assert.throws(() => new MailForgeClient({ baseUrl, apiKey: "k" }));
    }
    assert.throws(() => new MailForgeClient({ baseUrl: "https://x.example", apiKey: "a b" }));
    const seen = [];
    const client = new MailForgeClient({
        baseUrl: "https://api.example.com",
        apiKey: "mf_live_test",
        timeoutMs: 5000,
        fetchImpl: async (url, init) => {
            seen.push({ url, redirect: init.redirect, hasSignal: Boolean(init.signal) });
            if (url.endsWith("/api/v1/domains") && init.method === "POST") {
                return new Response(JSON.stringify({ id: "d-1", domain: "shop.example" }), { status: 201 });
            }
            if (url.includes("/attachments/")) {
                assert.ok(url.includes("..%2F..%2Faliases"));
                return new Response(new Uint8Array([137, 80, 78, 71]), { status: 200 });
            }
            if (url.endsWith("/api/v1/usage")) {
                return new Response("<html>proxy</html>", { status: 200 });
            }
            return new Response(JSON.stringify({ items: [] }), { status: 200 });
        },
    });
    assert.equal((await client.createDomain("shop.example")).id, "d-1");
    assert.deepEqual([...await client.downloadAttachment("m-1", "../../aliases")], [137, 80, 78, 71]);
    await assert.rejects(client.getUsage(), MailForgeAPIError);
    assert.ok(seen.every((c) => c.redirect === "manual" && c.hasSignal));
    await assert.rejects(client.waitForOtp("in-1", NaN));
});
