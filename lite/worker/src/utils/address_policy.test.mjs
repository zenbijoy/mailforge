import assert from "node:assert/strict";
import test from "node:test";

import {
    assertNotReservedLocalPart,
    containsNonAscii,
    isReservedLocalPart,
    RESERVED_LOCAL_PARTS,
} from "./reserved_names.ts";
import {
    buildTombstoneInsertSql,
    buildTombstoneRecord,
    evaluateInboundRecipient,
    isDisabledOutboundRoute,
    isForbiddenCustomCleanupSql,
    LITE_MAX_RAW_EMAIL_BYTES,
    readStreamBytesCapped,
    isValidCleanupDays,
    normalizeAddress,
    randomStringFromCharset,
    shouldKeepTransferHistory,
} from "./address_policy.ts";

test("normalizeAddress handles case, whitespace, and +tag stripping", () => {
    const result = normalizeAddress("  Alice+Shop@Example.COM  ");
    assert.deepEqual(result, {
        fullNormalized: "alice+shop@example.com",
        addressNormalized: "alice@example.com",
        localPart: "alice+shop",
        baseLocalPart: "alice",
        domain: "example.com",
    });
});

test("normalizeAddress rejects non-ASCII, missing/multiple @, empty base local-part, and bad domain", () => {
    assert.equal(normalizeAddress("аdmin@example.com"), null); // Cyrillic 'а'
    assert.equal(normalizeAddress("alice@exаmple.com"), null);
    assert.equal(normalizeAddress("no-at-sign"), null);
    assert.equal(normalizeAddress("a@b@example.com"), null);
    assert.equal(normalizeAddress("+tag@example.com"), null);
    assert.equal(normalizeAddress("alice@example..com"), null);
    assert.equal(normalizeAddress("alice@.example.com"), null);
    assert.equal(normalizeAddress("alice!bad@example.com"), null);
    assert.equal(normalizeAddress(""), null);
});

test("reserved names block all role, system, RFC, product, and brand names", () => {
    for (const name of RESERVED_LOCAL_PARTS) {
        assert.equal(isReservedLocalPart(name), true, `Expected ${name} to be reserved`);
    }
    for (const brand of ["bkash", "bracbank", "dutchbangla", "nagad", "rocket", "upay", "mailforge", "google", "openai", "paypal"]) {
        assert.equal(isReservedLocalPart(brand), true, `Expected brand ${brand} to be reserved`);
    }
});

test("reserved names block uppercase, whitespace, +tag, folded separator, non-ASCII, and prefixed bypasses", () => {
    for (const variant of [
        "ADMIN",
        "  Admin  ",
        "postmaster+test",
        "no_reply",
        "do.not.reply",
        "mail.forge",
        "mail-forge",
        "g.o.o.g.l.e",
        "p.o.s.t.m.a.s.t.e.r",
        "аdmin", // Cyrillic 'а'
        "ad" + "min", // prefix concatenation bypass
        "mail" + "forge",
    ]) {
        assert.equal(isReservedLocalPart(variant), true, `Expected variant '${variant}' to be blocked`);
        assert.throws(() => assertNotReservedLocalPart(variant));
    }
    assert.equal(containsNonAscii("аdmin"), true);
    assert.equal(containsNonAscii("alice99"), false);
    assert.equal(isReservedLocalPart("mf8k2x9q"), false);
    assert.equal(isReservedLocalPart("alice99"), false);
    assert.doesNotThrow(() => assertNotReservedLocalPart("alice99"));
});

test("buildTombstoneRecord and buildTombstoneInsertSql normalize canonically and never delete tombstones", () => {
    const rec = buildTombstoneRecord("Alice+Old@Example.COM", 42, "expired");
    assert.deepEqual(rec, {
        addressNormalized: "alice@example.com",
        localPart: "alice",
        domain: "example.com",
        sourceAddressId: "42",
        reason: "expired",
    });
    assert.equal(buildTombstoneRecord("аdmin@example.com", 1, "deleted"), null);

    const sql = buildTombstoneInsertSql("id = ?");
    assert.match(sql, /^INSERT OR IGNORE INTO address_tombstone/i);
    assert.doesNotMatch(sql, /DELETE\s+FROM\s+address_tombstone/i);
    // reason placeholder appears in SELECT before WHERE condition placeholder
    assert.ok(sql.indexOf("CAST(id AS TEXT), ?") < sql.indexOf("WHERE id = ?"));
});

test("isDisabledOutboundRoute blocks every Rule 2 outbound route and allows receive-only routes", () => {
    const blocked = [
        "/api/send_mail",
        "/external/api/send_mail",
        "/api/request_send_mail_access",
        "/api/send_balance",
        "/api/sendbox",
        "/api/sendbox/123",
        "/api/auto_reply",
        "/user_api/address/42/send_mail",
        "/user_api/address/42/request_send_mail_access",
        "/user_api/sendbox",
        "/user_api/sendbox/99",
        "/admin/send_mail",
        "/admin/send_mail_by_binding",
        "/admin/sendbox",
        "/admin/sendbox/7",
    ];
    for (const path of blocked) {
        assert.equal(isDisabledOutboundRoute(path), true, `Expected ${path} to be blocked`);
    }

    const allowed = [
        "/health_check",
        "/open_api/settings",
        "/api/mails",
        "/api/mail/123",
        "/api/new_address",
        "/api/delete_address",
        "/admin/address",
        "/admin/mails",
        "/user_api/mails",
    ];
    for (const path of allowed) {
        assert.equal(isDisabledOutboundRoute(path), false, `Expected ${path} to remain allowed`);
    }
});

test("evaluateInboundRecipient enforces 1.5 MB cap, normalization, tombstones, unknown rejection, and fail-closed errors", async () => {
    const oversize = await evaluateInboundRecipient(
        "alice@example.com",
        LITE_MAX_RAW_EMAIL_BYTES + 1,
        {
            isTombstoned: async () => false,
            findActiveAddressId: async () => 1,
        },
    );
    assert.equal(oversize.allowed, false);
    assert.equal(oversize.reason, "Message too large");

    const invalid = await evaluateInboundRecipient(
        "аdmin@example.com",
        1024,
        {
            isTombstoned: async () => false,
            findActiveAddressId: async () => 1,
        },
    );
    assert.equal(invalid.allowed, false);

    const tombstoned = await evaluateInboundRecipient(
        "Deleted+Tag@Example.COM",
        1024,
        {
            isTombstoned: async (addr) => addr === "deleted@example.com",
            findActiveAddressId: async () => 99,
        },
    );
    assert.equal(tombstoned.allowed, false);

    const unknown = await evaluateInboundRecipient(
        "nobody-here@example.com",
        1024,
        {
            isTombstoned: async () => false,
            findActiveAddressId: async () => null,
        },
    );
    assert.equal(unknown.allowed, false);

    const dbError = await evaluateInboundRecipient(
        "alice@example.com",
        1024,
        {
            isTombstoned: async () => { throw new Error("D1 unavailable"); },
            findActiveAddressId: async () => 1,
        },
    );
    assert.equal(dbError.allowed, false);

    const ok = await evaluateInboundRecipient(
        "Alice+OTP@Example.COM",
        LITE_MAX_RAW_EMAIL_BYTES,
        {
            isTombstoned: async (addr) => {
                assert.equal(addr, "alice@example.com");
                return false;
            },
            findActiveAddressId: async (norm) => {
                assert.equal(norm.addressNormalized, "alice@example.com");
                assert.equal(norm.fullNormalized, "alice+otp@example.com");
                return 7;
            },
        },
    );
    assert.equal(ok.allowed, true);
    if (ok.allowed) {
        assert.equal(ok.addressId, 7);
    }
});

test("isDisabledOutboundRoute also blocks per-address send settings", () => {
    assert.equal(isDisabledOutboundRoute("/user_api/address/42/settings"), true);
    assert.equal(isDisabledOutboundRoute("/user_api/address/42/settings/"), true);
    assert.equal(isDisabledOutboundRoute("/user_api/settings"), false);
    assert.equal(isDisabledOutboundRoute("/api/settings"), false);
});

test("evaluateInboundRecipient rejects reserved recipients even if a row exists", async () => {
    for (const addr of ["postmaster@example.com", "abuse+tag@example.com", "google@example.com"]) {
        const res = await evaluateInboundRecipient(addr, 1024, {
            isTombstoned: async () => false,
            findActiveAddressId: async () => 1,
        });
        assert.equal(res.allowed, false, addr);
    }
});

test("readStreamBytesCapped stops at the cap and isForbiddenCustomCleanupSql guards tombstones", async () => {
    const stream = new ReadableStream({
        start(controller) {
            controller.enqueue(new Uint8Array(10));
            controller.enqueue(new Uint8Array(10));
            controller.close();
        },
    });
    assert.equal(await readStreamBytesCapped(stream, 15), null);
    const okStream = new ReadableStream({
        start(controller) {
            controller.enqueue(new TextEncoder().encode("hello"));
            controller.close();
        },
    });
    assert.equal(new TextDecoder().decode(await readStreamBytesCapped(okStream, 15)), "hello");

    for (const sql of [
        "DELETE FROM address_tombstone",
        "delete from address where id = 1",
        'DELETE FROM "address_tombstone" WHERE 1=1',
        "DELETE FROM main.address",
        "DELETE FROM [address_tombstone]",
    ]) {
        assert.equal(isForbiddenCustomCleanupSql(sql), true, sql);
    }
    for (const sql of [
        "DELETE FROM raw_mails WHERE created_at < datetime('now', '-7 day')",
        "DELETE FROM sendbox WHERE address IN (SELECT name FROM address)",
        "DELETE FROM address_sender WHERE id = 1",
    ]) {
        assert.equal(isForbiddenCustomCleanupSql(sql), false, sql);
    }
});

test("isDisabledOutboundRoute normalizes encoded, duplicate-slash, and case variants", () => {
    for (const path of [
        "/api/%73end_mail",
        "//api//send_mail",
        "/API/SEND_MAIL",
        "/user_api/address/42/%73ettings",
    ]) {
        assert.equal(isDisabledOutboundRoute(path), true, path);
    }
    assert.equal(isDisabledOutboundRoute("/api/mails"), false);
});

test("outbound-disable covers send-allowlist config and per-address sendbox/auto_reply", () => {
    for (const path of ["/admin/address_sender", "/admin/address_sender/3",
        "/user_api/address/3/sendbox", "/user_api/address/3/auto_reply",
        "/ADMIN/Address_Sender"]) {
        assert.equal(isDisabledOutboundRoute(path), true, path);
    }
    assert.equal(isDisabledOutboundRoute("/admin/address"), false);
    assert.equal(isDisabledOutboundRoute("/user_api/address/3/settings"), true);
});

test("cleanup days validation rejects NaN, floats, zero and out-of-range", () => {
    for (const bad of [NaN, Infinity, 0, -1, 1.5, 1001, "30", null, undefined]) {
        assert.equal(isValidCleanupDays(bad), false, String(bad));
    }
    assert.equal(isValidCleanupDays(1), true);
    assert.equal(isValidCleanupDays(1000), true);
});

test("transfer history kept by default, explicit false wipes", () => {
    for (const keep of [undefined, null, true, "true", "yes", "garbage", 1]) {
        assert.equal(shouldKeepTransferHistory(keep), true, String(keep));
    }
    for (const wipe of [false, "false", " FALSE ", "0", "no"]) {
        assert.equal(shouldKeepTransferHistory(wipe), false, String(wipe));
    }
});

test("randomStringFromCharset is exact-length CSPRNG output without zero padding", () => {
    for (let i = 0; i < 50; i++) {
        const value = randomStringFromCharset("abcdefghijklmnopqrstuvwxyz0123456789", 12);
        assert.match(value, /^[a-z0-9]{12}$/);
    }
    assert.equal(randomStringFromCharset("ab", 0), "");
    assert.match(randomStringFromCharset("ab", 64), /^[ab]{64}$/);
});
