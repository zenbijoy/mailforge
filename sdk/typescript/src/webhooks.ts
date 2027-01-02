// Zero-runtime-dependency Standard Webhooks HMAC-SHA256 verifier (Web Crypto API).

const encoder = new TextEncoder();

const decodeBase64 = (b64: string): Uint8Array => {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
};

const encodeBase64 = (bytes: Uint8Array): string => {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
        bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
};

const timingSafeEqualStrings = (a: string, b: string): boolean => {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
};

const decodeSecret = (secret: string): Uint8Array | null => {
    if (secret.startsWith("whsec_")) {
        try {
            return decodeBase64(secret.slice("whsec_".length));
        } catch {
            return null; // malformed whsec_ secret: fail closed, never throw
        }
    }
    return encoder.encode(secret);
};

export interface VerifyWebhookParams {
    secret: string;
    payload: string | Uint8Array;
    webhookId: string;
    webhookTimestamp: string;
    webhookSignature: string;
    nowSeconds?: number;
    maxSkewSeconds?: number;
}

export const verifyWebhookSignature = async ({
    secret,
    payload,
    webhookId,
    webhookTimestamp,
    webhookSignature,
    nowSeconds = Math.floor(Date.now() / 1000),
    maxSkewSeconds = 300,
}: VerifyWebhookParams): Promise<boolean> => {
    if (!secret || !webhookId || !webhookTimestamp || !webhookSignature) {
        return false;
    }
    const tsStr = webhookTimestamp.trim();
    if (!/^[0-9]{1,12}$/.test(tsStr)) {
        return false;
    }
    if (maxSkewSeconds < 0 || Math.abs(nowSeconds - Number.parseInt(tsStr, 10)) > maxSkewSeconds) {
        return false;
    }

    const keyBytes = decodeSecret(secret);
    if (!keyBytes || keyBytes.length === 0) {
        return false;
    }
    const key = await crypto.subtle.importKey(
        "raw",
        keyBytes as unknown as BufferSource,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const prefix = encoder.encode(`${webhookId}.${tsStr}.`);
    const body = typeof payload === "string" ? encoder.encode(payload) : payload;
    const signedContent = new Uint8Array(prefix.length + body.length);
    signedContent.set(prefix);
    signedContent.set(body, prefix.length);
    const sigBuf = await crypto.subtle.sign("HMAC", key, signedContent as BufferSource);
    const expected = `v1,${encodeBase64(new Uint8Array(sigBuf))}`;

    return webhookSignature
        .split(" ")
        .map((part) => part.trim())
        .filter(Boolean)
        .some((candidate) => timingSafeEqualStrings(candidate, expected));
};
