// Shared cross-language HMAC-SHA256 ingest signer (ARCHITECTURE.md Section 3).
// Exact canonical string:
//   `${timestamp}\n${recipient}\n${sender}\n${sha256Hex(body)}`
// Signature header format:
//   `v1=<lowercase hex HMAC-SHA256>`

const encoder = new TextEncoder();

export const toHex = (bytes: Uint8Array): string => {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
};

export const sha256Hex = async (body: Uint8Array): Promise<string> => {
    const digest = await crypto.subtle.digest("SHA-256", body);
    return toHex(new Uint8Array(digest));
};

export const buildCanonicalString = (
    timestamp: string | number,
    recipient: string,
    sender: string,
    bodySha256Hex: string,
): string => {
    return `${timestamp}\n${recipient}\n${sender}\n${bodySha256Hex}`;
};

export const computeHmacSha256Hex = async (
    secret: string,
    message: string,
): Promise<string> => {
    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
    return toHex(new Uint8Array(sig));
};

export const signIngestRequest = async ({
    secret,
    timestamp,
    recipient,
    sender,
    body,
    bodySha256,
}: {
    secret: string;
    timestamp: string | number;
    recipient: string;
    sender: string;
    body: Uint8Array;
    bodySha256?: string;
}): Promise<{ bodySha256: string; signature: string; canonical: string }> => {
    const digestHex = bodySha256 ?? await sha256Hex(body);
    const canonical = buildCanonicalString(timestamp, recipient, sender, digestHex);
    const macHex = await computeHmacSha256Hex(secret, canonical);
    return {
        bodySha256: digestHex,
        signature: `v1=${macHex}`,
        canonical,
    };
};

export const buildIngestHeaders = ({
    recipient,
    sender,
    timestamp,
    signature,
}: {
    recipient: string;
    sender: string;
    timestamp: string | number;
    signature: string;
}): Record<string, string> => ({
    "Content-Type": "message/rfc822",
    "X-MF-Recipient": recipient,
    "X-MF-Sender": sender,
    "X-MF-Timestamp": String(timestamp),
    "X-MF-Signature": signature,
});

export const buildIdempotencyKey = (recipient: string, bodySha256Hex: string): string => {
    return `${recipient.trim().toLowerCase()}:${bodySha256Hex.toLowerCase()}`;
};
