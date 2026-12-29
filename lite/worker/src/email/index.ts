import { Context } from "hono";

import { sendMailToTelegram } from "../telegram_api";
import { isBlocked } from "./black_list";
import { triggerWebhook, triggerAnotherWorker } from "../common";
import { commonParseMail } from "../utils/mail_parser";
import { check_if_junk_mail } from "./check_junk";
import { remove_attachment_if_need } from "./check_attachment";
import { extractEmailInfo } from "../mail_ai_processing/ai_extract";
import { getWebPushAddressId, sendWebPush } from "./web_push";
import { storeRawMail } from "./storage";
import { evaluateInboundRecipient, LITE_MAX_RAW_EMAIL_BYTES, readStreamBytesCapped } from "../utils/address_policy";


async function receiveEmail(
    message: ForwardableEmailMessage, env: Bindings, ctx: ExecutionContext,
    _allowForward: boolean = true, onStored?: () => void
): Promise<void> {
    // Rule 8: enforce 1.5 MB raw message size cap before reading body or writing D1.
    if (typeof message.rawSize === "number" && message.rawSize > LITE_MAX_RAW_EMAIL_BYTES) {
        message.setReject("Message too large");
        console.log(`Reject oversized message (${message.rawSize} bytes)`);
        return;
    }

    // Rule 8: normalize recipient, reject unknown/tombstoned recipients by default, and fail closed on errors.
    let activeAddressName: string | null = null;
    const recipientDecision = await evaluateInboundRecipient(
        message.to,
        message.rawSize,
        {
            isTombstoned: async (addressNormalized) => {
                const row = await env.DB.prepare(
                    `SELECT 1 AS found FROM address_tombstone WHERE address_normalized = ? LIMIT 1`
                ).bind(addressNormalized).first<{ found: number }>();
                return Boolean(row);
            },
            findActiveAddressId: async (normalized) => {
                const row = await env.DB.prepare(
                    `SELECT id, name FROM address WHERE lower(name) = ? OR lower(name) = ? LIMIT 1`
                ).bind(normalized.fullNormalized, normalized.addressNormalized).first<{ id: number; name: string }>();
                if (!row) return null;
                activeAddressName = row.name;
                return row.id;
            },
        },
        LITE_MAX_RAW_EMAIL_BYTES,
    );
    if (!recipientDecision.allowed) {
        message.setReject(recipientDecision.reason);
        console.log(`Reject message to unknown/disallowed recipient: ${recipientDecision.reason}`);
        return;
    }
    const db_address_id = recipientDecision.addressId;
    const toAddress = (activeAddressName || recipientDecision.normalized.addressNormalized).toLowerCase();

    if (await isBlocked(message, env)) {
        message.setReject("Reject from address");
        console.log(`Reject message from ${message.from} to ${toAddress}`);
        return;
    }
    // Capped stream read: never buffer an unbounded body and measure it
    // afterwards; rawSize alone is not trusted as the size proof.
    const rawBytes = await readStreamBytesCapped(message.raw, LITE_MAX_RAW_EMAIL_BYTES);
    if (rawBytes === null) {
        message.setReject("Message too large");
        console.log("Reject oversized message body (stream exceeded cap)");
        return;
    }
    const rawEmail = new TextDecoder().decode(rawBytes);
    const parsedEmailContext: ParsedEmailContext = {
        rawEmail: rawEmail
    };

    // check if junk mail
    try {
        const is_junk = await check_if_junk_mail(env, toAddress, parsedEmailContext, message.headers.get("Message-ID"));
        if (is_junk) {
            message.setReject("Junk mail");
            console.log(`Junk mail from ${message.from} to ${toAddress}`);
            return;
        }
    } catch (error) {
        console.error("check junk mail error", error);
    }

    const pushAddressId = await getWebPushAddressId(env, toAddress, db_address_id);

    // remove attachment if configured or size > 2MB
    try {
        await remove_attachment_if_need(env, parsedEmailContext, message.from, toAddress, message.rawSize);
    } catch (error) {
        console.error("remove attachment error", error);
    }

    const message_id = message.headers.get("Message-ID");
    // save email
    const storedMailId = await storeRawMail(
        env, message.from, toAddress, message_id, parsedEmailContext.rawEmail
    ).then(({ success, meta }) => {
        if (!success) {
            message.setReject(`Failed save message to ${toAddress}`);
            console.error(`Failed save message from ${message.from} to ${toAddress}`);
        }
        return success ? meta.last_row_id : undefined;
    }).catch((error) => {
        message.setReject(`Failed save message to ${toAddress}`);
        console.error("save email error", error);
        return undefined;
    });
    if (storedMailId === undefined) {
        return;
    }
    onStored?.();

    // Rule 2: receive-first — forwardEmail() and auto_reply() are disabled in MailForge Lite.

    // AI email content extraction
    const aiExtractResult = await extractEmailInfo(parsedEmailContext, env, storedMailId, toAddress);

    // send email to telegram
    try {
        await sendMailToTelegram(
            { env: env } as Context<HonoCustomType>,
            toAddress, parsedEmailContext, storedMailId, aiExtractResult);
    } catch (error) {
        console.error("send mail to telegram error", error);
    }

    // send webhook
    try {
        await triggerWebhook(
            { env: env } as Context<HonoCustomType>,
            toAddress, parsedEmailContext, storedMailId, aiExtractResult
        );
    } catch (error) {
        console.error("send webhook error", error);
    }

    // trigger another worker
    try {
        const parsedEmail = (await commonParseMail(parsedEmailContext));
        const parsedText = parsedEmail?.text ?? ""
        const rpcEmail: RPCEmailMessage = {
            from: message.from,
            to: toAddress,
            rawEmail: rawEmail,
            headers: message.headers
        }
        await triggerAnotherWorker({ env: env } as Context<HonoCustomType>, rpcEmail, parsedText);
    } catch (error) {
        console.error("trigger another worker error", error);
    }

    if (storedMailId && pushAddressId) {
        ctx.waitUntil(sendWebPush(env, pushAddressId, storedMailId, parsedEmailContext.parsedEmail, aiExtractResult)
            .catch(() => console.error("Web Push delivery failed")));
    }
}

async function email(message: ForwardableEmailMessage, env: Bindings, ctx: ExecutionContext): Promise<void> {
    await receiveEmail(message, env, ctx);
}

export { email }
