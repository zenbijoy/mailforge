export { verifyWebhookSignature, type VerifyWebhookParams } from "./webhooks.ts";

// Response interfaces mirror the Core serializers in
// core/src/mailforge/api_v1.py (sender_address, html_sanitized,
// signing_secret, key_prefix, storage_used_bytes, ...).

export interface Alias {
    id: string;
    mailbox_id?: string;
    address: string;
    local_part?: string;
    domain?: string;
    kind?: string;
    status?: string;
    notes?: string | null;
    first_sender_domain?: string | null;
    expires_at?: string | null;
    created_at?: string;
}

export interface TemporaryInbox {
    id: string;
    address: string;
    expires_at?: string | null;
    status?: string;
    notes?: string | null;
    created_at?: string;
}

export interface MessageSummary {
    id: string;
    mailbox_id?: string;
    alias_id?: string | null;
    subject: string;
    sender_address: string;
    sender_domain?: string;
    recipient?: string | null;
    folder?: string;
    is_read?: boolean;
    is_archived?: boolean;
    is_spam?: boolean;
    is_trash?: boolean;
    leak_flagged?: boolean;
    size_bytes?: number;
    received_at?: string | null;
    untrusted_data?: boolean;
    _untrusted_data_notice?: string;
}

export interface MessageDetail extends MessageSummary {
    text_plain?: string;
    html_sanitized?: string;
    attachments?: Array<Record<string, unknown>>;
}

export interface PaginatedMessages {
    items: MessageSummary[];
    next_cursor?: string | null;
}

export interface OtpResult {
    detected: boolean;
    code: string | null;
    confidence: number;
    status: string;
    message_id?: string | null;
    sender?: string | null;
    subject?: string | null;
    received_at?: string | null;
    untrusted_data?: boolean;
    _untrusted_data_notice?: string;
}

export interface Webhook {
    id: string;
    url: string;
    events: string[];
    include_otp?: boolean;
    enabled?: boolean;
    disabled_reason?: string | null;
    created_at?: string;
    /** Shown once, only in the create response. */
    signing_secret?: string;
}

export interface WebhookDelivery {
    id: string;
    event_type?: string;
    status: string;
    attempts: number;
    http_status?: number | null;
    last_error_code?: string | null;
}

export interface ApiKey {
    id: string;
    name?: string;
    key_prefix: string;
    scopes: string[];
    /** Shown once, only in the create response. */
    key?: string;
    expires_at?: string | null;
    revoked_at?: string | null;
    last_used_at?: string | null;
}

export interface UsageSummary {
    aliases_used: number;
    aliases_limit: number;
    temp_inboxes_used: number;
    temp_inboxes_limit: number;
    storage_used_bytes: number;
    storage_limit_bytes: number;
}

export interface SenderRule {
    id: string;
    alias_id: string;
    match_field?: string;
    match_pattern: string;
    action?: string;
    priority?: number;
    enabled?: boolean;
}

export class MailForgeAPIError extends Error {
    readonly statusCode: number;
    readonly title?: string;
    readonly detail?: string;
    readonly errorType?: string;

    constructor(
        statusCode: number,
        message: string,
        opts?: { title?: string; detail?: string; errorType?: string },
    ) {
        super(message);
        this.name = "MailForgeAPIError";
        this.statusCode = statusCode;
        this.title = opts?.title;
        this.detail = opts?.detail;
        this.errorType = opts?.errorType;
    }
}

export interface MailForgeClientOptions {
    baseUrl: string;
    apiKey: string;
    fetchImpl?: typeof fetch;
    /** Per-request timeout in ms (default 30_000). waitForOtp extends it. */
    timeoutMs?: number;
}

export interface CustomDomain {
    id: string;
    domain: string;
    kind?: string;
    status?: string;
    verification_txt?: string | null;
    verified_at?: string | null;
    dns_records?: Array<Record<string, unknown>>;
    [key: string]: unknown;
}

const seg = (value: string): string => encodeURIComponent(String(value));

export class MailForgeClient {
    readonly baseUrl: string;
    private readonly apiKey: string;
    private readonly fetchImpl: typeof fetch;
    private readonly timeoutMs: number;

    constructor(opts: MailForgeClientOptions) {
        if (!opts.baseUrl?.trim()) {
            throw new Error("baseUrl is required");
        }
        if (!opts.apiKey?.trim()) {
            throw new Error("apiKey is required");
        }
        const cleaned = opts.baseUrl.trim().replace(/\/+$/, "");
        let parsed: URL;
        try {
            parsed = new URL(cleaned);
        } catch {
            throw new Error("baseUrl must be an http(s) URL with a host");
        }
        if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
            throw new Error("baseUrl must be an http(s) URL with a host");
        }
        if (parsed.username || parsed.password) {
            throw new Error("baseUrl must not contain credentials");
        }
        if (parsed.search || parsed.hash) {
            throw new Error("baseUrl must not contain a query string or fragment");
        }
        if (/[\s\u0000-\u001f\u007f]/.test(opts.apiKey.trim())) {
            throw new Error("apiKey must not contain whitespace or control characters");
        }
        const timeoutMs = opts.timeoutMs ?? 30_000;
        if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
            throw new Error("timeoutMs must be a positive number");
        }
        this.baseUrl = cleaned;
        this.apiKey = opts.apiKey.trim();
        this.fetchImpl = opts.fetchImpl ?? fetch;
        this.timeoutMs = timeoutMs;
    }

    private async request<T>(
        method: string,
        path: string,
        opts?: {
            params?: Record<string, string | number | boolean | undefined>;
            body?: Record<string, unknown>;
            idempotencyKey?: string;
            timeoutMs?: number;
            rawBytes?: boolean;
        },
    ): Promise<T> {
        const url = new URL(`${this.baseUrl}${path}`);
        if (opts?.params) {
            for (const [key, value] of Object.entries(opts.params)) {
                if (value !== undefined) {
                    url.searchParams.set(key, String(value));
                }
            }
        }
        const headers: Record<string, string> = {
            Authorization: `Bearer ${this.apiKey}`,
            Accept: "application/json",
        };
        if (opts?.body) {
            headers["Content-Type"] = "application/json";
        }
        if (opts?.idempotencyKey) {
            if (/[\s\u0000-\u001f\u007f]/.test(opts.idempotencyKey)) {
                throw new Error("idempotencyKey must not contain whitespace or control characters");
            }
            headers["Idempotency-Key"] = opts.idempotencyKey;
        }
        // Every request is time-bounded (a hung server must not hang the
        // caller forever) and redirects are never followed (a 302 would
        // turn POSTs into GETs and could bounce the API key elsewhere).
        const controller = new AbortController();
        const timer = setTimeout(
            () => controller.abort(),
            opts?.timeoutMs ?? this.timeoutMs,
        );
        let res: Response;
        try {
            res = await this.fetchImpl(url.toString(), {
                method,
                headers,
                body: opts?.body ? JSON.stringify(opts.body) : undefined,
                redirect: "manual",
                signal: controller.signal,
            });
        } finally {
            clearTimeout(timer);
        }
        if (opts?.rawBytes) {
            if (!res.ok) {
                const text = await res.text().catch(() => "");
                throw new MailForgeAPIError(res.status, text.slice(0, 300) || `HTTP ${res.status}`);
            }
            return new Uint8Array(await res.arrayBuffer()) as T;
        }
        // Read the body once as text: calling res.json() first consumes it,
        // so a non-JSON error body could never be recovered via res.text().
        const text = await res.text();
        if (!res.ok) {
            let title: string | undefined;
            let detail: string | undefined;
            let errorType: string | undefined;
            try {
                const problem = JSON.parse(text) as Record<string, unknown>;
                title = typeof problem.title === "string" ? problem.title : undefined;
                detail = typeof problem.detail === "string" ? problem.detail : undefined;
                errorType = typeof problem.type === "string" ? problem.type : undefined;
            } catch {
                detail = text.slice(0, 300) || undefined;
            }
            throw new MailForgeAPIError(
                res.status,
                detail ?? title ?? `HTTP ${res.status}`,
                { title, detail, errorType },
            );
        }
        if (res.status === 204 || !text) {
            return undefined as T;
        }
        try {
            return JSON.parse(text) as T;
        } catch {
            throw new MailForgeAPIError(res.status, "API returned a non-JSON response");
        }
    }

    private async list<T>(path: string): Promise<T[]> {
        const data = await this.request<{ items?: T[] } | T[]>("GET", path);
        if (Array.isArray(data)) return data;
        return Array.isArray(data?.items) ? data.items : [];
    }

    async createAlias(
        input: { local_part?: string; domain?: string; notes?: string } = {},
        idempotencyKey?: string,
    ): Promise<Alias> {
        return await this.request<Alias>("POST", "/api/v1/aliases", {
            body: input,
            idempotencyKey,
        });
    }

    async listAliases(limit?: number): Promise<Alias[]> {
        const data = await this.request<{ items?: Alias[] } | Alias[]>("GET", "/api/v1/aliases", {
            params: { limit },
        });
        return Array.isArray(data) ? data : (Array.isArray(data?.items) ? data.items : []);
    }

    async getAlias(aliasId: string): Promise<Alias> {
        return await this.request<Alias>("GET", `/api/v1/aliases/${seg(aliasId)}`);
    }

    async updateAlias(
        aliasId: string,
        input: { status?: string; notes?: string },
    ): Promise<Alias> {
        return await this.request<Alias>("PATCH", `/api/v1/aliases/${seg(aliasId)}`, {
            body: input,
        });
    }

    async burnAlias(
        aliasId: string,
        replace = false,
        tombstone = true,
    ): Promise<Record<string, unknown>> {
        return await this.request("POST", `/api/v1/aliases/${seg(aliasId)}/burn`, {
            body: { replace, tombstone },
        });
    }

    async deleteAlias(aliasId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/aliases/${seg(aliasId)}`);
    }

    async createSenderRule(
        aliasId: string,
        input: {
            match_pattern: string;
            match_field?: string;
            action?: string;
            priority?: number;
        },
    ): Promise<SenderRule> {
        return await this.request<SenderRule>(
            "POST",
            `/api/v1/aliases/${seg(aliasId)}/rules`,
            { body: input },
        );
    }

    async listSenderRules(aliasId: string): Promise<SenderRule[]> {
        return await this.list<SenderRule>(`/api/v1/aliases/${seg(aliasId)}/rules`);
    }

    async deleteSenderRule(aliasId: string, ruleId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/aliases/${seg(aliasId)}/rules/${seg(ruleId)}`);
    }

    async createTemporaryInbox(
        ttlSeconds = 86400,
        idempotencyKey?: string,
        input?: { local_part?: string; notes?: string },
    ): Promise<TemporaryInbox> {
        return await this.request<TemporaryInbox>("POST", "/api/v1/temporary-inboxes", {
            body: { ttl_seconds: ttlSeconds, ...input },
            idempotencyKey,
        });
    }

    async listTemporaryInboxes(): Promise<TemporaryInbox[]> {
        return await this.list<TemporaryInbox>("/api/v1/temporary-inboxes");
    }

    async deleteTemporaryInbox(inboxId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/temporary-inboxes/${seg(inboxId)}`);
    }

    async listTemporaryInboxMessages(inboxId: string): Promise<MessageSummary[]> {
        return await this.list<MessageSummary>(
            `/api/v1/temporary-inboxes/${seg(inboxId)}/messages`,
        );
    }

    async waitForOtp(inboxId: string, timeout = 30): Promise<OtpResult> {
        if (!Number.isFinite(timeout) || timeout <= 0) {
            throw new Error("timeout must be a positive number of seconds");
        }
        const capped = Math.max(1, Math.min(Math.trunc(timeout), 60));
        return await this.request<OtpResult>(
            "GET",
            `/api/v1/temporary-inboxes/${seg(inboxId)}/wait`,
            {
                params: { for: "otp", timeout: capped },
                // Server may hold the request for the full wait.
                timeoutMs: Math.max(this.timeoutMs, (capped + 10) * 1000),
            },
        );
    }

    async listMessages(opts?: {
        folder?: string;
        unread?: boolean;
        aliasId?: string;
        inboxId?: string;
        q?: string;
        cursor?: string;
        limit?: number;
    }): Promise<PaginatedMessages> {
        return await this.request<PaginatedMessages>("GET", "/api/v1/messages", {
            params: {
                folder: opts?.folder,
                unread: opts?.unread,
                alias_id: opts?.aliasId ?? opts?.inboxId,
                q: opts?.q,
                cursor: opts?.cursor,
                limit: opts?.limit,
            },
        });
    }

    async getMessage(messageId: string): Promise<MessageDetail> {
        return await this.request<MessageDetail>("GET", `/api/v1/messages/${seg(messageId)}`);
    }

    async updateMessage(
        messageId: string,
        input: {
            is_read?: boolean;
            is_archived?: boolean;
            is_spam?: boolean;
            is_trash?: boolean;
            folder?: string;
        },
    ): Promise<MessageSummary> {
        return await this.request<MessageSummary>("PATCH", `/api/v1/messages/${seg(messageId)}`, {
            body: input,
        });
    }

    async deleteMessage(messageId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/messages/${seg(messageId)}`);
    }

    async getMessageOtp(messageId: string): Promise<OtpResult> {
        return await this.request<OtpResult>("GET", `/api/v1/messages/${seg(messageId)}/otp`);
    }

    async listOtps(opts?: { status?: string; limit?: number }): Promise<OtpResult[]> {
        const data = await this.request<{ items?: OtpResult[] } | OtpResult[]>(
            "GET",
            "/api/v1/otps",
            { params: { status: opts?.status, limit: opts?.limit } },
        );
        return Array.isArray(data) ? data : (Array.isArray(data?.items) ? data.items : []);
    }

    async createWebhook(input: {
        url: string;
        events: string[];
        include_otp?: boolean;
    }): Promise<Webhook> {
        return await this.request<Webhook>("POST", "/api/v1/webhooks", {
            body: {
                url: input.url,
                events: input.events,
                include_otp: input.include_otp ?? false,
            },
        });
    }

    async listWebhooks(): Promise<Webhook[]> {
        return await this.list<Webhook>("/api/v1/webhooks");
    }

    async updateWebhook(
        webhookId: string,
        input: { url?: string; events?: string[]; enabled?: boolean; include_otp?: boolean },
    ): Promise<Webhook> {
        return await this.request<Webhook>("PATCH", `/api/v1/webhooks/${seg(webhookId)}`, {
            body: input,
        });
    }

    async rotateWebhookSecret(
        webhookId: string,
    ): Promise<{ id: string; signing_secret: string; rotation_overlap_active?: boolean }> {
        return await this.request("POST", `/api/v1/webhooks/${seg(webhookId)}/rotate-secret`);
    }

    async listWebhookDeliveries(webhookId: string): Promise<WebhookDelivery[]> {
        return await this.list<WebhookDelivery>(
            `/api/v1/webhooks/${seg(webhookId)}/deliveries`,
        );
    }

    async redeliverWebhookDelivery(
        webhookId: string,
        deliveryId: string,
    ): Promise<Record<string, unknown>> {
        return await this.request(
            "POST",
            `/api/v1/webhooks/${seg(webhookId)}/deliveries/${seg(deliveryId)}/redeliver`,
        );
    }

    async deleteWebhook(webhookId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/webhooks/${seg(webhookId)}`);
    }

    async createApiKey(input: {
        name: string;
        scopes: string[];
        /** Days until expiry (1-365); null = never expires; omitted = 90. */
        expires_in_days?: number | null;
    }): Promise<ApiKey> {
        return await this.request<ApiKey>("POST", "/api/v1/api-keys", { body: input });
    }

    async listApiKeys(): Promise<ApiKey[]> {
        return await this.list<ApiKey>("/api/v1/api-keys");
    }

    async deleteApiKey(keyId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/api-keys/${seg(keyId)}`);
    }

    async createDomain(domain: string): Promise<CustomDomain> {
        return await this.request<CustomDomain>("POST", "/api/v1/domains", {
            body: { domain },
        });
    }

    async listDomains(): Promise<CustomDomain[]> {
        return await this.list<CustomDomain>("/api/v1/domains");
    }

    async verifyDomain(domainId: string): Promise<CustomDomain> {
        return await this.request<CustomDomain>(
            "POST",
            `/api/v1/domains/${seg(domainId)}/verify`,
        );
    }

    async deleteDomain(domainId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/domains/${seg(domainId)}`);
    }

    /** Attachment bytes (messages:read); rejects 501 while Core is metadata-only. */
    async downloadAttachment(messageId: string, attachmentId: string): Promise<Uint8Array> {
        return await this.request<Uint8Array>(
            "GET",
            `/api/v1/messages/${seg(messageId)}/attachments/${seg(attachmentId)}`,
            { rawBytes: true },
        );
    }

    async getUsage(): Promise<UsageSummary> {
        return await this.request<UsageSummary>("GET", "/api/v1/usage");
    }
}
