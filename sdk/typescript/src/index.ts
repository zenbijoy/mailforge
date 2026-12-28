export { verifyWebhookSignature, type VerifyWebhookParams } from "./webhooks.ts";

export interface Alias {
    id: string;
    address: string;
    kind?: string;
    status?: string;
    notes?: string | null;
    first_sender_domain?: string | null;
}

export interface TemporaryInbox {
    id: string;
    address: string;
    expires_at?: string | null;
    status?: string;
}

export interface MessageSummary {
    id: string;
    subject: string;
    sender: string;
    recipient?: string | null;
    folder?: string;
    is_read?: boolean;
    received_at?: string | null;
    leak_flagged?: boolean;
}

export interface MessageDetail extends MessageSummary {
    text_plain?: string;
    sanitized_html?: string;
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
    untrusted_data?: boolean;
}

export interface Webhook {
    id: string;
    url: string;
    events: string[];
    include_otp?: boolean;
    enabled?: boolean;
    secret?: string | null;
}

export interface ApiKey {
    id: string;
    prefix: string;
    scopes: string[];
    key?: string;
    expires_at?: string | null;
}

export interface UsageSummary {
    aliases_used: number;
    aliases_limit: number;
    temp_inboxes_used: number;
    temp_inboxes_limit: number;
    storage_bytes_used: number;
    storage_bytes_limit: number;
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
}

export class MailForgeClient {
    readonly baseUrl: string;
    private readonly apiKey: string;
    private readonly fetchImpl: typeof fetch;

    constructor(opts: MailForgeClientOptions) {
        this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
        this.apiKey = opts.apiKey;
        this.fetchImpl = opts.fetchImpl ?? fetch;
    }

    private async request<T>(
        method: string,
        path: string,
        opts?: {
            params?: Record<string, string | number | undefined>;
            body?: Record<string, unknown>;
            idempotencyKey?: string;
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
            headers["Idempotency-Key"] = opts.idempotencyKey;
        }
        const res = await this.fetchImpl(url.toString(), {
            method,
            headers,
            body: opts?.body ? JSON.stringify(opts.body) : undefined,
        });
        if (!res.ok) {
            let title: string | undefined;
            let detail: string | undefined;
            let errorType: string | undefined;
            try {
                const problem = (await res.json()) as Record<string, unknown>;
                title = typeof problem.title === "string" ? problem.title : undefined;
                detail = typeof problem.detail === "string" ? problem.detail : undefined;
                errorType = typeof problem.type === "string" ? problem.type : undefined;
            } catch {
                detail = (await res.text().catch(() => "")).slice(0, 300) || undefined;
            }
            throw new MailForgeAPIError(
                res.status,
                detail ?? title ?? `HTTP ${res.status}`,
                { title, detail, errorType },
            );
        }
        if (res.status === 204) {
            return undefined as T;
        }
        const text = await res.text();
        return (text ? JSON.parse(text) : undefined) as T;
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

    async listAliases(): Promise<Alias[]> {
        const data = await this.request<{ items?: Alias[] } | Alias[]>("GET", "/api/v1/aliases");
        return Array.isArray(data) ? data : (data.items ?? []);
    }

    async burnAlias(aliasId: string, replace = false): Promise<Record<string, unknown>> {
        return await this.request("POST", `/api/v1/aliases/${aliasId}/burn`, {
            body: { replace },
        });
    }

    async deleteAlias(aliasId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/aliases/${aliasId}`);
    }

    async createTemporaryInbox(ttlSeconds = 86400, idempotencyKey?: string): Promise<TemporaryInbox> {
        return await this.request<TemporaryInbox>("POST", "/api/v1/temporary-inboxes", {
            body: { ttl_seconds: ttlSeconds },
            idempotencyKey,
        });
    }

    async listTemporaryInboxes(): Promise<TemporaryInbox[]> {
        const data = await this.request<{ items?: TemporaryInbox[] } | TemporaryInbox[]>(
            "GET",
            "/api/v1/temporary-inboxes",
        );
        return Array.isArray(data) ? data : (data.items ?? []);
    }

    async deleteTemporaryInbox(inboxId: string): Promise<void> {
        await this.request("DELETE", `/api/v1/temporary-inboxes/${inboxId}`);
    }

    async waitForOtp(inboxId: string, timeout = 30): Promise<OtpResult> {
        const capped = Math.max(1, Math.min(Math.trunc(timeout), 60));
        return await this.request<OtpResult>(
            "GET",
            `/api/v1/temporary-inboxes/${inboxId}/wait`,
            { params: { for: "otp", timeout: capped } },
        );
    }

    async listMessages(opts?: {
        folder?: string;
        aliasId?: string;
        inboxId?: string;
        q?: string;
        cursor?: string;
        limit?: number;
    }): Promise<PaginatedMessages> {
        return await this.request<PaginatedMessages>("GET", "/api/v1/messages", {
            params: {
                folder: opts?.folder,
                alias_id: opts?.aliasId ?? opts?.inboxId,
                q: opts?.q,
                cursor: opts?.cursor,
                limit: opts?.limit,
            },
        });
    }

    async getMessage(messageId: string): Promise<MessageDetail> {
        return await this.request<MessageDetail>("GET", `/api/v1/messages/${messageId}`);
    }

    async getMessageOtp(messageId: string): Promise<OtpResult> {
        return await this.request<OtpResult>("GET", `/api/v1/messages/${messageId}/otp`);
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
        const data = await this.request<{ items?: Webhook[] } | Webhook[]>("GET", "/api/v1/webhooks");
        return Array.isArray(data) ? data : (data.items ?? []);
    }

    async createApiKey(input: {
        name: string;
        scopes: string[];
        expires_in_days?: number | null;
    }): Promise<ApiKey> {
        return await this.request<ApiKey>("POST", "/api/v1/api-keys", { body: input });
    }

    async getUsage(): Promise<UsageSummary> {
        return await this.request<UsageSummary>("GET", "/api/v1/usage");
    }
}
