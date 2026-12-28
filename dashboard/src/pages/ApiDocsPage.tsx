import { BookOpen, Terminal } from 'lucide-react'
import type { I18nKey } from '../lib/i18n'

interface ApiDocsPageProps {
  t: (key: I18nKey) => string
}

const codeBlockClass =
  'mf-mono text-xs p-3.5 rounded-lg bg-slate-950 text-slate-100 overflow-x-auto leading-relaxed border border-slate-800'

export function ApiDocsPage({ t }: ApiDocsPageProps) {
  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <BookOpen className="h-5 w-5 text-[var(--mf-accent)]" />
        {t('docsTitle')}
      </h1>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold">REST API (<span className="mf-mono">/api/v1</span>)</h2>
        <p className="text-sm text-[var(--mf-text-muted)]">
          Authenticate automation requests with a scoped <code className="mf-mono">mf_live_</code> API key via <code className="mf-mono">Authorization: Bearer mf_live_...</code>.
          All errors return RFC 9457 <code className="mf-mono">application/problem+json</code>.
        </p>
        <pre className={codeBlockClass}>{`# Create a 24-hour isolated temporary inbox
curl -X POST https://api.example.com/api/v1/temporary-inboxes \\
  -H "Authorization: Bearer mf_live_YOUR_KEY" \\
  -H "Idempotency-Key: $(uuidgen)" \\
  -H "Content-Type: application/json" \\
  -d '{"ttl_seconds": 86400}'

# Wait up to 30 seconds for an extracted OTP
curl "https://api.example.com/api/v1/temporary-inboxes/{alias_id}/wait?for=otp&timeout=30" \\
  -H "Authorization: Bearer mf_live_YOUR_KEY"`}</pre>
      </section>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold">Webhook Signature Verification (Standard Webhooks)</h2>
        <p className="text-sm text-[var(--mf-text-muted)]">
          Verify the HMAC-SHA256 signature and reject timestamps older than 300 seconds using constant-time comparison.
        </p>
        <pre className={codeBlockClass}>{`import base64, hmac, hashlib

def verify(secret: bytes, msg_id: str, timestamp: str, body: bytes, header: str) -> bool:
    signed = f"{msg_id}.{timestamp}.".encode() + body
    digest = base64.b64encode(hmac.new(secret, signed, hashlib.sha256).digest()).decode()
    expected = f"v1,{digest}"
    return hmac.compare_digest(expected, header)`}</pre>
      </section>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold flex items-center gap-2">
          <Terminal className="h-4 w-4 text-[var(--mf-accent)]" /> CLI & FastMCP Snippets
        </h2>
        <pre className={codeBlockClass}>{`# MailForge CLI
mailforge inbox create --ttl 1h
mailforge wait-otp --timeout 60

# FastMCP (restricted tools: create_temp_inbox, list_messages, wait_for_code)
# No send, no link fetch, no account mutations allowed.
uvx mailforge-mcp --api-key "$MAILFORGE_API_KEY"`}</pre>
      </section>
    </div>
  )
}
