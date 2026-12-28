-- MailForge Core-mode Edge Worker D1 pending buffer schema (ADR-004).
-- Idempotent and safe to run multiple times.

CREATE TABLE IF NOT EXISTS pending_inbound (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key  TEXT UNIQUE NOT NULL,
    recipient        TEXT NOT NULL,
    sender           TEXT NOT NULL,
    body_sha256      TEXT NOT NULL,
    size_bytes       INTEGER NOT NULL,
    raw_eml          BLOB NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_retry_at    INTEGER NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'retrying', 'dead_letter', 'auth_error')),
    error_code       TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_inbound_due
    ON pending_inbound (status, next_retry_at);

CREATE TABLE IF NOT EXISTS worker_alerts (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);
