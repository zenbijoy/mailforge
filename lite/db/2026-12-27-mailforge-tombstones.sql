-- MailForge Lite Phase 1: permanent address tombstones (Rule 4)
-- Idempotent migration for existing Cloudflare D1 / SQLite databases.
-- Tombstones MUST NEVER be purged by cleanup jobs or admin actions.

CREATE TABLE IF NOT EXISTS address_tombstone (
    address_normalized TEXT PRIMARY KEY,
    local_part         TEXT NOT NULL,
    domain             TEXT NOT NULL,
    source_address_id  TEXT,
    reason             TEXT NOT NULL CHECK (reason IN ('deleted', 'expired', 'banned', 'reserved_migration')),
    deleted_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_address_tombstone_address_normalized
    ON address_tombstone (address_normalized);

CREATE INDEX IF NOT EXISTS idx_address_tombstone_domain_local
    ON address_tombstone (domain, local_part);

-- Fast case-insensitive lookup for normalized address checks (Rule 4 / Rule 8).
-- Kept non-unique so migration stays safe if any legacy mixed-case rows exist;
-- canonical ASCII/+tag-stripped uniqueness is enforced in the Worker across
-- `address` and `address_tombstone`.
CREATE INDEX IF NOT EXISTS idx_address_lower_name
    ON address (lower(name));
