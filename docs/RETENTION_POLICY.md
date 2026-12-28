# MailForge — Retention Policy & Default Quotas (`RETENTION_POLICY.md`)

**Last updated:** 2026-12-27  
**Source of truth:** [COSTS.md Section 3](../COSTS.md#3-default-quotas--alert-thresholds-all-configurable)

All defaults are configurable per environment and enforced automatically by scheduled TaskIQ cleanup jobs (or Cloudflare Cron Triggers in Phase 1 Lite).

## 1. Default Account Quotas

| Resource | Default limit | Notes |
|---|---:|---|
| Permanent aliases per user | **100** | Enforced atomically inside DB transaction |
| Live temporary inboxes per user | **3** | Hosted on `temp.<domain>` subdomain (ADR-009) |
| Stored mail per user | **50 MB** | Enforced before accepting new mail (`507` when exceeded) |
| Max message size (Core / R2) | **10 MB** | D1-only Lite & Edge Buffer mode caps at **1.5 MB** (under D1's 2 MB row limit) |

## 2. Default Retention Windows

| Data category | Retention window | Behavior on expiry |
|---|---|---|
| Alias email messages | **90 days** | Permanently deleted (ciphertext + attachments) |
| Temporary inbox messages | **24 hours default** (min 5 min, max **7 days**) | Messages purged; inbox address permanently tombstoned |
| Trash & spam | **7 days** | Permanently purged |
| Stored OTP values | **24 hours** | Encrypted OTP ciphertext cleared; non-sensitive detection timestamp may remain until message purge |
| Webhook delivery logs | **7 days** | Purged |
| Security audit logs | **90 days** | Metadata only (no OTPs, bodies, or tokens — Rule 7) |
| Address tombstones (`address_tombstone`) | **Permanent (never purged)** | Retains normalized address + reason + timestamp only (Rule 4) |

## 3. Free-Tier Phase 1 Lite Adjustments

In Phase 1 Lite (Cloudflare D1 500 MB cap), raw message retention defaults to **7 days** (up to 30 days only while D1 remains below 50% / 250 MB). Tombstones are **never** purged in either Lite or Core.

## 4. Backups Retention

Encrypted off-server `restic` snapshots (`ops/backup.sh`) retain **7 daily**, **4 weekly**, and **6 monthly** points-in-time. Deleted data naturally ages out of backup snapshots on that schedule; offline `MF_MASTER_KEK_BASE64` rotation renders old snapshots unreadable once retired.
