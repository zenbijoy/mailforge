#!/usr/bin/env bash
# MailForge Core — Nightly Encrypted Off-Server Backup (restic + pg_dump)
#
# CRITICAL SECURITY RULE (Risk R-10):
# NEVER upload MF_MASTER_KEK_BASE64 or .env containing KEK alongside the DB backup.
# Store MF_MASTER_KEK_BASE64 and RESTIC_PASSWORD offline in TWO safe locations.
#
# Required env vars:
#   RESTIC_REPOSITORY   (off-server repo, e.g., s3/b2/r2/sftp)
#   RESTIC_PASSWORD     (loaded from root-only secret file, never hardcoded)
#   POSTGRES_DB         (default: mailforge)
#   POSTGRES_ADMIN_USER (default: postgres)
#   COMPOSE_FILE        (default: docker-compose.yml)

set -euo pipefail

umask 077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"
: "${RESTIC_PASSWORD:?RESTIC_PASSWORD must be set}"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
POSTGRES_DB="${POSTGRES_DB:-mailforge}"
POSTGRES_ADMIN_USER="${POSTGRES_ADMIN_USER:-postgres}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORKDIR="$(mktemp -d /tmp/mailforge-backup.XXXXXX)"

cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "[backup] ${TIMESTAMP} starting PostgreSQL dump..."
DUMP_FILE="${WORKDIR}/mailforge-${TIMESTAMP}.dump"
docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  pg_dump -U "${POSTGRES_ADMIN_USER}" -d "${POSTGRES_DB}" -Fc --no-owner \
  > "${DUMP_FILE}"

# Sanity-check dump archive integrity before uploading
docker compose -f "${COMPOSE_FILE}" exec -T postgres pg_restore --list < "${DUMP_FILE}" > /dev/null
DUMP_SIZE="$(stat -c%s "${DUMP_FILE}" 2>/dev/null || wc -c < "${DUMP_FILE}")"
if [ "${DUMP_SIZE}" -lt 1024 ]; then
  echo "[backup] ERROR: dump looks unexpectedly small (${DUMP_SIZE} bytes)" >&2
  exit 1
fi

echo "[backup] uploading encrypted snapshot to restic..."
# Explicitly exclude .env / KEK files — only database dump is backed up here.
restic backup --tag mailforge-db --tag "ts:${TIMESTAMP}" "${DUMP_FILE}"

echo "[backup] pruning old snapshots (keep 7 daily, 4 weekly, 6 monthly)..."
restic forget --tag mailforge-db \
  --keep-daily 7 \
  --keep-weekly 4 \
  --keep-monthly 6 \
  --prune

echo "[backup] verifying repository subset integrity..."
restic check --read-data-subset=5%

echo "[backup] ${TIMESTAMP} complete (${DUMP_SIZE} bytes dumped)."
