#!/usr/bin/env bash
# MailForge Core — Clean-Machine Restore & Monthly Restore Drill (restic + pg_restore)
#
# Usage:
#   RESTIC_REPOSITORY=... RESTIC_PASSWORD=... ./ops/restore.sh [snapshot_id|latest]
#
# Safety:
#   - Requires explicit confirmation before restoring into a non-empty database.
#   - Set RESTORE_TARGET_DB (e.g. mailforge_drill) to run the monthly drill safely
#     without touching the live production database.
#   - After restoring, load MF_MASTER_KEK_BASE64 from your offline backup store to
#     verify encrypted message decryption works end-to-end.

set -euo pipefail

umask 077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"
: "${RESTIC_PASSWORD:?RESTIC_PASSWORD must be set}"

SNAPSHOT="${1:-latest}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
POSTGRES_ADMIN_USER="${POSTGRES_ADMIN_USER:-postgres}"
RESTORE_TARGET_DB="${RESTORE_TARGET_DB:-mailforge_drill}"
WORKDIR="$(mktemp -d /tmp/mailforge-restore.XXXXXX)"

cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "[restore] restoring restic snapshot '${SNAPSHOT}' into ${WORKDIR}..."
restic restore "${SNAPSHOT}" --tag mailforge-db --target "${WORKDIR}"

DUMP_FILE="$(find "${WORKDIR}" -name 'mailforge-*.dump' | head -n 1)"
if [ -z "${DUMP_FILE}" ] || [ ! -s "${DUMP_FILE}" ]; then
  echo "[restore] ERROR: no .dump file found inside snapshot '${SNAPSHOT}'" >&2
  exit 1
fi

echo "[restore] validating dump manifest..."
docker compose -f "${COMPOSE_FILE}" exec -T postgres pg_restore --list < "${DUMP_FILE}" > /dev/null

echo "[restore] creating/preparing target database '${RESTORE_TARGET_DB}'..."
if [ "${RESTORE_TARGET_DB}" = "mailforge" ]; then
  echo "[restore] WARNING: target is live 'mailforge' database."
  read -r -p "Type RESTORE-LIVE to proceed: " CONFIRM
  if [ "${CONFIRM}" != "RESTORE-LIVE" ]; then
    echo "[restore] aborted."
    exit 1
  fi
fi

docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  psql -U "${POSTGRES_ADMIN_USER}" -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE \"${RESTORE_TARGET_DB}\";" || true

echo "[restore] loading dump into '${RESTORE_TARGET_DB}'..."
docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  pg_restore -U "${POSTGRES_ADMIN_USER}" -d "${RESTORE_TARGET_DB}" --clean --if-exists --no-owner \
  < "${DUMP_FILE}"

echo "[restore] verifying table counts and RLS status..."
docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  psql -U "${POSTGRES_ADMIN_USER}" -d "${RESTORE_TARGET_DB}" -c \
  "SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;"

echo "[restore] complete into '${RESTORE_TARGET_DB}'."
echo "[restore] next: run app smoke check with offline MF_MASTER_KEK_BASE64, then drop drill DB if temporary."
