#!/usr/bin/env bash
# Release procedure: verified backup, build, deploy, health check, automatic rollback.
# Usage: scripts/deploy.sh [env-file] [project]
set -euo pipefail
cd "$(dirname "$0")/.."
ENV_FILE=${1:-.env}; PROJECT=${2:-guardedparts}
dc() { docker compose -p "$PROJECT" --env-file "$ENV_FILE" "$@"; }
psql_q() { dc exec -T db psql -U postgres -d guardedparts -tAc "$1" | tr -d '\r'; }
port=$(grep '^HTTPS_PORT=' "$ENV_FILE" | cut -d= -f2)
healthy() {
  for _ in $(seq "${1:-30}"); do
    curl -fsS --cacert certs/ca.crt --ssl-no-revoke "https://localhost:$port/api/health" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

if [ -n "$(dc ps -q db)" ]; then
  echo "1/4 Taking a backup and testing that it restores..."
  psql_q "INSERT INTO \"BackupRun\"(type, \"requestedBy\") VALUES ('full','deploy'), ('restore-test','deploy')" >/dev/null
  for _ in $(seq 60); do
    pending=$(psql_q "SELECT count(*) FROM \"BackupRun\" WHERE \"requestedBy\"='deploy' AND status IN ('queued','running')")
    [ "$pending" = 0 ] && break; sleep 2
  done
  bad=$(psql_q "SELECT count(*) FROM (SELECT status FROM \"BackupRun\" WHERE \"requestedBy\"='deploy' ORDER BY id DESC LIMIT 2) t WHERE status <> 'ok'")
  [ "$bad" = 0 ] || { echo "Backup not verified. Deployment stopped."; exit 1; }
fi

echo "2/4 Keeping the running release for rollback..."
# Only a healthy release is remembered, so a failed one never overwrites the last good one.
if healthy 1; then
  for s in api worker web migrate; do
    cid=$(dc ps -a -q "$s" | head -n 1)
    [ -n "$cid" ] || continue
    if ! docker tag "$(docker inspect --format '{{.Image}}' "$cid")" "guardedparts-$s:previous" 2>/dev/null; then
      # Rebuilding outside this script can delete the image a container started from. A half-kept or
      # stale "previous" release would be worse than none, so say so and keep nothing.
      docker rmi guardedparts-{api,worker,web,migrate}:previous >/dev/null 2>&1 || true
      echo "Warning: the running images no longer exist, so this release cannot be rolled back. The verified backup above still applies."
      break
    fi
  done
fi
echo "3/4 Building and deploying..."
dc build
if dc up -d; then
  echo "4/4 Health check..."
  healthy && { echo " healthy. Deployed."; exit 0; }
fi
echo "The release failed."
bash scripts/rollback.sh "$ENV_FILE" "$PROJECT"
exit 1
