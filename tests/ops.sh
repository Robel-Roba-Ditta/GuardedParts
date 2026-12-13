#!/usr/bin/env bash
# Pipeline and operations checks against STAGING: scans, release, rollback, disaster recovery, DAST.
# Usage (project root, staging running): bash tests/ops.sh [--scans]
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
SCANS_ONLY=${SCANS_ONLY:-0}
[ "${1:-}" = "--scans" ] && SCANS_ONLY=1
OUT=docs/test-results
mkdir -p "$OUT"
R="$OUT/ops.tsv"
: > "$R"
ENV_FILE=.env.staging
PROJECT=guardedparts-staging
PORT=$(grep '^HTTPS_PORT=' "$ENV_FILE" 2>/dev/null | cut -d= -f2 || echo 9443)
ROOT=$(pwd -W 2>/dev/null || pwd)
dc() { docker compose -p $PROJECT --env-file $ENV_FILE "$@"; }
q() { dc exec -T db psql -U postgres -d guardedparts -tAc "$1" | tr -d '\r'; }
healthy() { for _ in $(seq 45); do curl -fsS --cacert certs/ca.crt --ssl-no-revoke "https://localhost:$PORT/api/health" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
rec() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$R"; echo "$2  $1  $3"; }
step() { local ids=$1 name=$2; shift 2; if "$@" > "$OUT/${LOG:-step}.log" 2>&1; then rec "$ids" PASS "$name"; else rec "$ids" FAIL "$name"; fi; }

unit() { (cd backend && npm test); }
LOG=unit step 5.1-1 "unit tests of password, access, integrity and input rules" unit

deps() { (cd backend && npm audit --omit=dev --audit-level=high) && (cd frontend && npm audit --omit=dev --audit-level=high); }
LOG=npm-audit step 5.2-2 "dependency scan: no high or critical finding in shipped packages" deps

SCAN="$ROOT/.scan"
rm -rf .scan && mkdir -p .scan
while IFS= read -r -d '' f; do
  [ -e "$f" ] || continue
  mkdir -p ".scan/$(dirname "$f")" && cp "$f" ".scan/$f"
done < <(git ls-files -z)
sast() {
  if command -v semgrep >/dev/null 2>&1; then
    semgrep scan --metrics=off --config p/default --config p/owasp-top-ten --error --exclude test-results --text .scan
  else
    docker run --rm -v "$SCAN:/src:ro" semgrep/semgrep semgrep scan --metrics=off --config p/default --config p/owasp-top-ten --error --exclude test-results --text /src
  fi
}
LOG=semgrep step 5.2-1 "static analysis (Semgrep) reports no finding" sast
secrets() {
  if command -v gitleaks >/dev/null 2>&1; then
    gitleaks git "$ROOT" --redact --no-banner -v
  else
    docker run --rm -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' -v "$ROOT:/repo:ro" zricethezav/gitleaks:latest git /repo --redact --no-banner -v
  fi
}
LOG=gitleaks step 5.1-3 "no credential in the git history (Gitleaks); secrets are generated per install" secrets
rm -rf .scan

[ "$SCANS_ONLY" = "1" ] && { echo "Scans done."; exit 0; }

release() { bash scripts/deploy.sh $ENV_FILE $PROJECT && healthy; }
LOG=deploy step "5.3-3,5.3-1" "release to staging: backup proven restorable, then deploy and health check" release
back() { bash scripts/rollback.sh $ENV_FILE $PROJECT && healthy; }
LOG=rollback step 5.3-3 "rollback to the previous images" back
dc up -d >/dev/null 2>&1; healthy

disaster() {
  q "INSERT INTO \"BackupRun\"(type,\"requestedBy\") VALUES ('full','drill')" >/dev/null
  for _ in $(seq 60); do [ "$(q "SELECT status FROM \"BackupRun\" WHERE \"requestedBy\"='drill' ORDER BY id DESC LIMIT 1")" = ok ] && break; sleep 2; done
  local before start
  files() { dc exec -T api sh -c 'ls /data | wc -l' | tr -d '\r '; }
  local had; had=$(files)
  before=$(q 'SELECT (SELECT count(*) FROM "Part")||$$/$$||(SELECT count(*) FROM "StockEntry")||$$/$$||(SELECT count(*) FROM "User")')
  q 'DROP TABLE "Part" CASCADE' >/dev/null
  dc exec -T api sh -c 'rm -f /data/*'
  start=$(date +%s)
  bash scripts/restore.sh $ENV_FILE $PROJECT && healthy || return 1
  local after
  after=$(q 'SELECT (SELECT count(*) FROM "Part")||$$/$$||(SELECT count(*) FROM "StockEntry")||$$/$$||(SELECT count(*) FROM "User")')
  echo "parts/entries/users before=$before after=$after recovery_seconds=$(( $(date +%s) - start ))"
  echo "uploaded files before=$had after=$(files)"
  [ "$before" = "$after" ] && [ "$had" -gt 0 ] && [ "$had" = "$(files)" ]
}
LOG=disaster step "6.2-2,3-5" "disaster drill: parts table and uploaded files destroyed, all recovered from the offsite copy" disaster

dast() {
  docker run --rm --network ${PROJECT}_front -v "$ROOT/$OUT:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t https://web:8443 -I -r zap-report.html
}
LOG=zap step 5.2-1 "dynamic scan (OWASP ZAP baseline) reports no failure" dast
echo "Done."
