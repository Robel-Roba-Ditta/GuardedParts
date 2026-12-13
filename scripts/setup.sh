#!/usr/bin/env bash
# Generates local certificates and random secrets. Usage: scripts/setup.sh [env-file] [https-port] [http-port] [mail-port] [grafana-port]
set -euo pipefail
cd "$(dirname "$0")/.."
ENV_FILE=${1:-.env}; HTTPS=${2:-8443}; HTTP=${3:-8080}; MAIL=${4:-8025}
if [ "$ENV_FILE" = ".env" ]; then GRAFANA=${5:-3000}; else GRAFANA=${5:-3300}; fi
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
b64() { openssl rand -base64 32 | tr -d '\r\n'; }
pw() { openssl rand -hex 24 | tr -d '\r\n'; }
issue() { # name subjectAltName usage
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout certs/$1.key -out certs/$1.csr 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=CA:FALSE\n' "$2" "$3" > certs/$1.ext
  openssl x509 -req -in certs/$1.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -days 825 -extfile certs/$1.ext -out certs/$1.crt 2>/dev/null
  rm certs/$1.csr certs/$1.ext
}
if [ ! -f certs/ca.crt ]; then
  mkdir -p certs
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=GuardedParts Local CA" -keyout certs/ca.key -out certs/ca.crt \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  issue web "DNS:localhost,IP:127.0.0.1" serverAuth
  issue api "DNS:api,DNS:localhost" serverAuth
  issue proxy "DNS:proxy" clientAuth
  issue db "DNS:db" serverAuth
  issue client "DNS:client" clientAuth
  pw > certs/p12.pass
  openssl pkcs12 -export -inkey certs/client.key -in certs/client.crt -out certs/client.p12 -passout file:certs/p12.pass
fi
if [ ! -f certs/offsite.crt ]; then
  issue offsite "DNS:offsite,DNS:localhost" serverAuth
fi
if [ -f "$ENV_FILE" ]; then
  grep -q '^PII_KEY=' "$ENV_FILE" || { echo "PII_KEY=$(b64)" >> "$ENV_FILE"; echo "Added PII_KEY to $ENV_FILE."; }
  grep -q '^SEED_AUDITOR2_PASSWORD=' "$ENV_FILE" || { echo "SEED_AUDITOR2_PASSWORD=Gp!$(openssl rand -hex 8)-Ar8" >> "$ENV_FILE"; echo "Added SEED_AUDITOR2_PASSWORD to $ENV_FILE."; }
  grep -q '^HIBP_FAIL_MODE=' "$ENV_FILE" || { echo "HIBP_FAIL_MODE=fallback" >> "$ENV_FILE"; echo "Added HIBP_FAIL_MODE to $ENV_FILE."; }
  grep -q '^RECAPTCHA_MIN_SCORE=' "$ENV_FILE" || { echo "RECAPTCHA_MIN_SCORE=0.5" >> "$ENV_FILE"; echo "Added RECAPTCHA_MIN_SCORE to $ENV_FILE."; }
  grep -q '^OFFSITE_ENDPOINT=' "$ENV_FILE" || { echo "OFFSITE_ENDPOINT=https://offsite:9000" >> "$ENV_FILE"; echo "Added OFFSITE_ENDPOINT=https://offsite:9000 to $ENV_FILE."; }
  grep -q '^OFFSITE_BUCKET=' "$ENV_FILE" || echo "OFFSITE_BUCKET=guardedparts-offsite" >> "$ENV_FILE"
  grep -q '^OFFSITE_REGION=' "$ENV_FILE" || echo "OFFSITE_REGION=us-east-1" >> "$ENV_FILE"
  grep -q '^OFFSITE_FORCE_PATH_STYLE=' "$ENV_FILE" || echo "OFFSITE_FORCE_PATH_STYLE=true" >> "$ENV_FILE"
  grep -q '^OFFSITE_CA_FILE=' "$ENV_FILE" || echo "OFFSITE_CA_FILE=/app/certs/ca.crt" >> "$ENV_FILE"
  grep -q '^SMTP_HOST=' "$ENV_FILE" || cat >> "$ENV_FILE" <<'EXTRA'
SMTP_HOST=mail
SMTP_PORT=1025
SMTP_SECURE=false
SMTP_REQUIRE_TLS=false
SMTP_USER=
SMTP_PASS=
SMTP_FROM=GuardedParts <no-reply@guardedparts.local>
ALERT_WEBHOOK_URL=
ALERT_ESCALATION_WEBHOOK_URL=
ALERT_WEBHOOK_SECRET=
ALERT_WEBHOOK_CHAT_ID=
ALERT_WEBHOOK_MIN_SEVERITY=medium
ALERT_ESCALATION_EMAIL=
ALERT_ESCALATE_MINUTES=30
ALERT_ESCALATE_CRITICAL_MINUTES=15
EXTRA
  grep -q '^GRAFANA_PORT=' "$ENV_FILE" || {
    echo "GRAFANA_PORT=$GRAFANA" >> "$ENV_FILE"
    echo "GRAFANA_ADMIN_USER=admin" >> "$ENV_FILE"
    echo "GRAFANA_ADMIN_PASSWORD=$(pw)" >> "$ENV_FILE"
    echo "LOKI_URL=http://loki:3100/loki/api/v1/push" >> "$ENV_FILE"
    echo "Added Grafana/Loki settings to $ENV_FILE."
  }
  echo "$ENV_FILE exists; keeping it."; exit 0
fi
# Optional reCAPTCHA v3 keys (recommended for production: fallback PoW does not prove human presence).
# Create free v3 keys at https://www.google.com/recaptcha/admin (domain: localhost), then rebuild web and api.
SITE_KEY=""; SECRET_KEY=""
if [ -t 0 ] && [ "$ENV_FILE" = ".env" ]; then
  read -r -p "Optional Google reCAPTCHA v3 site key (press Enter to skip fallback-only): " SITE_KEY || true
  if [ -n "$SITE_KEY" ]; then
    read -r -s -p "Google reCAPTCHA v3 secret key: " SECRET_KEY || true
    echo
  fi
fi
cat > "$ENV_FILE" <<ENV
HTTPS_PORT=$HTTPS
HTTP_PORT=$HTTP
MAIL_PORT=$MAIL
APP_ORIGIN=https://localhost:$HTTPS
CLIENT_P12_PASSWORD=$(cat certs/p12.pass)
POSTGRES_PASSWORD=$(pw)
APP_DB_PASSWORD=$(pw)
WORKER_DB_PASSWORD=$(pw)
DATA_KEY=$(b64)
LOG_KEY=$(b64)
HMAC_KEY=$(b64)
PII_KEY=$(b64)
BACKUP_KEY=$(b64)
OFFSITE_ENDPOINT=https://offsite:9000
OFFSITE_BUCKET=guardedparts-offsite
OFFSITE_REGION=us-east-1
OFFSITE_FORCE_PATH_STYLE=true
OFFSITE_CA_FILE=/app/certs/ca.crt
OFFSITE_KEY=gp-backup
OFFSITE_SECRET=$(pw)
SEED_PASSWORD=Gp!$(openssl rand -hex 8)-Zq7
SEED_AUDITOR2_PASSWORD=Gp!$(openssl rand -hex 8)-Ar8
# Optional reCAPTCHA v3 keys from https://www.google.com/recaptcha/admin (domain: localhost).
# Without them, registration uses a hardened PoW + honeypot fallback that does NOT prove human presence.
RECAPTCHA_SITE_KEY=$SITE_KEY
RECAPTCHA_SECRET=$SECRET_KEY
RECAPTCHA_MIN_SCORE=0.5
HIBP=on
HIBP_FAIL_MODE=fallback
# External SMTP (override defaults when moving from local Mailpit to a real mail server)
SMTP_HOST=mail
SMTP_PORT=1025
SMTP_SECURE=false
SMTP_REQUIRE_TLS=false
SMTP_USER=
SMTP_PASS=
SMTP_FROM=GuardedParts <no-reply@guardedparts.local>
# Outbound alert webhooks (works with Slack/Discord/Telegram/generic JSON webhooks) and escalation timers
ALERT_WEBHOOK_URL=
ALERT_ESCALATION_WEBHOOK_URL=
ALERT_WEBHOOK_SECRET=
ALERT_WEBHOOK_CHAT_ID=
ALERT_WEBHOOK_MIN_SEVERITY=medium
ALERT_ESCALATION_EMAIL=
ALERT_ESCALATE_MINUTES=30
ALERT_ESCALATE_CRITICAL_MINUTES=15
# Centralized logging and monitoring (Grafana Loki + Grafana)
GRAFANA_PORT=$GRAFANA
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=$(pw)
LOKI_URL=http://loki:3100/loki/api/v1/push
ENV
echo "Wrote $ENV_FILE and certs/. Demo passwords are SEED_PASSWORD and SEED_AUDITOR2_PASSWORD in $ENV_FILE."
