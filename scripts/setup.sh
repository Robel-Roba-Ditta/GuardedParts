#!/usr/bin/env bash
# Generates local certificates and random secrets. Usage: scripts/setup.sh [env-file] [https-port] [http-port] [mail-port]
set -euo pipefail
cd "$(dirname "$0")/.."
ENV_FILE=${1:-.env}; HTTPS=${2:-8443}; HTTP=${3:-8080}; MAIL=${4:-8025}
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
b64() { openssl rand -base64 32 | tr -d '\r\n'; }
pw() { openssl rand -hex 24 | tr -d '\r\n'; }
if [ ! -f certs/ca.crt ]; then
  mkdir -p certs
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=GuardedParts Local CA" -keyout certs/ca.key -out certs/ca.crt \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  issue() { # name subjectAltName usage
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout certs/$1.key -out certs/$1.csr 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=CA:FALSE\n' "$2" "$3" > certs/$1.ext
    openssl x509 -req -in certs/$1.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -days 825 -extfile certs/$1.ext -out certs/$1.crt 2>/dev/null
    rm certs/$1.csr certs/$1.ext
  }
  issue web "DNS:localhost,IP:127.0.0.1" serverAuth
  issue api "DNS:api,DNS:localhost" serverAuth
  issue proxy "DNS:proxy" clientAuth
  issue db "DNS:db" serverAuth
  issue client "DNS:client" clientAuth
  pw > certs/p12.pass
  openssl pkcs12 -export -inkey certs/client.key -in certs/client.crt -out certs/client.p12 -passout file:certs/p12.pass
fi
if [ -f "$ENV_FILE" ]; then
  grep -q '^PII_KEY=' "$ENV_FILE" || { echo "PII_KEY=$(b64)" >> "$ENV_FILE"; echo "Added PII_KEY to $ENV_FILE."; }
  grep -q '^SEED_AUDITOR2_PASSWORD=' "$ENV_FILE" || { echo "SEED_AUDITOR2_PASSWORD=Gp!$(openssl rand -hex 8)-Ar8" >> "$ENV_FILE"; echo "Added SEED_AUDITOR2_PASSWORD to $ENV_FILE."; }
  grep -q '^HIBP_FAIL_MODE=' "$ENV_FILE" || { echo "HIBP_FAIL_MODE=fallback" >> "$ENV_FILE"; echo "Added HIBP_FAIL_MODE to $ENV_FILE."; }
  echo "$ENV_FILE exists; keeping it."; exit 0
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
OFFSITE_KEY=gp-backup
OFFSITE_SECRET=$(pw)
SEED_PASSWORD=Gp!$(openssl rand -hex 8)-Zq7
SEED_AUDITOR2_PASSWORD=Gp!$(openssl rand -hex 8)-Ar8
# Optional. Registration is protected by a built-in check; add free v3 keys from
# https://www.google.com/recaptcha/admin to use reCAPTCHA instead.
RECAPTCHA_SITE_KEY=
RECAPTCHA_SECRET=
HIBP=on
HIBP_FAIL_MODE=fallback
ENV
echo "Wrote $ENV_FILE and certs/. Demo password is SEED_PASSWORD in $ENV_FILE."
