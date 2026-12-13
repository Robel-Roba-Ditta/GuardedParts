#!/usr/bin/env bash
# Return to the images that were running before the last deployment.
set -euo pipefail
cd "$(dirname "$0")/.."
ENV_FILE=${1:-.env}; PROJECT=${2:-guardedparts}
docker image inspect guardedparts-api:previous >/dev/null 2>&1 || { echo "No previous release to return to."; exit 1; }
TAG=previous docker compose -p "$PROJECT" --env-file "$ENV_FILE" up -d --no-build api worker web
echo "Rolled back to the previous images. Database migrations are additive; use scripts/restore.sh if data must be reverted."
