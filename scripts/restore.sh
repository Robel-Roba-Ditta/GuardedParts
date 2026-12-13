#!/usr/bin/env bash
# Disaster recovery: rebuild the database from the offsite copy. Usage: scripts/restore.sh [env-file] [project]
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
ENV_FILE=${1:-.env}; PROJECT=${2:-guardedparts}
IMAGE=postgres:17-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7
dc() { docker compose -p "$PROJECT" --env-file "$ENV_FILE" "$@"; }
NEW="${PROJECT}_dbdata_rebuild"
SAFETY="${PROJECT}_dbdata_before_$(date +%Y%m%d%H%M%S)"
NEWFILES="${PROJECT}_uploads_rebuild"

echo "1/3 Rebuilding from the offsite copy into a separate volume. The live data is not touched yet."
dc up -d offsite
docker volume rm "$NEW" "$NEWFILES" >/dev/null 2>&1 || true
dc run --rm --no-deps -T --user root --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -v "$NEW:/restore" -v "$NEWFILES:/restore-files" worker \
  sh -c 'node dist/restore.js /restore /restore-files && chown -R postgres:postgres /restore && chmod 700 /restore && chown -R 1000:1000 /restore-files'

echo "2/3 Stopping the application and keeping the current data as $SAFETY"
dc stop web api worker db
docker run --rm -v "${PROJECT}_dbdata:/from:ro" -v "$SAFETY:/to" "$IMAGE" sh -c 'cp -a /from/. /to/'
docker run --rm -v "${PROJECT}_uploads:/from:ro" -v "${SAFETY}_files:/to" "$IMAGE" sh -c 'cp -a /from/. /to/'

echo "3/3 Switching to the restored data"
docker run --rm -v "$NEW:/from:ro" -v "${PROJECT}_dbdata:/to" "$IMAGE" sh -c 'find /to -mindepth 1 -delete && cp -a /from/. /to/ && chown postgres:postgres /to && chmod 700 /to'
docker run --rm -v "$NEWFILES:/from:ro" -v "${PROJECT}_uploads:/to" "$IMAGE" sh -c 'cp -a /from/. /to/'
docker volume rm "$NEW" "$NEWFILES" >/dev/null
dc up -d
echo "Done. Verify with the Check integrity button and a stock count, then remove $SAFETY when it is no longer needed."
