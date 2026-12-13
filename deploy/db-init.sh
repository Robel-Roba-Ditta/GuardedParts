#!/bin/bash
# Least-privilege database accounts: the application never owns its tables.
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v app="$APP_DB_PASSWORD" -v worker="$WORKER_DB_PASSWORD" <<'SQL'
CREATE ROLE gp_app LOGIN PASSWORD :'app';
CREATE ROLE gp_worker LOGIN REPLICATION PASSWORD :'worker';
SQL
