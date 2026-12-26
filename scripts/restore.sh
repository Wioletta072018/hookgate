#!/usr/bin/env bash
set -euo pipefail

file="${1:?usage: restore.sh FILE.sql.gz}"
DB_EXEC="${DB_EXEC-docker compose exec -T db}"
DB_USER="${DB_USER:-hookgate}"
DB_NAME="${DB_NAME:-hookgate}"

gzip -t "$file"
# shellcheck disable=SC2086
gunzip -c "$file" | $DB_EXEC psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 --single-transaction -q -o /dev/null
echo "restored $file into $DB_NAME"
