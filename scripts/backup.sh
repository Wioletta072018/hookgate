#!/usr/bin/env bash
set -euo pipefail

KEEP="${KEEP:-14}"
DIR="${BACKUP_DIR:-./backups}"
DB_EXEC="${DB_EXEC-docker compose exec -T db}"  # empty: use local pg_dump and PG* variables
DB_USER="${DB_USER:-hookgate}"
DB_NAME="${DB_NAME:-hookgate}"

mkdir -p "$DIR"
file="$DIR/hookgate-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
# shellcheck disable=SC2086 # DB_EXEC is a command prefix and must split into words
$DB_EXEC pg_dump -U "$DB_USER" --no-owner --no-privileges --clean --if-exists "$DB_NAME" \
  | gzip > "$file.partial"
mv "$file.partial" "$file"
find "$DIR" -maxdepth 1 -name 'hookgate-*.sql.gz' | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
  rm -f -- "$old"
done
echo "$file"
