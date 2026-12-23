#!/bin/sh
#
# Copies the platform's database from PostgreSQL 16 to PostgreSQL 19 and proves the copy.
#
# Not run by hand: start.sh and start.ps1 run it, inside the db-move container of
# docker-compose.yml, one step at a time:
#
#   check    0 = nothing to move, 10 = the old database has to be copied, 1 = a person must decide
#   move     copies everything from db16 into a new, empty database, then compares both
#   finish   after db16 has stopped: marks the copy as complete; without the mark the
#            platform's database refuses to start
#   keep     the old database was used after the copy, and the NEW one is the right one
#
# The old database is only read. It stays on its own volume until remove-old-database.sh.

set -eu
set -o pipefail

OLD=/old-postgres-16
NEW=/var/lib/postgresql
MARK="$NEW/moved-from-16"
OLD_HOST=db16
WORK=/tmp/move

say()  { echo "    $*"; }
fail() { echo "    $*" >&2; exit 1; }

# PostgreSQL rewrites this file whenever a database is used, so it tells an untouched one apart.
fingerprint() { md5sum "$OLD/global/pg_control" | cut -d' ' -f1; }

check() {
  [ -f "$OLD/PG_VERSION" ] || exit 0
  [ "$(cat "$OLD/PG_VERSION")" = "16" ] || fail "The old database is PostgreSQL $(cat "$OLD/PG_VERSION"), not 16. Nothing was changed."
  [ -f "$MARK" ] || exit 10
  [ "${SBOM_MOVE_AGAIN:-}" != "1" ] || exit 10
  [ "$(cat "$MARK")" != "$(fingerprint)" ] || exit 0
  echo "    The old PostgreSQL 16 database was used after it was copied, so the two differ now." >&2
  echo "    Nothing was changed. Decide which one is right and start again with:" >&2
  echo "      SBOM_MOVE_AGAIN=1      copy the old database again (the present new one is set aside)" >&2
  echo "      SBOM_KEEP_DATABASE=1   go on with the new database" >&2
  exit 1
}

# Everything that must be the same, one line each, in a fixed order. A table's line holds its row
# count and the sum of a hash of every complete row, so one changed value changes the line.
contents() {
  psql -X -q -At -v ON_ERROR_STOP=1 -d sbom "$@" <<'SQL'
SET timezone = 'UTC'; SET datestyle = 'ISO, YMD'; SET intervalstyle = 'postgres';
SET bytea_output = 'hex'; SET extra_float_digits = 1; SET search_path = '';
SELECT 'encoding ' || pg_catalog.pg_encoding_to_char(encoding) FROM pg_catalog.pg_database WHERE datname = 'sbom';
SELECT format('SELECT %L || count(*) || '' rows '' || coalesce(sum(pg_catalog.hashtextextended(sbom_row::text, 0)::numeric), 0) FROM ONLY %I.%I AS sbom_row',
              'table ' || n.nspname || '.' || c.relname || ' ', n.nspname, c.relname)
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'm') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
ORDER BY (n.nspname || '.' || c.relname) COLLATE "C"
\gexec
SELECT 'sequence ' || schemaname || '.' || sequencename || ' ' || coalesce(last_value::text, '-')
FROM pg_catalog.pg_sequences ORDER BY (schemaname || '.' || sequencename) COLLATE "C";
SELECT 'column ' || c.oid::regclass || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || a.atthasdef
FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
ORDER BY (c.oid::regclass::text || '.' || a.attname) COLLATE "C";
SELECT 'index ' || i.indexrelid::regclass || ' ' || i.indisunique || ' ' || i.indisvalid
FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' ORDER BY (i.indexrelid::regclass::text) COLLATE "C";
SELECT 'constraint ' || conrelid::regclass || ' ' || conname || ' ' || contype::text || ' ' || convalidated
FROM pg_catalog.pg_constraint WHERE conrelid <> 0 AND contype <> 'n' AND connamespace::regnamespace::text !~ '^(pg_|information_schema)'
ORDER BY (conrelid::regclass::text || ' ' || conname) COLLATE "C";
SELECT 'trigger ' || tgrelid::regclass || ' ' || tgname FROM pg_catalog.pg_trigger WHERE NOT tgisinternal
ORDER BY (tgrelid::regclass::text || ' ' || tgname) COLLATE "C";
SELECT 'function ' || p.oid::regprocedure FROM pg_catalog.pg_proc p
WHERE p.pronamespace::regnamespace::text !~ '^(pg_|information_schema)'
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
ORDER BY (p.oid::regprocedure::text) COLLATE "C";
SELECT 'enum ' || enumtypid::regtype || ' ' || enumlabel FROM pg_catalog.pg_enum ORDER BY (enumtypid::regtype::text) COLLATE "C", enumsortorder;
SELECT 'extension ' || extname FROM pg_catalog.pg_extension ORDER BY extname COLLATE "C";
SQL
}

move() {
  [ -f "$OLD/PG_VERSION" ] || fail "There is no old database to copy."
  export PGPASSWORD="$POSTGRES_PASSWORD"
  old="-h $OLD_HOST -U sbom"

  # A copy that never got its mark is unfinished and worthless. One that did may hold newer
  # data (somebody went back to the old version by hand), so it is set aside, not deleted.
  if [ -f "$MARK" ]; then
    aside="$NEW/set-aside-$(date '+%Y%m%d-%H%M%S')"
    mkdir "$aside" && mv "$NEW/19" "$MARK" "$aside/"
    say "An earlier copy was set aside as $(basename "$aside")"
  elif [ -d "$NEW/19" ]; then
    rm -rf "$NEW/19"
  fi

  need=$(( $(du -sk "$OLD" | cut -f1) * 11 / 10 + 1572864 ))
  free=$(df -Pk "$NEW" | awk 'NR == 2 { print $4 }')
  [ "$free" -gt "$need" ] || fail "Not enough disk space: the copy needs $((need / 1048576 + 1)) GB, $((free / 1048576)) GB is free. Nothing was changed."

  rm -rf "$WORK"; mkdir -p "$WORK"
  say "Creating the new database (PostgreSQL ${PG_MAJOR:-19})"
  docker-ensure-initdb.sh postgres > "$WORK/init.log" 2>&1 || { cat "$WORK/init.log" >&2; fail "The new database could not be created."; }
  # Only for the copy: loading into tables made in the same transaction needs no write-ahead log.
  gosu postgres pg_ctl -D "$PGDATA" -w -t 120 -l /tmp/move-server.log \
    -o "-c listen_addresses='' -c wal_level=minimal -c max_wal_senders=0 -c max_wal_size=2GB -c maintenance_work_mem=256MB" start >/dev/null \
    || { cat /tmp/move-server.log >&2; fail "The new database did not start."; }
  trap 'gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || true' EXIT

  # Accounts somebody added next to the platform's own (a read-only one for reports).
  # shellcheck disable=SC2086
  pg_dumpall $old --roles-only | grep -vE '^(CREATE|ALTER) ROLE "?sbom"?[ ;]' > "$WORK/roles.sql"
  psql -X -q -v ON_ERROR_STOP=1 -U sbom -d postgres -f "$WORK/roles.sql" >/dev/null || fail "The database accounts could not be copied."

  say "Copying the data"
  began=$(date +%s)
  # Straight from one database into the other: no file in between, so no extra disk space.
  # One transaction, stopping at the first error: it is all there, or nothing is.
  # shellcheck disable=SC2086
  pg_dump $old -Fc -Z0 sbom | pg_restore -U sbom -d sbom --single-transaction --exit-on-error \
    || fail "The data could not be copied."
  psql -X -q -U sbom -d sbom -c 'ANALYZE' >/dev/null
  say "Copied in $(( $(date +%s) - began )) seconds"

  say "Comparing every row of the old and the new database"
  began=$(date +%s)
  # shellcheck disable=SC2086
  contents $old > "$WORK/old.txt" & reading=$!
  contents -U sbom > "$WORK/new.txt" || fail "The new database could not be read."
  wait "$reading" || fail "The old database could not be read."
  tables=$(grep -c '^table ' "$WORK/old.txt" || true)
  [ "$tables" -gt 0 ] || fail "The old database has no tables."
  if ! diff "$WORK/old.txt" "$WORK/new.txt" > "$WORK/diff.txt"; then
    head -n 20 "$WORK/diff.txt" >&2
    fail "The copy is not the same as the original (lines above: - old, + new)."
  fi
  rows=$(awk '/^table / { n += $3 } END { printf "%d", n }' "$WORK/old.txt")
  say "Identical: $tables tables, $rows rows, $(wc -l < "$WORK/old.txt") things compared, in $(( $(date +%s) - began )) seconds"

  gosu postgres pg_ctl -D "$PGDATA" -m fast -w -t 600 stop >/dev/null || fail "The new database did not stop cleanly."
  trap - EXIT
  sync
}

finish() {
  [ -f "$NEW/19/docker/PG_VERSION" ] || fail "There is no new database."
  # Clean shutdown on both sides, or the copy does not count.
  [ ! -f "$OLD/postmaster.pid" ] && [ ! -f "$NEW/19/docker/postmaster.pid" ] || fail "A database is still running."
  fingerprint > "$MARK.tmp" && sync && mv "$MARK.tmp" "$MARK" && sync
}

case "${1:-}" in
  check) check ;;
  move) move ;;
  finish) finish ;;
  keep) [ -f "$MARK" ] || fail "There is no new database to keep."; fingerprint > "$MARK" ;;
  *) echo "usage: move-database.sh check|move|finish|keep" >&2; exit 2 ;;
esac
