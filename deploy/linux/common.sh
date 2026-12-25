# Shared by install.sh, upgrade.sh and uninstall.sh. Sourced, not run.
# shellcheck shell=sh

step() { printf '\033[36m==> %s\033[0m\n' "$1"; }
note() { printf '    \033[90m%s\033[0m\n' "$1"; }
ok()   { printf '\033[32m%s\033[0m\n' "$1"; }
warn() { printf '\033[33m%s\033[0m\n' "$1" >&2; }
die()  { printf '\033[31m%s\033[0m\n' "$1" >&2; exit 1; }

# The value of KEY in an env file, without a trailing CR.
env_value() { grep "^$2=" "$1" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r'; }

backup_dir() { printf '%s' "${SBOM_BACKUP_DIR:-/var/backups/sbom-platform}"; }

# --- registry --------------------------------------------------------------
# Where update.sh downloads from: SBOM_REGISTRY in .env (an internal copy), or the public one.
registry_of() { r="$(env_value "$1" SBOM_REGISTRY)"; r="${r%/}"; printf '%s' "${r:-ghcr.io/lazare2/sbom}"; }

is_version() { printf '%s' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; }

# pull_image is in registry.sh, with the messages for a download that fails.

# Downloads the images a release names in registry.txt, and gives them the names they have in a
# bundle. Changes nothing that runs.
pull_release_images() {
  while read -r name remote; do
    [ -n "$name" ] || continue
    note "$name"
    pull_image "$2/$remote" </dev/null
    docker tag "$2/$remote" "$name" || die "Could not name $name. Nothing was changed."
  done < "$1"
}

# --- docker ----------------------------------------------------------------
# Uses an existing Docker Engine with Compose v2. Otherwise installs the static Docker
# Engine and Compose plugin that ship in linux/docker/, so no package repository is needed.
ensure_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    if ! docker info >/dev/null 2>&1; then
      systemctl start docker 2>/dev/null || true
      docker info >/dev/null 2>&1 || die "Docker is installed but not running: systemctl start docker"
    fi
    step "Using the Docker Engine already on this server ($(docker version --format '{{.Server.Version}}' 2>/dev/null))"
    systemctl enable docker >/dev/null 2>&1 || true
    return
  fi
  if command -v docker >/dev/null 2>&1; then
    die "Docker is installed without Compose v2 ('docker compose'). Install the compose plugin, or remove Docker and run this again to use the bundled one."
  fi

  local_dir="$HERE/docker"
  tgz="$(ls "$local_dir"/docker-*.tgz 2>/dev/null | head -n 1)"
  [ -n "$tgz" ] || die "Docker is not installed and the bundle carries no Docker Engine ($local_dir)."
  # Docker needs a firewall tool for container networking: iptables (Ubuntu, RHEL) or, with
  # the nftables backend, nft (Debian 12's default). Both are operating-system packages, on the
  # server's own installation media; the bundle cannot stand in for them.
  firewall=""
  if command -v iptables >/dev/null 2>&1; then
    firewall="iptables"
  elif command -v nft >/dev/null 2>&1; then
    firewall="nftables"
  else
    die "Neither iptables nor nft is installed, and Docker needs one of them for container networking.
Install the 'nftables' or 'iptables' package from this server's operating-system media, then run this again."
  fi

  step "Installing the bundled Docker Engine ($(basename "$tgz" .tgz), firewall: $firewall)"
  if [ "$firewall" = "nftables" ]; then
    install -d -m 0755 /etc/docker
    if [ ! -f /etc/docker/daemon.json ]; then
      printf '{\n  "firewall-backend": "nftables"\n}\n' > /etc/docker/daemon.json
    elif ! grep -q '"firewall-backend"' /etc/docker/daemon.json; then
      # The rest of an existing file is kept; only this key is added.
      sed -i '0,/{/s//{\n  "firewall-backend": "nftables",/' /etc/docker/daemon.json
    fi
    # With the nftables backend Docker does not switch on IP forwarding itself (with iptables
    # it does), and without it the daemon refuses to start: "IPv4 forwarding is disabled".
    printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/90-sbom-platform-docker.conf
    sysctl -q -w net.ipv4.ip_forward=1
  fi
  ( cd "$local_dir" && sha256sum -c SHA256SUMS >/dev/null ) || die "The bundled Docker files do not match SHA256SUMS: the bundle is damaged."
  tmp="$(mktemp -d)"
  tar xzf "$tgz" -C "$tmp"
  install -m 0755 "$tmp"/docker/* /usr/local/bin/
  rm -rf "$tmp"
  install -d -m 0755 /usr/local/lib/docker/cli-plugins
  install -m 0755 "$local_dir/docker-compose-linux-x86_64" /usr/local/lib/docker/cli-plugins/docker-compose
  install -m 0644 "$local_dir/containerd.service" "$local_dir/docker.service" "$local_dir/docker.socket" /etc/systemd/system/
  getent group docker >/dev/null 2>&1 || groupadd --system docker
  systemctl daemon-reload
  systemctl enable --now containerd.service docker.socket docker.service >/dev/null
  i=0
  until docker info >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -gt 30 ] && die "The Docker Engine did not start: journalctl -u docker"
    sleep 1
  done
  note "Docker $(docker version --format '{{.Server.Version}}') and Compose $(docker compose version --short) installed"
}

# --- files -----------------------------------------------------------------
# Copies the platform from a bundle into the target. Never touches .env, CREDENTIALS.txt or
# certificates someone put into ca/, and never copies images.tar (it is loaded from the bundle).
install_platform_files() {
  src="$1"; dst="$2"
  install -d -m 0750 "$dst" "$dst/ca"
  for f in docker-compose.yml start.sh move-database.sh remove-old-database.sh images.env images.txt README.md; do
    [ -f "$src/$f" ] && install -m 0644 "$src/$f" "$dst/$f"
  done
  chmod 0755 "$dst/start.sh" "$dst/remove-old-database.sh"
  [ -f "$src/ca/README.md" ] && install -m 0644 "$src/ca/README.md" "$dst/ca/README.md"
  install -m 0755 "$src/linux/backup.sh" "$dst/backup.sh"
  install -m 0755 "$src/linux/restore.sh" "$dst/restore.sh"
  install -m 0755 "$src/linux/update.sh" "$dst/update.sh"
  install -m 0755 "$src/linux/database.sh" "$dst/database.sh"
  install -m 0644 "$src/linux/common.sh" "$dst/common.sh"
  install -m 0644 "$src/linux/registry.sh" "$dst/registry.sh"
  # An override written by an administrator (extra ports, a reverse proxy) is theirs: kept.
  return 0
}

install_units() {
  dst="$1"
  for u in sbom-platform.service sbom-platform-backup.service sbom-platform-backup.timer; do
    sed "s#@SBOM_HOME@#$dst#g" "$HERE/$u" > "/etc/systemd/system/$u"
    chmod 0644 "/etc/systemd/system/$u"
  done
  systemctl daemon-reload
}

# --- database --------------------------------------------------------------
# The database is the one in the db container, or one on another server (Admin > Database). The
# tools of the db container reach both. Run these in the installation's folder.

# Finds out which one is in use. Sets DB_REMOTE to 1 or 0, and the PG* variables for db_run.
db_find() {
  DB_REMOTE=0; DB_ID=""
  unset PGHOST PGPORT PGSSLMODE PGSSLROOTCERT PGCHANNELBINDING PGPASSWORD || true
  PGUSER=sbom; PGDATABASE=sbom
  # An image from before this existed has no such file: the database is here.
  found="$(docker compose run --rm --no-deps -T api sh -c \
    'if [ -s /data/platform/database.json ]; then exec node dist/db/database-cli.js env; fi' </dev/null)" \
    || die "The database connection could not be read: sudo sh $(pwd)/database.sh status"
  if [ -n "$found" ]; then
    printf '%s\n' "$found" | tail -n 1 | grep -q '^END=' || die "The database connection arrived incomplete. Nothing was changed. Try again."
    DB_REMOTE=1
    db_value() { printf '%s\n' "$found" | sed -n "s/^$1=//p" | tr -d '\r' | base64 -d; }
    PGHOST="$(db_value PGHOST)"; PGPORT="$(db_value PGPORT)"; PGDATABASE="$(db_value PGDATABASE)"
    PGUSER="$(db_value PGUSER)"; PGPASSWORD="$(db_value PGPASSWORD)"; DB_ID="$(db_value DATABASE_ID)"
    PGSSLMODE="$(db_value PGSSLMODE)"; PGCHANNELBINDING="$(db_value PGCHANNELBINDING)"; PGSSLROOTCERT=/tmp/sbom-db-ca.pem
    [ -n "$PGSSLMODE" ] && [ -n "$PGCHANNELBINDING" ] || die "The database connection arrived incomplete. Nothing was changed. Try again."
    # With "require" a file that is there is used to check the certificate, which only "verify-..." is meant to do.
    case "$PGSSLMODE" in
      verify-*) db_value CA | docker compose exec -T db sh -c "cat > $PGSSLROOTCERT" ;;
      *) PGSSLROOTCERT=/tmp/sbom-db-no-ca.pem ;;
    esac
    export PGHOST PGPORT PGPASSWORD PGSSLMODE PGSSLROOTCERT PGCHANNELBINDING
  fi
  export PGUSER PGDATABASE
}

# Runs a PostgreSQL tool in the db container, on the database in use. The password goes through the
# environment, never through a command line that other users of the machine can read.
db_run() {
  if [ "$DB_REMOTE" -eq 1 ]; then
    docker compose exec -T -e PGHOST -e PGPORT -e PGUSER -e PGDATABASE -e PGPASSWORD -e PGSSLMODE -e PGSSLROOTCERT -e PGCHANNELBINDING db "$@"
  else
    docker compose exec -T -e PGUSER -e PGDATABASE db "$@"
  fi
}

# Replaces everything in the database in use with a dump. On another server the platform may not
# create a database, so there it empties the one it has, and all of it is one transaction.
db_restore() {
  docker compose cp "$1" db:/tmp/restore.dump >/dev/null 2>&1 || die "The backup could not be read: $1"
  if [ "$DB_REMOTE" -eq 0 ]; then
    db_run dropdb --if-exists --force --maintenance-db=postgres sbom
    db_run createdb --maintenance-db=postgres -O sbom sbom
    db_run pg_restore -d sbom --no-owner --role=sbom /tmp/restore.dump
  else
    db_run sh -s -- "$DB_ID" <<'RESTORE'
set -eu
set -o pipefail
cd /tmp
trap 'rm -f restore.list restore.sql' EXIT
# The extensions belong to the database's administrators, and are there already.
pg_restore -l restore.dump | grep -vE ' (EXTENSION|COMMENT) - ' > restore.list
{
  cat <<'SQL'
SET client_min_messages = warning;
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT c.oid::regclass AS name, c.relkind AS kind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname IN ('public', 'drizzle') AND c.relkind IN ('r', 'p', 'v', 'm')
             AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('DROP %s IF EXISTS %s CASCADE', CASE r.kind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, r.name);
  END LOOP;
  FOR r IN SELECT t.oid::regtype AS name FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
           WHERE n.nspname IN ('public', 'drizzle') AND t.typtype IN ('e', 'd')
             AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('DROP TYPE IF EXISTS %s CASCADE', r.name);
  END LOOP;
END $$;
DROP SCHEMA IF EXISTS drizzle CASCADE;
SQL
  # A setting that only newer servers know stands among the first lines.
  pg_restore --no-owner --no-privileges -L restore.list -f - restore.dump | sed '1,60{/^SET transaction_timeout/d;}'
  # The dump may be older than the move, or from another installation: this is still the platform's database.
  printf "INSERT INTO public.setting (key, value) VALUES ('platform.database_id', to_jsonb('%s'::text)) ON CONFLICT (key) DO UPDATE SET value = excluded.value;\n" "$1"
} > restore.sql
psql -X -q -v ON_ERROR_STOP=1 --single-transaction -f restore.sql >/dev/null
RESTORE
  fi
  docker compose exec -T db rm -f /tmp/restore.dump
}

# Waits until the platform answers, and has its database (or the API container is healthy).
wait_healthy() {
  dir="$1"; port="$(env_value "$dir/.env" SBOM_PORT)"; [ -n "$port" ] || port=8080
  # Ten minutes by the clock: a request to a platform that is down can itself take seconds.
  until_time=$(($(date +%s) + 600))
  while [ "$(date +%s)" -lt "$until_time" ]; do
    if command -v curl >/dev/null 2>&1; then
      curl -fsS -m 3 "http://127.0.0.1:$port/health/ready" >/dev/null 2>&1 && return 0
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 3 -O /dev/null "http://127.0.0.1:$port/health/ready" 2>/dev/null && return 0
    else
      [ "$(cd "$dir" && docker compose ps --format '{{.Health}}' api 2>/dev/null)" = "healthy" ] && return 0
    fi
    sleep 3
  done
  return 1
}
