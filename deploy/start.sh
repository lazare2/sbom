#!/usr/bin/env sh
#
# Starts the SBOM Platform on an offline machine. Linux / macOS.
#
# Loads the bundled container images, generates per-deployment secrets on the
# first run, and brings the stack up. Safe to run repeatedly.
#
# Requires only Docker. No internet, no Node, no PostgreSQL install.
#
#   ./start.sh              # port 8080
#   SBOM_PORT=9000 ./start.sh
#
# POSIX sh on purpose: a minimal container host may not have bash.

set -eu

cd "$(dirname "$0")"

PORT="${SBOM_PORT:-8080}"

step() { printf '\033[36m==> %s\033[0m\n' "$1"; }
note() { printf '    \033[90m%s\033[0m\n' "$1"; }
fail() { printf '\033[31m%s\033[0m\n' "$1" >&2; }

# --- preflight -------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  fail "Docker is not installed, or docker is not on PATH."
  fail "Install Docker Engine or Docker Desktop and run this again."
  exit 1
fi

# Catches the common case of the CLI being present while the daemon is stopped,
# which would otherwise surface as a confusing error much later.
if ! docker info >/dev/null 2>&1; then
  fail "Docker is installed but the daemon is not running or is not reachable."
  fail "Try: sudo systemctl start docker   (or start Docker Desktop)"
  fail "If docker needs sudo on this machine, run: sudo ./start.sh"
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  fail "'docker compose' is unavailable. This needs Compose v2, not the old docker-compose."
  exit 1
fi

# --- 1. load the bundled images -------------------------------------------
# The archive is needed only when an image is missing. SBOM_IMAGES_TAR lets the Linux
# installer run this script in /opt/sbom-platform while the archive stays in the bundle.
ARCHIVE="${SBOM_IMAGES_TAR:-images.tar}"

needs_load=0
if [ -f images.txt ]; then
  while IFS= read -r image; do
    # Bundles up to 0.3.11 wrote this file with CRLF; a kept CR breaks every image name.
    image="$(printf '%s' "$image" | tr -d '\r')"
    [ -z "$image" ] && continue
    if ! docker image inspect "$image" >/dev/null 2>&1; then
      needs_load=1
      break
    fi
  done < images.txt
else
  needs_load=1
fi

if [ "$needs_load" -eq 1 ]; then
  if [ ! -f "$ARCHIVE" ]; then
    fail "$ARCHIVE is missing, and the images it carries are not loaded yet."
    fail "Copy the whole bundle directory across, not just the scripts."
    exit 1
  fi
  step "Loading container images (this takes a minute on first run)"
  docker load --input "$ARCHIVE"
  # Checked, not assumed: `docker load` can print an unpacking error for one image and still
  # exit 0, and starting without it would only fail later with a far less obvious message.
  if [ -f images.txt ]; then
    while IFS= read -r image; do
      image="$(printf '%s' "$image" | tr -d '\r')"
      [ -z "$image" ] && continue
      docker image inspect "$image" >/dev/null 2>&1 || { fail "Loading $ARCHIVE did not produce $image."; exit 1; }
    done < images.txt
  fi
else
  step "Images already loaded"
fi

# --- 2. generate per-deployment secrets on first run ----------------------
# /dev/urandom rather than $RANDOM: these are a session-signing key and a CI
# credential, and $RANDOM is a seeded PRNG that must never be used for either.
#
# Both take a CHARACTER count, not a byte count. Stripping `+/=` out of base64
# removes an unpredictable number of characters, and `cut` truncates silently
# rather than failing - so sizing from the input would quietly produce secrets
# shorter than intended, including admin passwords under the API's 12-character
# minimum. Over-generating and cutting to an exact length avoids that.
rand_b64() {
  head -c $(( $1 * 2 + 16 )) /dev/urandom | base64 | tr -d '+/=\n' | cut -c"1-$1"
}
# Sets KEY=VALUE in .env, replacing an existing line or appending one. awk rather than
# `sed -i`, whose flags differ between GNU and BSD.
set_env_key() {
  if grep -q "^$1=" .env; then
    awk -v k="$1" -v v="$2" 'index($0, k "=") == 1 { print k "=" v; next } { print }' .env > .env.tmp
    # Written back into the same file rather than moved over it, so .env keeps its 600 mode.
    cat .env.tmp > .env && rm -f .env.tmp
  else
    printf '%s=%s
' "$1" "$2" >> .env
  fi
}

rand_hex() {
  od -An -tx1 -N $(( ($1 + 1) / 2 )) /dev/urandom | tr -d ' \n' | cut -c"1-$1"
}

if [ ! -f .env ]; then
  step "First run - generating secrets for this deployment"

  SESSION_SECRET="$(rand_b64 64)"
  SECRETS_KEY="$(rand_b64 48)"
  INGEST_TOKEN="$(rand_hex 64)"
  # Comfortably over the 12-character minimum the API enforces.
  ADMIN_PASSWORD="$(rand_b64 20)"
  PG_PASSWORD="$(rand_b64 32)"

  # Generated here rather than shipped in the bundle, so copying the bundle to
  # two machines produces two independent deployments instead of two machines
  # sharing a session-signing key.
  cat > .env <<EOF
# Generated on first run by start.sh. Keep this file; losing SESSION_SECRET
# signs everyone out, and losing INGEST_TOKENS breaks every CI pipeline.
#
# This file is per-deployment. Do NOT copy it to another machine.

# Host port for the web UI.
SBOM_PORT=$PORT

# The address people will actually browse to. Change if this machine is
# reached by hostname or IP rather than localhost, e.g.
#   PUBLIC_URL=http://sbom.internal.example.com:8080
PUBLIC_URL=http://localhost:$PORT

SESSION_SECRET=$SESSION_SECRET

# Encrypts the JFrog Xray API token at rest. Only used if you connect Xray.
SECRETS_KEY=$SECRETS_KEY

# Bearer token for CI/CD: POST /api/v1/scans
INGEST_TOKENS=ci:$INGEST_TOKEN

# The first admin account, created on first startup only.
BOOTSTRAP_ADMIN_EMAIL=admin@sbom.local
BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PASSWORD

# Postgres password. Only reachable inside the compose network.
POSTGRES_PASSWORD=$PG_PASSWORD

# An application with no scan in this many days is flagged stale.
STALE_APP_THRESHOLD_DAYS=30
LOG_LEVEL=info
EOF

  cat > CREDENTIALS.txt <<EOF
SBOM Platform - generated $(date '+%Y-%m-%d %H:%M')

Web UI          http://localhost:$PORT
Sign in         admin@sbom.local
Password        $ADMIN_PASSWORD

CI ingest token $INGEST_TOKEN
                Send as: Authorization: Bearer <token>
                Endpoint: http://localhost:$PORT/api/v1/scans

Change the admin password after signing in (click your email, top right).
These values are also in .env. Delete this file once you have stored them.
EOF

  chmod 600 .env CREDENTIALS.txt 2>/dev/null || true
  note "Wrote .env and CREDENTIALS.txt"
else
  step "Using the existing .env"
  # Add keys introduced after this deployment was first started. The .env is written once
  # and then left alone -- it holds generated secrets nobody can recover -- so an upgraded
  # deployment would otherwise never gain a setting added since, and the symptom is a
  # feature that refuses to save with no obvious cause.
  # The compose file no longer falls back to the password "sbom" when this key is missing.
  # An installation that never had the key has been running on that fallback, so its database
  # was created with it: write it down rather than invent a new one the database never had.
  if ! grep -q '^POSTGRES_PASSWORD=' .env; then
    printf '
# Added by an upgrade: the password this database was created with.
POSTGRES_PASSWORD=sbom
' >> .env
    note "Recorded the existing database password in .env"
  fi
  if ! grep -q '^SECRETS_KEY=' .env; then
    printf '
# Encrypts the JFrog Xray API token at rest. Added by an upgrade.
SECRETS_KEY=%s
' "$(rand_b64 48)" >> .env
    note "Added SECRETS_KEY for the JFrog Xray connection"
  fi
fi

# --- 3. start --------------------------------------------------------------
# Image tags come from images.env, written by the bundle builder. Exported as
# environment variables rather than merged into .env: compose gives real
# environment variables precedence, so a bundle always starts the images it
# actually shipped even if an older .env on this machine names different tags.
if [ -f images.env ]; then
  while IFS='=' read -r key value; do
    value="$(printf '%s' "$value" | tr -d '\r')"   # older bundles: CRLF
    case "$key" in
      SBOM_IMAGE_*|APP_VERSION)
        export "$key=$value"
        # Also recorded in .env, so `docker compose logs`, `ps` and `down` typed in this folder
        # name the same images without anyone exporting anything first.
        set_env_key "$key" "$value"
        ;;
    esac
  done < images.env
fi

# --- 3b. the database of versions before 0.15.0 ------------------------------
# PostgreSQL 16 up to 0.14.1, 19 since. The old database is copied and compared, never changed.
# Exit code 3: the copy failed, and the old database is as it was.
mover() { docker compose --profile move-database "$@"; }
if [ "${SBOM_KEEP_DATABASE:-}" = "1" ]; then mover run -T --rm --no-deps db-move keep || exit 3; fi
rc=0; mover run -T --rm --no-deps db-move check || rc=$?
if [ "$rc" -eq 10 ]; then
  step "Moving the database from PostgreSQL 16 to 19"
  note "The old database stays as it is. Do not switch this machine off now."
  if ! docker image inspect postgres:16-alpine >/dev/null 2>&1 && ! docker pull -q postgres:16-alpine >/dev/null 2>&1; then
    fail "The image postgres:16-alpine is needed to read the old database and is not on this machine. Nothing was changed."
    exit 3
  fi
  docker compose stop web api db
  mover rm -sf db16 >/dev/null 2>&1 || true   # left over from an attempt that was cut off
  moved=0
  if mover up -d --wait db16 && mover run -T --rm --no-deps db-move move; then moved=1; fi
  mover stop db16 || moved=0
  mover rm -f db16 >/dev/null 2>&1 || true
  if [ "$moved" -ne 1 ] || ! mover run -T --rm --no-deps db-move finish; then
    fail "The database was not moved. The old one is unchanged: the previous version can be started again."
    exit 3
  fi
  note "Moved. The old database is kept until you run remove-old-database.sh"
elif [ "$rc" -ne 0 ]; then
  exit 3
fi

step "Starting the stack"
docker compose up -d

# --- 4. wait until it actually serves --------------------------------------
# "Containers created" is not "the application is usable": the API migrates and
# seeds the database on first boot, which takes a few seconds longer.
EFFECTIVE_PORT="$(grep '^SBOM_PORT=' .env | cut -d= -f2)"
[ -z "$EFFECTIVE_PORT" ] && EFFECTIVE_PORT="$PORT"

step "Waiting for the application to become ready"

# A minimal host may have neither curl nor wget, so fall back to asking Docker
# for the container's own health status rather than giving up on the check.
probe() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS -m 3 "http://localhost:$EFFECTIVE_PORT/health/ready" >/dev/null 2>&1
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 3 -O /dev/null "http://localhost:$EFFECTIVE_PORT/health/ready" 2>/dev/null
  else
    [ "$(docker compose ps --format '{{.Health}}' api 2>/dev/null)" = "healthy" ]
  fi
}

ready=0
i=0
while [ "$i" -lt 60 ]; do
  if probe; then
    ready=1
    break
  fi
  sleep 2
  i=$((i + 1))
done

echo ""
if [ "$ready" -eq 1 ]; then
  printf '\033[32mSBOM Platform is running.\033[0m\n\n'
  echo "  Open        http://localhost:$EFFECTIVE_PORT"
  [ -f CREDENTIALS.txt ] && echo "  Sign in     see CREDENTIALS.txt in this folder"
  echo ""
  note "Logs        docker compose logs -f"
  note "Stop        docker compose down          (data is kept)"
else
  printf '\033[33mThe stack started but did not answer on port %s within two minutes.\033[0m\n' "$EFFECTIVE_PORT"
  echo "Check the logs:  docker compose logs --tail=80"
  exit 1
fi
