#!/bin/bash
# Starts (or recreates) the demo API container: http://127.0.0.1:3310, on the demo database.
#
#   bash scripts/demo-api.sh           use the image as it is
#   bash scripts/demo-api.sh --build   build the image from this checkout first
#
# The demo is separate from the installation on port 8088: its own database (container
# sbom-envdev-db, 127.0.0.1:5434), its own scanner databases. See docs/development.md.
# Needs var/demo-api.env with SESSION_SECRET and SECRETS_KEY (git-ignored).
set -euo pipefail

# `pwd -W` gives a C:/... path in Git Bash, which is what Docker on Windows needs.
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
cd "$root"

if [ ! -f var/demo-api.env ]; then
  echo "var/demo-api.env is missing. It needs SESSION_SECRET and SECRETS_KEY; see docs/development.md." >&2
  exit 1
fi

if [ "${1:-}" = "--build" ]; then
  docker build -q -f packages/api/Dockerfile -t sbom-demo/api:dev .
fi

docker rm -f sbom-demo-api >/dev/null 2>&1 || true

args=(
  -d --name sbom-demo-api --restart unless-stopped
  -p 127.0.0.1:3310:3000
  --env-file "$root/var/demo-api.env"
  -e NODE_ENV=production -e API_PORT=3000 -e API_HOST=0.0.0.0
  -e DATABASE_URL=postgres://sbom:sbom@host.docker.internal:5434/sbom
  -e PUBLIC_URL=http://localhost:5190
  -e BLOB_STORE_DRIVER=fs -e BLOB_STORE_FS_ROOT=/data/sboms
  -e GRYPE_DB_CACHE_DIR=/data/grype-db -e GRYPE_DB_UPDATE_URL=https://grype.anchore.io/databases
  -e TRIVY_CACHE_DIR=/data/trivy-db -e TRIVY_DB_REPOSITORY=mirror.gcr.io/aquasec/trivy-db:2
  -e OSV_DB_DIR=/data/osv-db
  -v "$root/packages/api/var/sboms:/data/sboms"
  -v sbom-demo_grype-db:/data/grype-db
  -v sbom-demo_trivy-db:/data/trivy-db
  -v sbom-demo_osv-db:/data/osv-db
)
MSYS_NO_PATHCONV=1 docker run "${args[@]}" sbom-demo/api:dev
