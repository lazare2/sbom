#!/bin/bash
# A throwaway machine to test the platform's database on another server (Admin > Database).
#
#   bash scripts/database-lab.sh up      # machine, platform from the image sbom-demo/api:dev, databases
#   bash scripts/database-lab.sh sh ...  # run a command on it (the platform is in /opt/sbom-platform)
#   bash scripts/database-lab.sh down    # delete the machine and everything on it
#
# One container with a Docker of its own, so the installation on this PC is out of reach. On it: the
# platform on port 3320, and PostgreSQL 16, 17 and 18 as db16.lab, db17.lab and db18.lab, with TLS
# certificates from a made-up CA (/lab/ca.crt), a database and user "sbom" that is no administrator,
# and the password in /lab/password. SBOM_LAB_WEB names the web image (default the newest release here).
set -euo pipefail
export MSYS_NO_PATHCONV=1
NAME=sbom-db-lab
cd "$(dirname "$0")/.."
in_lab() { docker exec -i "$NAME" "$@"; }

case "${1:-}" in
  down) docker rm -fv "$NAME" >/dev/null 2>&1 || true; exit 0 ;;
  sh) shift; in_lab sh -c "$*"; exit ;;
  up) ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac

WEB="${SBOM_LAB_WEB:-sbom-platform/web:0.16.0}"
docker rm -fv "$NAME" >/dev/null 2>&1 || true
docker run -d --privileged --name "$NAME" -p 127.0.0.1:3320:8080 docker:29-dind >/dev/null
until in_lab docker info >/dev/null 2>&1; do sleep 1; done
docker save sbom-demo/api:dev "$WEB" postgres:16-alpine postgres:17-alpine postgres:18-alpine postgres:19-alpine | in_lab docker load -q >/dev/null

in_lab mkdir -p /opt/sbom-platform /bundle /lab
tar cf - -C deploy . | in_lab tar xf - -C /bundle
in_lab sh -s "$WEB" <<'LAB'
set -eu
apk add -q openssl
# No systemd here; the scripts only tell it about timers.
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl
mkdir -p /etc/systemd/system
secret() { openssl rand -hex 24; }

cd /lab
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Example Lab CA" -keyout ca.key -out ca.crt 2>/dev/null
secret > password
for v in 16 17 18; do
  mkdir -p $v
  openssl req -newkey rsa:2048 -nodes -subj "/CN=db$v.lab" -keyout $v/server.key -out $v/server.csr 2>/dev/null
  printf 'subjectAltName=DNS:db%s.lab' $v > $v/ext
  openssl x509 -req -in $v/server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile $v/ext -out $v/server.crt 2>/dev/null
  chown -R 70:70 $v; chmod 600 $v/server.key
done

cd /opt/sbom-platform
. /bundle/linux/common.sh
printf 'SBOM_IMAGE_API=sbom-demo/api:dev\nSBOM_IMAGE_WEB=%s\nAPP_VERSION=lab\n' "$1" > /bundle/images.env
install_platform_files /bundle /opt/sbom-platform
cat images.env > .env
printf 'POSTGRES_PASSWORD=%s\nSESSION_SECRET=%s\nSECRETS_KEY=%s\nSBOM_PORT=8080\nPUBLIC_URL=http://localhost:3320\nBOOTSTRAP_ADMIN_EMAIL=admin@demo.local\nBOOTSTRAP_ADMIN_PASSWORD=Demo-Password-2026!\n' \
  "$(secret)" "$(secret)" "$(secret)" >> .env
docker compose up -d --quiet-pull >/dev/null 2>&1
for v in 16 17 18; do
  docker run -d --name db$v --network sbom-platform_default --network-alias db$v.lab -v /lab/$v:/tls:ro \
    -e POSTGRES_PASSWORD="$(secret)" postgres:$v-alpine -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key >/dev/null
done
for v in 16 17 18; do
  until docker exec db$v pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done
  docker exec db$v psql -q -U postgres -c "CREATE ROLE sbom LOGIN PASSWORD '$(cat /lab/password)'" -c "CREATE DATABASE sbom OWNER sbom ENCODING 'UTF8' TEMPLATE template0"
done
wait_healthy /opt/sbom-platform
LAB
echo "Ready: http://localhost:3320"
