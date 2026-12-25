#!/usr/bin/env sh
#
# Upgrades an installed SBOM Platform to the version in this bundle.
#
#   sudo sh ./linux/upgrade.sh          # from the unpacked NEW bundle
#   (update.sh runs it too, with a release from the registry instead of a bundle)
#
#   1. Checks the installation and that this bundle is a different version.
#   2. Stops the web and API containers (the database keeps running) and makes a backup,
#      which must read back before anything changes.
#   3. Loads the new images (from a registry they were downloaded before step 2), keeps the current files in .previous/, copies in the new ones.
#      .env is kept; keys new versions need are added to it, never replaced.
#   4. Starts the new version. The API applies its database migrations on start.
#      From a version before 0.15.0, start.sh first copies the database from PostgreSQL 16 to a
#      new PostgreSQL 19 one and compares every row. The old database is not changed.
#   5. If it does not become healthy, goes back on its own: previous files, database and SBOM
#      files restored from the backup of step 2, previous version started.
#
# Never deletes data. The backup stays under /var/backups/sbom-platform.

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
BUNDLE="$(cd "$HERE/.." && pwd)"
TARGET="${SBOM_HOME:-/opt/sbom-platform}"
. "$HERE/common.sh"
. "$HERE/registry.sh"

[ "$(id -u)" -eq 0 ] || die "Run as root: sudo sh $0"
[ -f "$TARGET/.env" ] || die "No installation in $TARGET. Use linux/install.sh for a first install."
[ -f "$BUNDLE/images.tar" ] || [ -f "$BUNDLE/registry.txt" ] || die "images.tar is missing. Run this from the unpacked NEW bundle."

old_version="$(env_value "$TARGET/.env" APP_VERSION)"
new_version="$(env_value "$BUNDLE/images.env" APP_VERSION)"
step "Upgrading ${old_version:-unknown} -> $new_version"
[ "$old_version" != "$new_version" ] || warn "The installed version is already $new_version; continuing re-installs it."

ensure_docker
cd "$TARGET"

# An earlier attempt was cut off (power, a restart) while it copied the database: its files are in
# place, but the platform rightly refuses to start on half a copy. The old database is whole, so
# the previous version is put back first, and the upgrade then begins again from the start.
half=0
if docker compose config --images 2>/dev/null | grep -q '^postgres:19'; then
  docker compose --profile move-database run -T --rm --no-deps db-move check >/dev/null 2>&1 || half=$?
fi
if [ "$half" -eq 10 ] && grep -q 'image: postgres:16' "$TARGET/.previous/docker-compose.yml" 2>/dev/null; then
  step "An earlier upgrade was cut off. Putting the previous version back before starting again"
  docker compose --profile move-database down
  docker volume rm "$(docker volume ls -q --filter label=com.docker.compose.volume=db19-data --filter label=com.docker.compose.project=sbom-platform | head -n 1)" >/dev/null 2>&1 || true
  ( cd "$TARGET/.previous" && for f in $(ls -A); do cp -p "$f" "$TARGET/$f"; done )
  docker compose up -d
  wait_healthy "$TARGET" || die "The previous version did not start: cd $TARGET && docker compose logs. Nothing was deleted; backups are in $(backup_dir)."
  old_version="$(env_value "$TARGET/.env" APP_VERSION)"
fi

# Hands deleted space back, so a virtual disk reuses it for the upgrade instead of growing.
fstrim "$(docker info --format '{{.DockerRootDir}}')" >/dev/null 2>&1 || true

# Downloaded while the old version still runs: a slow or broken connection costs no downtime.
if [ ! -f "$BUNDLE/images.tar" ]; then
  free="$(df -Pk "$(docker info --format '{{.DockerRootDir}}')" | awk 'NR == 2 { print $4 }')"
  [ "$free" -gt 4194304 ] || die "Less than 4 GB is free for Docker. Nothing was changed."
  step "Downloading what changed"
  pull_release_images "$BUNDLE/registry.txt" "$(registry_of "$TARGET/.env")"
fi

# --- 2. backup -------------------------------------------------------------
step "Stopping the web and API containers"
docker compose stop web api
sh "$BUNDLE/linux/backup.sh" --dir "$TARGET" --keep 30
backup="$(ls -1d "$(backup_dir)"/[0-9]*-[0-9]* | sort | tail -n 1)"

# The version that is running now decides: on PostgreSQL 16 its database is the current one,
# whatever an earlier attempt left in the new one.
from16=0
if docker compose config --images 2>/dev/null | grep -q '^postgres:16'; then from16=1; export SBOM_MOVE_AGAIN=1; fi

# --- 3. files --------------------------------------------------------------
if [ -f "$BUNDLE/images.tar" ]; then
  step "Loading the new images"
  docker load --input "$BUNDLE/images.tar" >/dev/null
fi
rm -rf "$TARGET/.previous"
install -d -m 0750 "$TARGET/.previous"
files="docker-compose.yml start.sh images.env images.txt README.md backup.sh restore.sh update.sh common.sh registry.sh move-database.sh remove-old-database.sh .env"
for f in $files; do
  [ -f "$TARGET/$f" ] && cp -p "$TARGET/$f" "$TARGET/.previous/$f"
done
install_platform_files "$BUNDLE" "$TARGET"

# --- 4. start --------------------------------------------------------------
step "Starting $new_version"
# start.sh waits two minutes for the API; migrations on a large database can take longer, so
# its verdict is not the one that decides a rollback - wait_healthy (up to ten minutes) is.
started=0
( SBOM_IMAGES_TAR="$BUNDLE/images.tar" sh ./start.sh ) || started=$?
[ "$started" -eq 0 ] || [ "$started" -eq 3 ] || warn "start.sh did not see the platform answer yet; waiting longer"
if [ "$started" -ne 3 ] && wait_healthy "$TARGET"; then
  install_units "$TARGET"
  systemctl enable sbom-platform.service sbom-platform-backup.timer >/dev/null 2>&1 || true
  echo ""
  ok "Upgraded to $new_version. Backup taken before the upgrade: $backup"
  note "Previous files are in $TARGET/.previous until the next upgrade."
  exit 0
fi

# --- 5. back to the previous version ------------------------------------------
warn "$new_version did not start. Going back to ${old_version:-the previous version}."
( docker compose logs --tail 120 api > "$backup/api-failed-upgrade.log" 2>&1 ) || true
docker compose --profile move-database down
project="$(docker compose config --format json 2>/dev/null | sed -n 's/.*"name": *"\([^"]*\)".*/\1/p' | head -n 1)"
project="${project:-sbom-platform}"
for f in $files; do
  [ -f "$TARGET/.previous/$f" ] && cp -p "$TARGET/.previous/$f" "$TARGET/$f"
done
docker compose up -d db
i=0; until docker compose exec -T db pg_isready -U sbom -d sbom >/dev/null 2>&1; do i=$((i + 1)); [ "$i" -gt 60 ] && die "The database did not come back. Backup: $backup"; sleep 2; done
if [ "$from16" -eq 1 ]; then
  # The new version never worked on this database, only on its copy: nothing to restore. The
  # copy goes, so that the next attempt starts from the data as it is then.
  docker volume rm "${project}_db19-data" >/dev/null 2>&1 || true
else
  docker compose cp "$backup/sbom.dump" db:/tmp/restore.dump >/dev/null
  docker compose exec -T db dropdb -U sbom --force sbom
  docker compose exec -T db createdb -U sbom -O sbom sbom
  docker compose exec -T db pg_restore -U sbom -d sbom /tmp/restore.dump
  docker compose exec -T db rm -f /tmp/restore.dump
fi
# After a failed copy the new version never started, so the SBOM files are untouched too.
if [ "$started" -ne 3 ]; then
  docker run --rm -v "${project}_sbom-blobs:/data" -v "$backup:/backup:ro" --entrypoint sh \
    "$(docker compose config --images | grep '^postgres' | head -n 1)" \
    -c "find /data -mindepth 1 -delete && tar xzf /backup/sbom-blobs.tar.gz -C /data"
fi
docker compose up -d
if wait_healthy "$TARGET"; then
  die "Rolled back: ${old_version:-the previous version} is running again with the data from before the upgrade. Log of the failed start: $backup/api-failed-upgrade.log"
fi
die "Rolled back, but the previous version did not become healthy either. Backup: $backup. Logs: cd $TARGET && docker compose logs api"
