#!/usr/bin/env sh
#
# Deletes the old PostgreSQL 16 database that the upgrade to 0.15.0 left in place, to get its
# disk space back. After this there is no way back to a version before 0.15.0 except a backup.
#
#   sudo sh /opt/sbom-platform/remove-old-database.sh          # shows what it would delete
#   sudo sh /opt/sbom-platform/remove-old-database.sh --yes    # deletes it
#
# Refuses unless the new database was copied completely and the platform is running on it.

set -eu
cd "$(dirname "$0")"

stop() { printf '\033[31m%s\033[0m\n' "$1" >&2; exit 1; }

docker compose exec -T db sh -c '[ "$PG_MAJOR" -ge 19 ] && pg_isready -q -U sbom -d sbom' \
  || stop "The platform is not running on PostgreSQL 19. Nothing was deleted."
docker compose exec -T db sh -c '[ -f /old-postgres-16/PG_VERSION ]' || { echo "There is no old database left. Nothing to do."; exit 0; }
docker compose exec -T db sh -c '[ -f /var/lib/postgresql/moved-from-16 ]' || stop "The old database was never copied completely. Nothing was deleted."
projects="$(docker compose exec -T db psql -U sbom -d sbom -Atc 'SELECT count(*) FROM project')"
size="$(docker compose exec -T db sh -c 'du -sh /old-postgres-16' | cut -f1)"

echo "The platform runs on the new database, with $projects projects."
echo "Old PostgreSQL 16 database: $size"
if [ "${1:-}" != "--yes" ]; then
  echo "Nothing was deleted. To delete it: sudo sh $PWD/remove-old-database.sh --yes"
  exit 0
fi

container="$(docker compose ps -q db)"
volume="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/old-postgres-16"}}{{.Name}}{{end}}{{end}}' "$container")"
image="$(docker inspect --format '{{.Config.Image}}' "$container")"
[ -n "$volume" ] || stop "The old database's volume was not found. Nothing was deleted."
# Emptied, not removed: the running database container still holds the (now empty) volume.
docker run --rm -v "$volume:/old" --entrypoint sh "$image" -c 'find /old -mindepth 1 -delete'
fstrim "$(docker info --format '{{.DockerRootDir}}')" >/dev/null 2>&1 || true
echo "Deleted. $size are free again."
