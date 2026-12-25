#!/usr/bin/env sh
#
# The platform's database connection, from the command line: for when nobody can sign in.
#
#   sudo sh /opt/sbom-platform/database.sh status         # where the data is, and what is wrong
#   sudo sh /opt/sbom-platform/database.sh change         # another address, password, certificate or encryption
#   sudo sh /opt/sbom-platform/database.sh use-previous   # the other server is lost for good: go back
#                                                         # to the old database on this server
#
# Moving the data is done in the platform: Admin > System > Database.

set -eu

HOME_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$HOME_DIR/common.sh"
command="${1:-status}"
case "$command" in
  status|change|use-previous) ;;
  *) die "Usage: sudo sh $0 status | change | use-previous" ;;
esac
[ "$(id -u)" -eq 0 ] || die "Run as root."
[ -f "$HOME_DIR/.env" ] || die "$HOME_DIR/.env not found - is the platform installed there?"
cd "$HOME_DIR"

terminal="-T"
if [ -t 0 ]; then terminal=""; fi
rc=0
# shellcheck disable=SC2086
if [ -n "$(docker compose ps -q --status running api 2>/dev/null)" ]; then
  docker compose exec $terminal api node dist/db/database-cli.js "$command" || rc=$?
else
  docker compose run --rm --no-deps $terminal api node dist/db/database-cli.js "$command" || rc=$?
fi
[ "$command" != "status" ] || exit "$rc"
[ "$rc" -eq 0 ] || exit "$rc"

step "Restarting the platform"
docker compose up -d
docker compose restart api
wait_healthy "$HOME_DIR" || die "The platform did not answer: docker compose logs api"
ok "The platform is running."
