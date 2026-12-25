#!/usr/bin/env sh
#
# Updates an installed SBOM Platform from the image registry. No bundle needed.
#
#   sudo /opt/sbom-platform/update.sh --check    # is there a newer version? changes nothing
#   sudo /opt/sbom-platform/update.sh            # to the newest release
#   sudo /opt/sbom-platform/update.sh 0.17.0     # to this release
#   sudo /opt/sbom-platform/update.sh --registry <host>/<path> [--registry-ca <file>] [--check]
#                                                # from now on from this registry; the file holds
#                                                # its CA, when this server does not know it
#
#   1. Downloads the release: a small package with the files a bundle has, except the images.
#   2. Runs that release's own upgrade.sh, the same as from a bundle. It downloads the images
#      while the platform still runs, makes a backup, starts the new version, and goes back by
#      itself if it does not start.
#
# Only what changed is downloaded. The images are named by their SHA-256 in the release, so
# what runs here is exactly what was built and tested.
#
# From https://ghcr.io, or from the registry in .env: SBOM_REGISTRY=<host>/<path>, best set with
# --registry, which tries the address first and keeps nothing when it does not work.
# A new PostgreSQL major version or Debian updates of the Windows Server machine still need the
# bundle; the release notes say so.

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
# Run from a release itself (an installation of 0.15.0 does not have this file yet), SBOM_HOME
# says where the platform is.
HOME_DIR="${SBOM_HOME:-$HERE}"
. "$HERE/common.sh"
. "$HERE/registry.sh"

# Asks before a CA file is trusted, and for a login when the registry wants one.
change_registry() {
  if [ -n "$ca" ]; then
    [ -r "$ca" ] || die "$ca cannot be read. Nothing was changed."
    command -v openssl >/dev/null 2>&1 || die "openssl is not installed, so the CA file cannot be checked. Nothing was changed."
    step "Certificates in $ca"
    registry_ca_show "$ca" || die "openssl cannot read this file, or a certificate in it has expired. Nothing was changed."
    [ -t 0 ] || die "Run this in a terminal: it asks before it trusts a CA. Nothing was changed."
    printf 'Compare the fingerprint with IT. Trust this CA for %s? Type yes: ' "${new_registry%%/*}"
    read -r answer; [ "$answer" = yes ] || die "Not trusted. Nothing was changed."
  fi
  step "Trying $new_registry"
  code=0; registry_set "$HOME_DIR" "$new_registry" "${wanted:-latest}" "$ca" || code=$?
  if [ "$code" -eq 12 ] && [ -t 0 ]; then
    step "Log in to ${new_registry%%/*} (Docker keeps this login unencrypted in a file only root can read)"
    code=0; registry_set "$HOME_DIR" "$new_registry" "${wanted:-latest}" "$ca" ask || code=$?
  fi
  [ "$code" -eq 0 ] || exit 1
}

# In a function, read whole before it runs: the upgrade replaces this file.
main() {
  check=0; wanted=""; new_registry=""; ca=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --check) check=1; shift ;;
      --registry) [ $# -ge 2 ] || { echo "--registry needs an address" >&2; exit 2; }; new_registry="$2"; shift 2 ;;
      --registry-ca) [ $# -ge 2 ] || { echo "--registry-ca needs a file" >&2; exit 2; }; ca="$2"; shift 2 ;;
      -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
      -*) echo "Unknown option: $1" >&2; exit 2 ;;
      *) wanted="${1#v}"; shift ;;
    esac
  done
  [ "$(id -u)" -eq 0 ] || die "Run as root: sudo sh $0"
  [ -f "$HOME_DIR/.env" ] || die "$HOME_DIR/.env not found - is the platform installed there?"
  if [ -n "$wanted" ] && ! is_version "$wanted"; then die "Not a version: $wanted (for example 0.17.0)"; fi

  if grep -q 'image: postgres:19' "$HOME_DIR/docker-compose.yml"; then :; else
    die "This installation still uses PostgreSQL 16. Upgrade once with a bundle of 0.15.0 or later: it moves the database."
  fi

  if [ -n "$ca" ] && [ -z "$new_registry" ]; then die "--registry-ca belongs to --registry. Nothing was changed."; fi
  if [ -n "$new_registry" ]; then change_registry; fi

  registry="$(registry_of "$HOME_DIR/.env")"
  installed="$(env_value "$HOME_DIR/.env" APP_VERSION)"
  release="$registry/release:${wanted:-latest}"
  step "Asking $registry for ${wanted:-the newest release}"
  pull_image "$release"
  version="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$release")"
  is_version "$version" || die "$release does not say which version it is. Nothing was changed."

  if [ "$version" = "$installed" ]; then ok "Version $installed is already installed. Nothing to do."; exit 0; fi
  if [ "$(printf '%s\n%s\n' "$version" "$installed" | sort -V | tail -n 1)" != "$version" ]; then
    die "Version $installed is installed and $version is older. An older version cannot read a newer database: go back by restoring a backup. Nothing was changed."
  fi
  ok "Version $version is available; $installed is installed."
  if [ "$check" -eq 1 ]; then exit 0; fi

  work="$(mktemp -d)"; box=""
  trap '[ -z "$box" ] || docker rm "$box" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
  # The release holds files only and is never started; "none" is a command it does not have.
  box="$(docker create --network none "$release" none)"
  docker cp "$box:/" "$work/release" >/dev/null
  docker rm "$box" >/dev/null; box=""
  [ -f "$work/release/linux/upgrade.sh" ] && [ -f "$work/release/registry.txt" ] || die "$release is not complete. Nothing was changed."

  SBOM_HOME="$HOME_DIR" sh "$work/release/linux/upgrade.sh"
}

main "$@"
