#!/usr/bin/env sh
#
# Installs the Debian updates of this bundle in the SBOM Platform virtual machine, offline.
# Run by update-debian.ps1 on the Windows Server, which first makes a copy of the system disk
# and restarts the machine afterwards; never by hand.
#
#   update-debian.sh <folder with the packages>
#
# Updates only what is installed, and what that needs. Settings files changed on this machine
# are kept. The platform and its data live on the other disk and are not touched.

set -eu

FROM="$(cd "$1" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
. /etc/os-release
[ "${ID:-}" = "debian" ] && [ "${VERSION_ID:-}" = "13" ] || { echo "This is ${PRETTY_NAME:-not Debian}; the updates are for Debian 13." >&2; exit 1; }
[ -d /srv/sbom/platform ] || { echo "This is not the SBOM Platform virtual machine." >&2; exit 1; }
( cd "$FROM" && sha256sum -c --quiet SHA256SUMS ) || { echo "The packages do not match SHA256SUMS: the bundle is damaged." >&2; exit 1; }

free="$(df -Pk / | awk 'NR == 2 { print $4 }')"
[ "$free" -gt 2097152 ] || { echo "Less than 2 GB is free on the system disk." >&2; exit 1; }

# Only this folder as a source, and apt's own records left alone.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/lists/partial" "$work/cache/archives/partial"
chmod 0755 "$work"
# The packages were checked against Debian's signatures when the bundle was built, and against
# SHA256SUMS just now.
echo "deb [trusted=yes] file:$FROM ./" > "$work/sources.list"
apt() {
  apt-get -o Dir::Etc::sourcelist="$work/sources.list" -o Dir::Etc::sourceparts=- \
    -o Dir::State::lists="$work/lists" -o Dir::Cache="$work/cache" -o APT::Sandbox::User=root "$@"
}
export DEBIAN_FRONTEND=noninteractive

dpkg --configure -a
apt update -qq
count="$(apt dist-upgrade -s --no-remove | grep -c '^Inst ' || true)"
if [ "$count" -eq 0 ]; then echo "Debian is already up to date ($(cat "$FROM/DATE"))."; exit 0; fi
echo "Installing $count packages (Debian updates of $(cat "$FROM/DATE"))"
apt dist-upgrade -y -qq --no-remove \
  -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold > /var/log/sbom-debian-update.log 2>&1 \
  || { tail -n 30 /var/log/sbom-debian-update.log >&2; echo "The updates failed." >&2; exit 1; }
[ -z "$(dpkg --audit)" ] || { dpkg --audit >&2; exit 1; }
[ "$(apt dist-upgrade -s --no-remove | grep -c '^Inst ' || true)" -eq 0 ] || { echo "Some packages are still waiting." >&2; exit 1; }
sync
echo "Installed. Debian $(cat /etc/debian_version), $(ls /boot/vmlinuz-* | sort -V | tail -n 1 | sed 's#.*/vmlinuz-##') is used after the restart."
