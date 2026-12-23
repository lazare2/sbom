#!/usr/bin/env bash
#
# Collects the Debian updates for Windows Server installations that already run, as one small
# package repository. Run by scripts/build-offline-bundle.ps1 in a privileged container on the
# build machine; the servers install from it without any network (deploy/linux/update-debian.sh).
#
#   updates.sh <out dir> <shipped disk.vhdx>...
#
# Each disk ever shipped is asked, with Debian's own signed package lists, what it is missing
# today. The answers together serve every installation, whichever disk it began with.

set -euo pipefail

OUT="$1"; shift
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends qemu-utils fdisk dpkg-dev >/dev/null

rm -rf "$OUT"; mkdir -p "$OUT"
ROOT=/mnt/root; mkdir -p "$ROOT"
RAW=/tmp/updates-work.raw   # inside the container: a loop device on a shared Windows folder misreads
cleanup() {
  for m in dev/pts dev proc sys; do umount "$ROOT/$m" 2>/dev/null || true; done
  umount "$ROOT" 2>/dev/null || true
  rm -f "$RAW"
}
trap cleanup EXIT

for disk in "$@"; do
  echo "Asking $(basename "$disk")"
  qemu-img convert -O raw "$disk" "$RAW"     # a copy: the shipped disk is never changed
  start="$(sfdisk -d "$RAW" | awk -F'[=,]' '/^[^ ]*1 :/ { gsub(/ /, "", $2); print $2 }')"
  [ -n "$start" ] || { echo "could not find partition 1 in $disk" >&2; exit 1; }
  mount -o loop,offset=$((start * 512)) "$RAW" "$ROOT"
  mount --bind /dev "$ROOT/dev"; mount --bind /dev/pts "$ROOT/dev/pts"
  mount -t proc proc "$ROOT/proc"; mount -t sysfs sys "$ROOT/sys"
  rm -f "$ROOT/etc/resolv.conf"; cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
  chroot "$ROOT" apt-get update -qq
  # The same command the server runs, so the two can only agree.
  chroot "$ROOT" /usr/bin/env DEBIAN_FRONTEND=noninteractive \
    apt-get dist-upgrade -y -qq --no-remove --download-only >/dev/null
  cp -n "$ROOT"/var/cache/apt/archives/*.deb "$OUT"/ 2>/dev/null || true
  echo "  $(ls "$OUT" | grep -c '\.deb$' || true) packages so far"
  cleanup
done

cd "$OUT"
ls ./*.deb >/dev/null 2>&1 || { echo "no updates were found" >&2; exit 1; }
dpkg-scanpackages -m . 2>/dev/null > Packages
date -u '+%Y-%m-%d' > DATE
sha256sum -- *.deb Packages DATE > SHA256SUMS
echo "$(ls | grep -c '\.deb$') packages, $(du -sh . | cut -f1)"
