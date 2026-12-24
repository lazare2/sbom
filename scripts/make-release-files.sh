#!/usr/bin/env sh
#
# Writes the files of a release for the registry: what the offline bundle has, except the images
# themselves. Run by .github/workflows/images.yml; deploy/linux/update.sh reads the result.
#
#   make-release-files.sh <version> <api digest> <web digest> <postgres digest> <out folder>

set -eu
version="$1"; api="$2"; web="$3"; postgres="$4"; out="$5"
root="$(cd "$(dirname "$0")/.." && pwd)"
for d in "$api" "$web" "$postgres"; do
  case "$d" in sha256:????????????????????????????????????????????????????????????????) ;; *) echo "Not a digest: $d" >&2; exit 1 ;; esac
done
pg_image="$(sed -n 's/^    image: \(postgres:19[^ ]*\)$/\1/p' "$root/deploy/docker-compose.yml" | head -n 1)"
[ -n "$pg_image" ] || { echo "The PostgreSQL image was not found in deploy/docker-compose.yml" >&2; exit 1; }

mkdir -p "$out/linux" "$out/ca"
# CR taken out: a Windows checkout may hold CRLF, and sh reads the CR into every line.
copy() { tr -d '\r' < "$root/deploy/$1" > "$out/$1"; }
for f in docker-compose.yml start.sh move-database.sh remove-old-database.sh README.md ca/README.md; do copy "$f"; done
for f in "$root"/deploy/linux/*; do [ -f "$f" ] && copy "linux/$(basename "$f")"; done

# The same names as in the bundle, so both ways lead to the same installation.
printf 'SBOM_IMAGE_API=sbom-platform/api:%s\nSBOM_IMAGE_WEB=sbom-platform/web:%s\nAPP_VERSION=%s\n' "$version" "$version" "$version" > "$out/images.env"
printf '%s\nsbom-platform/api:%s\nsbom-platform/web:%s\n' "$pg_image" "$version" "$version" > "$out/images.txt"
# The name used here, and what to download for it: relative to the registry's address.
printf '%s postgres@%s\nsbom-platform/api:%s api@%s\nsbom-platform/web:%s web@%s\n' \
  "$pg_image" "$postgres" "$version" "$api" "$version" "$web" > "$out/registry.txt"
printf 'FROM scratch\nCOPY . /\nLABEL org.opencontainers.image.version="%s" org.opencontainers.image.source="https://github.com/lazare2/sbom"\n' "$version" > "$out.Dockerfile"
