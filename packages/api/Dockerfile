# Build context is the repo root, so the workspace packages resolve.

# The scanners (Grype, Trivy, osv-scanner, gitleaks) are built here from their release source,
# with a newer Go and newer Go libraries than their own releases used: their releases carried
# critical and high advisories in Go's standard library (fixed in Go 1.27.5, 8 December 2026) and
# in libraries (golang.org/x/net, x/crypto, klauspost/compress), and a scanner shipped with them is
# itself flagged by the scanners. Each is the release tag's source, checked against the tag's
# commit, built the way the project's own release build does (same version stamp, same build
# tags), statically, with paths trimmed; `go get` raises only the named libraries, to a version
# with the fix. GOTOOLCHAIN=local keeps the build on this Go rather than one go.mod asks for.
#
# Pinned so the binaries, and therefore the findings, are reproducible: results shift between
# releases, and Grype's database schema is tied to its version (0.124.0 reads schema 6). The
# vulnerability DATABASES are not included: they are large and rebuilt daily, so they live on a
# volume and are fetched at runtime.
#
# Upgrading a scanner is an edit of its tag and commit here (gitleaks: also
# GITLEAKS_PINNED_VERSION in packages/shared/src/schemas/secrets.ts; also scripts/install-*.mjs
# for development); upgrading Go, of the FROM line. When a scanner's own release already has a
# library at or past the version named, drop that `go get`.
FROM golang:1.27.5-alpine AS gobuild
RUN apk add --no-cache git
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
# Module downloads are retried (below): four builds fetch at once, and one dropped connection to
# the Go module proxy must not fail a release build.

FROM gobuild AS grype
RUN set -eu; \
    git clone -q --depth 1 --branch v0.124.0 https://github.com/anchore/grype /src; \
    test "$(git -C /src rev-parse HEAD)" = f28c64817b91de352e6ecc6e90303b644c627b70; \
    cd /src; \
    for i in 1 2 3 4 5; do go get golang.org/x/net@v0.64.0 && go mod download && break; [ $i -lt 5 ] || exit 1; sleep 15; done; \
    go build -ldflags "-s -w -X main.version=0.124.0" -o /grype ./cmd/grype; \
    rm -rf /src /root/.cache /go/pkg

FROM gobuild AS trivy
RUN set -eu; \
    git clone -q --depth 1 --branch v0.77.0 https://github.com/aquasecurity/trivy /src; \
    test "$(git -C /src rev-parse HEAD)" = 4443afacf0ed5869ea54462418ba06d9aaecdc0d; \
    cd /src; \
    for i in 1 2 3 4 5; do go get golang.org/x/net@v0.64.0 && go mod download && break; [ $i -lt 5 ] || exit 1; sleep 15; done; \
    go build -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0" -o /trivy ./cmd/trivy; \
    rm -rf /src /root/.cache /go/pkg

FROM gobuild AS osv
RUN set -eu; \
    git clone -q --depth 1 --branch v2.8.1 https://github.com/google/osv-scanner /src; \
    test "$(git -C /src rev-parse HEAD)" = 1ee9155198d8701459969e99cf07c9520a7f2111; \
    cd /src; \
    for i in 1 2 3 4 5; do go mod download && break; [ $i -lt 5 ] || exit 1; sleep 15; done; \
    go build -ldflags "-s -w -X github.com/google/osv-scanner/v2/internal/version.OSVVersion=2.8.1" -o /osv-scanner ./cmd/osv-scanner; \
    rm -rf /src /root/.cache /go/pkg

FROM gobuild AS gitleaks
RUN set -eu; \
    git clone -q --depth 1 --branch v8.30.1 https://github.com/gitleaks/gitleaks /src; \
    test "$(git -C /src rev-parse HEAD)" = 83d9cd684c87d95d656c1458ef04895a7f1cbd8e; \
    cd /src; \
    for i in 1 2 3 4 5; do go get golang.org/x/crypto@v0.55.0 github.com/klauspost/compress@v1.20.2 && go mod download && break; [ $i -lt 5 ] || exit 1; sleep 15; done; \
    go build -tags gore2regex -ldflags "-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" -o /gitleaks .; \
    rm -rf /src /root/.cache /go/pkg

FROM node:26-alpine AS base
WORKDIR /app
# argon2 is a native module and needs a toolchain to compile.
RUN apk add --no-cache python3 make g++

FROM base AS deps
COPY package.json package-lock.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/api/package.json ./packages/api/
COPY packages/web/package.json ./packages/web/
RUN npm ci --workspace=@sbom/shared --workspace=@sbom/api --include-workspace-root

# Only what the running API needs: no build or test tools in the shipped image.
FROM base AS proddeps
COPY package.json package-lock.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/api/package.json ./packages/api/
COPY packages/web/package.json ./packages/web/
RUN npm ci --omit=dev --workspace=@sbom/shared --workspace=@sbom/api --include-workspace-root

FROM deps AS build
COPY tsconfig.base.json ./
COPY packages/shared ./packages/shared
COPY packages/api ./packages/api
RUN npm run build --workspace=@sbom/shared \
 && npm run build --workspace=@sbom/api

# From the plain Node image, not from `base`: the build toolchain (300 MB) never enters the
# image servers download.
#
# The order is what makes an update small. A server that already has a layer does not download it
# again, but only while every layer below it is the same too. So: what changes least comes first
# (scanners), what changes with every release comes last (our own code). Keep it that way, and
# build releases with fixed timestamps (.github/workflows/images.yml), or equal files still make
# a different layer.
FROM node:26-alpine AS runtime
WORKDIR /app

# The scanners. On PATH, so binary resolution finds them without configuration. Their
# findings are merged; see packages/api/src/services/scanner/merge.ts.
COPY --from=trivy /trivy /usr/local/bin/trivy
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY --from=gitleaks /gitleaks /usr/local/bin/gitleaks

# npm goes: the running API never installs anything, and npm's own bundled packages were most of
# the image's findings.
# Alpine's package fixes are taken at build time: this image is the release, nothing is
# patched in a running container. git is for secret scanning: gitleaks reads a repository's
# history through it (a temporary download, deleted after each scan). The log goes because it
# holds the time of the build.
RUN apk upgrade --no-cache \
 && apk add --no-cache git \
 && rm -rf /var/log/apk.log /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

ENV NODE_ENV=production
# Node's fetch ignores HTTP_PROXY/HTTPS_PROXY/NO_PROXY unless this is set. Without it, behind a
# corporate proxy the malicious-package list and the Trivy/OSV reachability checks fail while
# the scanners themselves (Go binaries, which read the variables) would have worked. No effect
# when no proxy is configured.
ENV NODE_USE_ENV_PROXY=1

# Raw SBOM blobs and the vulnerability database both live on mounted volumes, not in
# image layers. The database directory is created here so a first start with the volume
# mounted does not have to make it as an unprivileged user.
RUN mkdir -p /data/sboms /data/grype-db /data/trivy-db /data/osv-db /data/platform && chown -R node:node /data
# Says which database is in use, when it is not the one installed with the platform. A volume.
ENV PLATFORM_CONFIG_DIR=/data/platform

COPY --from=proddeps /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=build /app/packages/api/package.json ./packages/api/package.json
# Migrations are shipped with the image so `db:migrate` runs the exact set the
# code was built against.
COPY --from=build /app/packages/api/drizzle ./packages/api/drizzle
COPY --from=build /app/packages/shared/dist ./packages/shared/dist
COPY --from=build /app/packages/api/dist ./packages/api/dist

USER node
WORKDIR /app/packages/api

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD env -u NODE_USE_ENV_PROXY node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Waits for the database, migrates, seeds, serves, and carries out a move of the database: src/start.ts.
CMD ["node", "dist/start.js"]
