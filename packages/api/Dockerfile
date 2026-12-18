# Build context is the repo root, so the workspace packages resolve.

# Grype comes from its own published image.
#
# Pinned by tag so the binary, and therefore the findings, are reproducible: results
# shift between Grype releases, and the database schema is tied to the binary version
# (0.124.0 supports schema 6). Upgrading is an edit here, not a drift.
#
# Copied from the official image rather than fetched by a script: the image digest is
# the integrity check, so there is no checksum list to keep current and no network call
# inside the build. The vulnerability DATABASE is deliberately not included - it is
# 1.9 GB expanded and Anchore rebuilds it daily, so a baked copy would be stale before
# anyone pulled the image. It lives on a volume and is fetched at runtime.
FROM anchore/grype:v0.124.0 AS grype

# Trivy, the second scanner, the same way: from its official image, pinned by tag.
FROM aquasec/trivy:0.77.0 AS trivy

# osv-scanner, the third. Its image keeps the binary at no stable path, so the release
# binary is fetched instead and checked against the SHA-256 the project publishes in
# osv-scanner_SHA256SUMS - a build that downloads something else stops here.
FROM alpine:3.25 AS osv
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) sum=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494 ;; \
      arm64) sum=ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63 ;; \
      *) echo "no pinned osv-scanner for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    wget -qO /osv-scanner "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_${TARGETARCH:-amd64}"; \
    echo "${sum}  /osv-scanner" | sha256sum -c -; \
    chmod 0755 /osv-scanner

# gitleaks, for secret scanning: the release archive, checked against the SHA-256 the project
# publishes in gitleaks_<version>_checksums.txt, as osv-scanner is. Upgrading is an edit here
# and of GITLEAKS_PINNED_VERSION in packages/shared/src/schemas/secrets.ts.
FROM alpine:3.25 AS gitleaks
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=x64; sum=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;; \
      arm64) arch=arm64; sum=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;; \
      *) echo "no pinned gitleaks for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/gitleaks.tar.gz "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_${arch}.tar.gz"; \
    echo "${sum}  /tmp/gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tar.gz -C / gitleaks; \
    chmod 0755 /gitleaks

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

FROM base AS runtime
ENV NODE_ENV=production
# Node's fetch ignores HTTP_PROXY/HTTPS_PROXY/NO_PROXY unless this is set. Without it, behind a
# corporate proxy the malicious-package list and the Trivy/OSV reachability checks fail while
# the scanners themselves (Go binaries, which read the variables) would have worked. No effect
# when no proxy is configured.
ENV NODE_USE_ENV_PROXY=1
# Drop the build toolchain from the final image, and npm with it: the running API never
# installs anything, and npm's own bundled packages were most of the image's findings.
# Alpine's package fixes are taken at build time: this image is the release, nothing is
# patched in a running container. git is for secret scanning: gitleaks reads a repository's
# history through it (a temporary download, deleted after each scan).
RUN apk del python3 make g++ || true;     apk upgrade --no-cache;     apk add --no-cache git;     rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack            /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY --from=proddeps /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=build /app/packages/shared/dist ./packages/shared/dist
COPY --from=build /app/packages/api/package.json ./packages/api/package.json
COPY --from=build /app/packages/api/dist ./packages/api/dist
# Migrations are shipped with the image so `db:migrate` runs the exact set the
# code was built against.
COPY --from=build /app/packages/api/drizzle ./packages/api/drizzle

# The scanners. On PATH, so binary resolution finds them without configuration. Their
# findings are merged; see packages/api/src/services/scanner/merge.ts.
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY --from=gitleaks /gitleaks /usr/local/bin/gitleaks

# Raw SBOM blobs and the vulnerability database both live on mounted volumes, not in
# image layers. The database directory is created here so a first start with the volume
# mounted does not have to make it as an unprivileged user.
RUN mkdir -p /data/sboms /data/grype-db /data/trivy-db /data/osv-db && chown -R node:node /data
USER node
WORKDIR /app/packages/api

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD env -u NODE_USE_ENV_PROXY node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Migrate then serve. Migrations are transactional and idempotent, so a restart
# or a second replica starting concurrently is safe.
CMD ["sh", "-c", "node dist/db/migrate.js && node dist/db/seed.js && node dist/server.js"]
