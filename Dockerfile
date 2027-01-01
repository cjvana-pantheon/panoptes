# syntax=docker/dockerfile:1
FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS dependencies
WORKDIR /src
ARG TARGETARCH
ARG PNPM_VERSION=12.3.4
ARG PNPM_SHA256_AMD64=9705e5704b4679fb503c963a18d1ac4f105e39aafafca8a2ed346facdf820cd0
ARG PNPM_SHA256_ARM64=95e71a2a30bbc0b77511f95cf096779068dcad6ffcbbfdf0cd4dde9de2b2b97c
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
# A manifest edit invalidates a layer. Download the pinned standalone pnpm
# release archive for TARGETARCH, verify its exact SHA-256 digest before
# extraction, and fail if package.json drifts from PNPM_VERSION.
RUN --mount=type=cache,id=panoptes-pnpm-bin-${TARGETARCH},target=/var/cache/panoptes/pnpm-bin,sharing=locked \
  set -eu; \
  expected="pnpm@${PNPM_VERSION}"; \
  actual_pin="$(node -p "require('./package.json').packageManager")"; \
  test "$actual_pin" = "$expected"; \
  case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
    amd64) arch=x64; digest="${PNPM_SHA256_AMD64}" ;; \
    arm64) arch=arm64; digest="${PNPM_SHA256_ARM64}" ;; \
    *) echo "Unsupported TARGETARCH: ${TARGETARCH:-unknown}" >&2; exit 1 ;; \
  esac; \
  archive="/var/cache/panoptes/pnpm-bin/pnpm-${PNPM_VERSION}-linux-${arch}.tar.gz"; \
  if [ ! -f "$archive" ] || ! printf '%s  %s\n' "$digest" "$archive" | sha256sum -c - >/dev/null 2>&1; then \
    node -e ' \
      const fs = require("node:fs"); \
      const crypto = require("node:crypto"); \
      const [url, dest, expectedHex] = process.argv.slice(1); \
      (async () => { \
        const res = await fetch(url, { redirect: "follow" }); \
        if (!res.ok) throw new Error("HTTP " + res.status + " fetching " + url); \
        const buf = Buffer.from(await res.arrayBuffer()); \
        const actualHex = crypto.createHash("sha256").update(buf).digest("hex"); \
        if (actualHex !== expectedHex) throw new Error("SHA-256 mismatch: " + actualHex + " !== " + expectedHex); \
        fs.writeFileSync(dest, buf); \
      })().catch((err) => { console.error(err); process.exit(1); }); \
    ' "https://github.com/pnpm/pnpm/releases/download/v${PNPM_VERSION}/pnpm-linux-${arch}.tar.gz" "$archive" "$digest"; \
  fi; \
  printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -; \
  install -d /usr/local/lib/pnpm; \
  tar -xzf "$archive" -C /usr/local/lib/pnpm; \
  ln -sf /usr/local/lib/pnpm/pnpm /usr/local/bin/pnpm; \
  test "$(pnpm --version)" = "${PNPM_VERSION}"
COPY apps/api/package.json apps/api/
COPY apps/scanner/package.json apps/scanner/
COPY apps/site/package.json apps/site/
COPY apps/worker/package.json apps/worker/
COPY packages/analytics/package.json packages/analytics/
COPY packages/capabilities/package.json packages/capabilities/
COPY packages/core/package.json packages/core/
COPY packages/db/package.json packages/db/
COPY packages/models/package.json packages/models/
RUN --mount=type=cache,id=panoptes-pnpm-${TARGETARCH},target=/var/cache/panoptes/pnpm,sharing=locked \
  --mount=type=cache,id=panoptes-pnpm-meta-${TARGETARCH},target=/root/.cache/pnpm,sharing=locked \
  pnpm install --frozen-lockfile --ignore-scripts --prefer-offline \
  --store-dir=/var/cache/panoptes/pnpm
# Copy the native CLI from the exact platform dependency checked by the lockfile.
# The runtime has no package manager step, host login or inherited CLI home.
RUN set -eu; \
  case "$(uname -m)" in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) exit 1 ;; esac; \
  vendor="$(dirname "$(realpath apps/api/node_modules/@openai/codex)")/codex-linux-$arch/vendor"; \
  install -m 0755 "$vendor/$(uname -m)-unknown-linux-musl/bin/codex" /usr/local/bin/codex; \
  test "$(codex --version)" = "codex-cli $(node -p "require('./apps/api/package.json').dependencies['@openai/codex']")"

FROM dependencies AS build
COPY LICENSE ./
COPY scripts/notices.mjs scripts/scanner-notices.mjs scripts/scanner-notices-data.mjs scripts/entrypoint.mjs scripts/backup.mjs scripts/restore.mjs scripts/demo-seed.mjs scripts/admin-create.ts scripts/
COPY third-party/ third-party/
COPY vendor/cloudflare-security-audit-skill/ vendor/cloudflare-security-audit-skill/
COPY apps/ apps/
COPY packages/ packages/
RUN pnpm --filter @panoptes/api --filter @panoptes/scanner --filter @panoptes/worker --filter @panoptes/site run build && \
  NODE_PATH=/src/packages/db/node_modules pnpm exec esbuild scripts/demo-seed.mjs --bundle --platform=node --target=node24 --format=esm --outfile=apps/api/dist/bin/demo-seed.js --banner:js="import {createRequire as __panoptesCreateRequire} from 'node:module'; const require=__panoptesCreateRequire(import.meta.url);"

# Fetches the 9 optional scanner binaries for TARGETARCH from their official GitHub Releases
# (defaulting to latest, overridable via *_VERSION ARGs) and verifies every download against
# the release asset's live SHA-256 digest before extracting to /engines/ and writing
# /engines/versions.json. While the latest release is still without its files, latest means the
# newest earlier release. Only the optional scanner stage copies them; the default runtime
# image for the API and worker never includes them. The stage runs on the build machine's own
# platform, because Node can crash under emulation and nothing here runs a downloaded binary.
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS engines
ARG TARGETARCH
ARG SCANNER_CACHE_BUST=
ARG OPENGREP_VERSION=latest
ARG GITLEAKS_VERSION=latest
ARG KINGFISHER_VERSION=latest
ARG TRIVY_VERSION=latest
ARG SYFT_VERSION=latest
ARG OSV_SCANNER_VERSION=latest
ARG ZIZMOR_VERSION=latest
ARG ACTIONLINT_VERSION=latest
ARG NUCLEI_VERSION=latest
RUN set -eu; \
  node -e 'require("node:fs").writeFileSync("/tmp/node-ca.crt", require("node:tls").rootCertificates.join("\n") + "\n")'; \
  printf 'Acquire::https::CaInfo "/tmp/node-ca.crt";\n' > /etc/apt/apt.conf.d/99bootstrap-ca; \
  rm -f /etc/apt/sources.list.d/debian.sources; \
  snapshot=20261201T000000Z; \
  printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
    "$snapshot" "$snapshot" > /etc/apt/sources.list; \
  apt-get update; \
  apt-get install --yes --no-install-recommends ca-certificates unzip; \
  rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99bootstrap-ca /tmp/node-ca.crt
COPY scripts/install-scanner-tools.mjs /tmp/install-scanner-tools.mjs
RUN --mount=type=secret,id=github_token,required=false set -eu; \
  test -n "${SCANNER_CACHE_BUST}" || true; \
  OPENGREP_VERSION="${OPENGREP_VERSION}" \
  GITLEAKS_VERSION="${GITLEAKS_VERSION}" \
  KINGFISHER_VERSION="${KINGFISHER_VERSION}" \
  TRIVY_VERSION="${TRIVY_VERSION}" \
  SYFT_VERSION="${SYFT_VERSION}" \
  OSV_SCANNER_VERSION="${OSV_SCANNER_VERSION}" \
  ZIZMOR_VERSION="${ZIZMOR_VERSION}" \
  ACTIONLINT_VERSION="${ACTIONLINT_VERSION}" \
  NUCLEI_VERSION="${NUCLEI_VERSION}" \
  node /tmp/install-scanner-tools.mjs --arch "${TARGETARCH}" --out /engines; \
  rm -f /tmp/install-scanner-tools.mjs; \
  for b in opengrep gitleaks kingfisher trivy syft osv-scanner zizmor actionlint nuclei; do \
    test -x "/engines/$b"; \
  done; \
  test -f /engines/versions.json

# The scanner's exact binary manifest selects reviewed license identities. This branch of build
# is separate so ordinary API/worker images never depend on downloading the scanner engines.
FROM build AS scanner-notices
COPY --from=engines /engines/versions.json /tmp/scanner-versions.json
RUN node scripts/scanner-notices.mjs --manifest /tmp/scanner-versions.json \
  --input apps/site/dist/NOTICE.txt --output apps/site/dist/NOTICE.txt

# The optional scanner. Only this image holds git and the code scan engines; the API and worker
# image below does not. The package index is one dated Debian snapshot, so a rebuild installs the
# same git, and the check fails the build if that ever changes.
FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS scanner
ENV NODE_ENV=production
WORKDIR /opt/desk
RUN set -eu; \
  node -e 'require("node:fs").writeFileSync("/tmp/node-ca.crt", require("node:tls").rootCertificates.join("\n") + "\n")'; \
  printf 'Acquire::https::CaInfo "/tmp/node-ca.crt";\n' > /etc/apt/apt.conf.d/99bootstrap-ca; \
  rm -f /etc/apt/sources.list.d/debian.sources; \
  snapshot=20261201T000000Z; \
  printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
    "$snapshot" "$snapshot" > /etc/apt/sources.list; \
  apt-get update; \
  apt-get install --yes --no-install-recommends git ca-certificates bubblewrap=0.8.0-2+deb12u1; \
  rm -rf /var/lib/apt/lists/*; \
  rm -f /etc/apt/apt.conf.d/99bootstrap-ca /tmp/node-ca.crt; \
  test "$(git --version)" = "git version 2.39.5"; \
  test "$(bwrap --version)" = "bubblewrap 0.8.0"
COPY --from=engines --chown=root:node --chmod=u=rX,g=rX,o= /engines/opengrep /engines/gitleaks /engines/kingfisher /engines/trivy /engines/syft /engines/osv-scanner /engines/zizmor /engines/actionlint /engines/nuclei /usr/local/bin/
COPY --from=engines --chown=root:node --chmod=u=r,g=r,o= /engines/versions.json /opt/desk/scanner-versions.json
COPY --from=dependencies --chown=root:node --chmod=u=rX,g=rX,o= /usr/local/lib/pnpm/ /usr/local/lib/pnpm/
COPY --chown=root:node --chmod=u=rX,g=rX,o= rules/opengrep/ rules/opengrep/
ENV PANOPTES_SCANNER_OPENGREP_BIN=/usr/local/bin/opengrep \
  PANOPTES_SCANNER_GITLEAKS_BIN=/usr/local/bin/gitleaks \
  PANOPTES_SCANNER_KINGFISHER_BIN=/usr/local/bin/kingfisher \
  PANOPTES_SCANNER_TRIVY_BIN=/usr/local/bin/trivy \
  PANOPTES_SCANNER_SYFT_BIN=/usr/local/bin/syft \
  PANOPTES_SCANNER_OSV_BIN=/usr/local/bin/osv-scanner \
  PANOPTES_SCANNER_ZIZMOR_BIN=/usr/local/bin/zizmor \
  PANOPTES_SCANNER_ACTIONLINT_BIN=/usr/local/bin/actionlint \
  PANOPTES_SCANNER_NUCLEI_BIN=/usr/local/bin/nuclei \
  PANOPTES_SCANNER_OPENGREP_RULES=/opt/desk/rules/opengrep
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/scanner/dist/ scanner/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/vendor/cloudflare-security-audit-skill/ vendor/cloudflare-security-audit-skill/
COPY --from=scanner-notices --chown=root:node --chmod=u=r,g=r,o= /src/LICENSE /src/apps/site/dist/NOTICE.txt ./
COPY --chown=root:node --chmod=u=r,g=r,o= certs/supabase-ca.crt certs/supabase-ca.crt
# Ownership and mode carry over when the scanner creates its empty scratch volume.
RUN ln -s /usr/local/lib/pnpm/pnpm /usr/local/bin/pnpm && \
  install -d -m 0700 -o node -g node /var/lib/panoptes/scratch
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "const s=require('node:fs').statSync('/tmp/desk-scanner-ready',{throwIfNoEntry:false});process.exit(s&&Date.now()-s.mtimeMs<150000?0:1)"]
USER node
CMD ["node", "/opt/desk/scanner/bin/main.js"]

FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS runtime
ENV NODE_ENV=production
WORKDIR /opt/desk
COPY --from=dependencies /usr/local/bin/codex /usr/local/bin/codex
# Private checkouts can have a 077 umask. Normalize only the runtime inputs so
# the unprivileged node group can read migrations, site assets and rule data.
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/api/dist/ api/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/worker/dist/ worker/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/site/dist/ site/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/scripts/entrypoint.mjs /src/scripts/backup.mjs /src/scripts/restore.mjs scripts/
COPY --chown=root:node --chmod=u=rX,g=rX,o= rules/ rules/
# Ownership and mode carry over when the API creates its empty local plan volume.
RUN install -d -m 0700 -o node -g node /var/lib/panoptes/plan
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "if(process.env.PANOPTES_WORKER_HEALTHCHECK==='1'){const s=require('node:fs').statSync('/tmp/desk-worker-ready',{throwIfNoEntry:false});process.exit(s&&Date.now()-s.mtimeMs<150000?0:1);}fetch('http://127.0.0.1:'+(process.env.PANOPTES_PORT||'58080')+'/healthz',{signal:AbortSignal.timeout(3000)}).then(r=>r.json()).then(r=>process.exit(r.ok===true&&Array.isArray(r.migrations)&&r.migrations.length?0:1)).catch(()=>process.exit(1))"]
USER node
CMD ["node", "/opt/desk/api/bin/main.js"]
