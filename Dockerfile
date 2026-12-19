# syntax=docker/dockerfile:1
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS dependencies
WORKDIR /src
ARG TARGETARCH
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
# A manifest edit invalidates a layer. Cache only package downloads so fresh
# installs can still use the lockfile and the pinned package manager.
RUN --mount=type=cache,id=panoptes-npm-${TARGETARCH},target=/root/.npm,sharing=locked \
  npm install --global --prefer-offline --ignore-scripts "$(node -p "require('./package.json').packageManager")" --no-audit --no-fund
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
COPY scripts/notices.mjs scripts/
COPY third-party/ third-party/
COPY vendor/cloudflare-security-audit-skill/ vendor/cloudflare-security-audit-skill/
COPY apps/ apps/
COPY packages/ packages/
RUN pnpm --filter @panoptes/api --filter @panoptes/scanner --filter @panoptes/worker --filter @panoptes/site run build

# The 9 checksum-pinned scanner binaries, downloaded from their GitHub releases and checked
# against their published SHA-256 digests (SCANNER_PINNED_VERSIONS.json). One stage per
# architecture; BuildKit builds only the one TARGETARCH names. Only the optional scanner image
# below copies them; the default API and worker image never includes them.
# - opengrep 2.2.0 (LGPL-2.1): static analysis, IaC and PQC rules in rules/opengrep.
# - gitleaks 8.30.1 (MIT): secrets in the fetched tree and git history.
# - kingfisher 2.23.0 (Apache-2.0): high-throughput offline secret detection.
# - trivy 0.77.0 (Apache-2.0): filesystem/image vulnerability and IaC misconfiguration scanner.
# - syft 1.58.0 (Apache-2.0): CycloneDX and SPDX SBOM generator.
# - osv-scanner 2.8.0 (Apache-2.0): OSV dependency and SBOM vulnerability matching.
# - zizmor 1.33.1 (MIT): GitHub Actions security static analysis.
# - actionlint 1.7.12 (MIT): GitHub Actions workflow linter.
# - nuclei 3.11.1 (MIT): opt-in strictly passive surface probe engine.
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS engines-arm64
ADD --checksum=sha256:135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca \
  https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64 \
  /engines/opengrep
ADD --checksum=sha256:e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz \
  /engines/gitleaks.tar.gz
ADD --checksum=sha256:815e053917057bcb0a6726f85b5285dfad8fc5e8efab44365aea042242b79eeb \
  https://github.com/mongodb/kingfisher/releases/download/v2.23.0/kingfisher-linux-arm64.tgz \
  /engines/kingfisher.tgz
ADD --checksum=sha256:fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz \
  /engines/trivy.tar.gz
ADD --checksum=sha256:3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2 \
  https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_arm64.tar.gz \
  /engines/syft.tar.gz
ADD --checksum=sha256:ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63 \
  https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_arm64 \
  /engines/osv-scanner
ADD --checksum=sha256:aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35 \
  https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-aarch64-unknown-linux-gnu.tar.gz \
  /engines/zizmor.tar.gz
ADD --checksum=sha256:325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_arm64.tar.gz \
  /engines/actionlint.tar.gz
ADD --checksum=sha256:8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 \
  https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_arm64.zip \
  /engines/nuclei.zip

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS engines-amd64
ADD --checksum=sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 \
  https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 \
  /engines/opengrep
ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  /engines/gitleaks.tar.gz
ADD --checksum=sha256:88cdd642b62d5a324b05bbdf0f66826c59a8eb2e6054bf5b6c3fa5da32652e0e \
  https://github.com/mongodb/kingfisher/releases/download/v2.23.0/kingfisher-linux-x64.tgz \
  /engines/kingfisher.tgz
ADD --checksum=sha256:c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  /engines/trivy.tar.gz
ADD --checksum=sha256:8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 \
  https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz \
  /engines/syft.tar.gz
ADD --checksum=sha256:8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494 \
  https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64 \
  /engines/osv-scanner
ADD --checksum=sha256:3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 \
  https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz \
  /engines/zizmor.tar.gz
ADD --checksum=sha256:8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
  /engines/actionlint.tar.gz
ADD --checksum=sha256:ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 \
  https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
  /engines/nuclei.zip

FROM engines-${TARGETARCH} AS engines
RUN set -eu; \
  rm -f /etc/apt/sources.list.d/debian.sources; \
  snapshot=20261201T000000Z; \
  printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
    "$snapshot" "$snapshot" > /etc/apt/sources.list; \
  apt-get update; \
  apt-get install --yes --no-install-recommends unzip; \
  rm -rf /var/lib/apt/lists/*; \
  extract_tar() { \
    archive="$1"; bin="$2"; \
    mkdir -p /tmp/extract; \
    tar --no-same-owner -xzf "$archive" -C /tmp/extract; \
    found="$(find /tmp/extract -maxdepth 3 -type f -name "$bin" | head -n 1)"; \
    test -n "$found"; \
    mv "$found" "/engines/$bin"; \
    rm -rf /tmp/extract "$archive"; \
  }; \
  extract_tar /engines/gitleaks.tar.gz gitleaks; \
  extract_tar /engines/kingfisher.tgz kingfisher; \
  extract_tar /engines/trivy.tar.gz trivy; \
  extract_tar /engines/syft.tar.gz syft; \
  extract_tar /engines/zizmor.tar.gz zizmor; \
  extract_tar /engines/actionlint.tar.gz actionlint; \
  mkdir -p /tmp/extract; \
  unzip -q -o /engines/nuclei.zip -d /tmp/extract; \
  found_nuclei="$(find /tmp/extract -maxdepth 3 -type f -name nuclei | head -n 1)"; \
  test -n "$found_nuclei"; \
  mv "$found_nuclei" /engines/nuclei; \
  rm -rf /tmp/extract /engines/nuclei.zip; \
  chmod 0755 /engines/opengrep /engines/gitleaks /engines/kingfisher /engines/trivy /engines/syft /engines/osv-scanner /engines/zizmor /engines/actionlint /engines/nuclei; \
  for b in opengrep gitleaks kingfisher trivy syft osv-scanner zizmor actionlint nuclei; do \
    test -x "/engines/$b"; \
  done

# The optional scanner. Only this image holds git and the code scan engines; the API and worker
# image below does not. The package index is one dated Debian snapshot, so a rebuild installs the
# same git, and the check fails the build if that ever changes.
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS scanner
ENV NODE_ENV=production
WORKDIR /opt/desk
RUN set -eu; \
  rm -f /etc/apt/sources.list.d/debian.sources; \
  snapshot=20261201T000000Z; \
  printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
    "$snapshot" "$snapshot" > /etc/apt/sources.list; \
  apt-get update; \
  apt-get install --yes --no-install-recommends git ca-certificates; \
  rm -rf /var/lib/apt/lists/*; \
  test "$(git --version)" = "git version 2.39.5"
COPY --from=engines --chown=root:node --chmod=u=rX,g=rX,o= /engines/opengrep /engines/gitleaks /engines/kingfisher /engines/trivy /engines/syft /engines/osv-scanner /engines/zizmor /engines/actionlint /engines/nuclei /usr/local/bin/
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
COPY --from=build --chown=root:node --chmod=u=r,g=r,o= /src/LICENSE /src/apps/site/dist/NOTICE.txt ./
COPY --chown=root:node --chmod=u=r,g=r,o= certs/supabase-ca.crt certs/supabase-ca.crt
# Ownership and mode carry over when the scanner creates its empty scratch volume.
RUN install -d -m 0700 -o node -g node /var/lib/panoptes/scratch
USER node
CMD ["node", "/opt/desk/scanner/bin/main.js"]

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS runtime
ENV NODE_ENV=production
WORKDIR /opt/desk
COPY --from=dependencies /usr/local/bin/codex /usr/local/bin/codex
# Private checkouts can have a 077 umask. Normalize only the runtime inputs so
# the unprivileged node group can read migrations, site assets and rule data.
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/api/dist/ api/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/worker/dist/ worker/
COPY --from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/site/dist/ site/
COPY --chown=root:node --chmod=u=rX,g=rX,o= rules/ rules/
# Ownership and mode carry over when the API creates its empty local plan volume.
RUN install -d -m 0700 -o node -g node /var/lib/panoptes/plan
USER node
CMD ["node", "/opt/desk/api/bin/main.js"]
