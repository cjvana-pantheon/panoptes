# syntax=docker/dockerfile:1
# SPDX-License-Identifier: MIT
# Multi-arch (linux/amd64 + linux/arm64) Panoptes Linux eBPF CO-RE EDR Sensor image.

FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS builder
ARG TARGETARCH
WORKDIR /src
RUN set -eu; \
  apt-get update; \
  apt-get install --yes --no-install-recommends \
    ca-certificates \
    clang \
    gcc \
    libbpf-dev \
    libelf-dev \
    llvm \
    make \
    zlib1g-dev; \
  rm -rf /var/lib/apt/lists/*
COPY Makefile ./
COPY bpf/ ./bpf/
RUN set -eu; \
  case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
    amd64) bpf_arch=x86 ;; \
    arm64) bpf_arch=arm64 ;; \
    *) echo "Unsupported TARGETARCH: ${TARGETARCH:-unknown}" >&2; exit 1 ;; \
  esac; \
  make TARGET_ARCH="${bpf_arch}" bpf loader; \
  test -f build/panoptes_edr.bpf.o; \
  test -x build/panoptes-ebpf-loader

FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS runtime
ENV NODE_ENV=production
WORKDIR /opt/panoptes-edr
RUN set -eu; \
  apt-get update; \
  apt-get install --yes --no-install-recommends \
    ca-certificates \
    libbpf1 \
    libelf1 \
    zlib1g; \
  rm -rf /var/lib/apt/lists/*
COPY --from=builder --chown=root:node --chmod=u=r,g=r,o= /src/build/panoptes_edr.bpf.o /opt/panoptes-edr/bpf/panoptes_edr.bpf.o
COPY --from=builder --chown=root:node --chmod=u=rX,g=rX,o= /src/build/panoptes-ebpf-loader /usr/local/bin/panoptes-ebpf-loader
COPY --chown=root:node --chmod=u=r,g=r,o= agent.ts /opt/panoptes-edr/agent.ts
ENV PANOPTES_EDR_LOADER_BIN=/usr/local/bin/panoptes-ebpf-loader \
  PANOPTES_EDR_BPF_OBJ=/opt/panoptes-edr/bpf/panoptes_edr.bpf.o \
  PANOPTES_EDR_HEALTHCHECK_FILE=/tmp/panoptes-edr-ready
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "const s=require('node:fs').statSync(process.env.PANOPTES_EDR_HEALTHCHECK_FILE||'/tmp/panoptes-edr-ready',{throwIfNoEntry:false});process.exit(s&&Date.now()-s.mtimeMs<120000?0:1)"]
# Default to unprivileged UID 1000 for Tetragon, Falco, auditd, and stdin modes.
# Native eBPF attachment adds only CAP_BPF + CAP_PERFMON with privileged: false.
USER node
CMD ["node", "/opt/panoptes-edr/agent.ts"]
