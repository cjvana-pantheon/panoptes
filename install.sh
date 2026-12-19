#!/bin/sh
# Panoptes one-line self-hosted installer (POSIX sh, Linux + macOS).
#
# Quickstart:
#   curl -fsSL https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh | sh
#
# Verify-first:
#   curl -fsSL -o install.sh https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh
#   less install.sh
#   sh install.sh
#
# Security contract:
# - Runs with umask 077 and creates install directory and secrets/ at mode 0700.
# - Never writes LLM API keys, host vault encryption keys, or OIDC secrets into .env.
# - Never mounts the container socket when running the containerized setup wizard.
set -eu
umask 077

REPO_SLUG="eventools-io/panoptes"
REPO_GIT_URL="https://github.com/${REPO_SLUG}.git"
RAW_BASE_URL="https://raw.githubusercontent.com/${REPO_SLUG}"
DESK_IMAGE_REPO="ghcr.io/${REPO_SLUG}/desk"

OPT_NON_INTERACTIVE=0
OPT_YES=0
OPT_DRY_RUN=0
OPT_DEMO=0
OPT_MODE=""
OPT_DIR="${PANOPTES_INSTALL_DIR:-${HOME}/.local/share/panoptes}"
OPT_CHANNEL="${PANOPTES_CHANNEL:-latest}"
OPT_REF="${PANOPTES_INSTALL_REF:-main}"
OPT_ENABLE_SCANNER=0
OPT_NUCLEI_PASSIVE=0
OPT_NUCLEI_HOSTS=""
OPT_PORT=""
OPT_CLIENT_PORT=""
OPT_PUBLIC_URL=""
OPT_ACCESS_MODE=""
OPT_AUTOUPDATE=""
OPT_DAILY_BACKUP=""
OPT_MCP_CONFIG=""

DETECTED_MODE=""
DETECTED_COMPOSE_KIND=""
LOCAL_REPO_DIR=""
TTY_AVAILABLE=0
HOST_NODE_OK=0

log_info() {
  printf '%s\n' "$1"
}

log_warn() {
  printf 'warn: %s\n' "$1" >&2
}

log_err() {
  printf 'error: %s\n' "$1" >&2
}

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --non-interactive          Run without interactive prompts
  --yes, -y                  Accept defaults (implies --non-interactive)
  --mode <runtime>           docker | podman | nerdctl | bare-metal
  --dir <path>               Target directory (default: ~/.local/share/panoptes)
  --channel <tag>            Image channel: latest | main | nightly | vX.Y.Z
  --ref <git-ref>            Git ref for fetching runtime bundle (default: main)
  --dry-run                  Generate and validate configs without pulling or starting services
  --demo                     Configure Interactive Demo Sandbox (zero credentials)
  --enable-scanner           Enable the 10-engine security scanner suite
  --enable-nuclei-passive    Opt in to passive Nuclei checks (requires --nuclei-hosts)
  --nuclei-hosts <hosts>     Comma-separated owned public hostnames for passive Nuclei
  --port <1-65535>           Loopback browser console port (default: 8080)
  --client-port <1-65535>    Private loopback MCP/CLI port (default: 8081)
  --public-url <url>         Public origin URL
  --access-mode <mode>       localhost | cloudflare-access | oidc | reverse-proxy
  --autoupdate <mode>        latest | main | nightly | manual
  --daily-backup             Enable daily local backup timer
  --no-daily-backup          Disable daily local backup timer
  --mcp-config               Generate redacted mcp-quickstart.json
  --no-mcp-config            Skip mcp-quickstart.json generation
  --help, -h                 Show this help text
EOF
}

validate_channel() {
  case "$1" in
    latest|main|nightly) return 0 ;;
    v[0-9]*)
      case "$1" in
        *..*|*/*|*" "*|*";"*) return 1 ;;
      esac
      return 0
      ;;
    *) return 1 ;;
  esac
}

validate_ref() {
  case "$1" in
    ""|*..*|*" "*|*";"*|*\$*|*\`*) return 1 ;;
    *) return 0 ;;
  esac
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --help|-h)
        usage
        exit 0
        ;;
      --non-interactive)
        OPT_NON_INTERACTIVE=1
        ;;
      --yes|-y)
        OPT_YES=1
        OPT_NON_INTERACTIVE=1
        ;;
      --dry-run)
        OPT_DRY_RUN=1
        ;;
      --demo)
        OPT_DEMO=1
        ;;
      --enable-scanner|--scanner)
        OPT_ENABLE_SCANNER=1
        ;;
      --enable-nuclei-passive)
        OPT_NUCLEI_PASSIVE=1
        OPT_ENABLE_SCANNER=1
        ;;
      --daily-backup)
        OPT_DAILY_BACKUP="yes"
        ;;
      --no-daily-backup)
        OPT_DAILY_BACKUP="no"
        ;;
      --mcp-config)
        OPT_MCP_CONFIG="yes"
        ;;
      --no-mcp-config)
        OPT_MCP_CONFIG="no"
        ;;
      --mode)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --mode."; exit 2; }
        OPT_MODE="$1"
        ;;
      --mode=*)
        OPT_MODE="${1#*=}"
        ;;
      --dir)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --dir."; exit 2; }
        OPT_DIR="$1"
        ;;
      --dir=*)
        OPT_DIR="${1#*=}"
        ;;
      --channel)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --channel."; exit 2; }
        OPT_CHANNEL="$1"
        ;;
      --channel=*)
        OPT_CHANNEL="${1#*=}"
        ;;
      --ref)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --ref."; exit 2; }
        OPT_REF="$1"
        ;;
      --ref=*)
        OPT_REF="${1#*=}"
        ;;
      --nuclei-hosts)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --nuclei-hosts."; exit 2; }
        OPT_NUCLEI_HOSTS="$1"
        ;;
      --nuclei-hosts=*)
        OPT_NUCLEI_HOSTS="${1#*=}"
        ;;
      --port)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --port."; exit 2; }
        OPT_PORT="$1"
        ;;
      --port=*)
        OPT_PORT="${1#*=}"
        ;;
      --client-port)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --client-port."; exit 2; }
        OPT_CLIENT_PORT="$1"
        ;;
      --client-port=*)
        OPT_CLIENT_PORT="${1#*=}"
        ;;
      --public-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --public-url."; exit 2; }
        OPT_PUBLIC_URL="$1"
        ;;
      --public-url=*)
        OPT_PUBLIC_URL="${1#*=}"
        ;;
      --access-mode)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --access-mode."; exit 2; }
        OPT_ACCESS_MODE="$1"
        ;;
      --access-mode=*)
        OPT_ACCESS_MODE="${1#*=}"
        ;;
      --autoupdate)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --autoupdate."; exit 2; }
        OPT_AUTOUPDATE="$1"
        ;;
      --autoupdate=*)
        OPT_AUTOUPDATE="${1#*=}"
        ;;
      *)
        log_err "Unknown option: $1 (run with --help for usage)."
        exit 2
        ;;
    esac
    shift
  done

  if [ -n "$OPT_MODE" ]; then
    case "$OPT_MODE" in
      docker|podman|nerdctl|bare-metal) ;;
      *)
        log_err "Unsupported --mode: $OPT_MODE (choose docker, podman, nerdctl, or bare-metal)."
        exit 2
        ;;
    esac
  fi

  if ! validate_channel "$OPT_CHANNEL"; then
    log_err "Invalid --channel: $OPT_CHANNEL (choose latest, main, nightly, or vX.Y.Z)."
    exit 2
  fi

  if ! validate_ref "$OPT_REF"; then
    log_err "Invalid --ref: $OPT_REF."
    exit 2
  fi
}

check_tty() {
  if [ "$OPT_NON_INTERACTIVE" -eq 1 ]; then
    TTY_AVAILABLE=0
    return 0
  fi
  if [ -t 0 ]; then
    TTY_AVAILABLE=1
    return 0
  fi
  if [ -r /dev/tty ] && (exec </dev/tty) 2>/dev/null; then
    TTY_AVAILABLE=1
    return 0
  fi
  TTY_AVAILABLE=0
}

prompt_tty_line() {
  PROMPT_TEXT="$1"
  PROMPT_DEFAULT="$2"
  PROMPT_RESULT=""
  if [ "$TTY_AVAILABLE" -eq 0 ]; then
    PROMPT_RESULT="$PROMPT_DEFAULT"
    return 0
  fi
  if [ -n "$PROMPT_DEFAULT" ]; then
    printf '%s [%s]: ' "$PROMPT_TEXT" "$PROMPT_DEFAULT" >/dev/tty
  else
    printf '%s: ' "$PROMPT_TEXT" >/dev/tty
  fi
  if IFS= read -r PROMPT_RESULT </dev/tty; then
    if [ -z "$PROMPT_RESULT" ]; then
      PROMPT_RESULT="$PROMPT_DEFAULT"
    fi
  else
    PROMPT_RESULT="$PROMPT_DEFAULT"
  fi
}

detect_local_repo() {
  if [ "${PANOPTES_FORCE_REMOTE:-0}" = "1" ]; then
    LOCAL_REPO_DIR=""
    return 0
  fi
  CANDIDATE_DIR=""
  if [ -f "$0" ]; then
    CANDIDATE_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
  fi
  if [ -n "$CANDIDATE_DIR" ] &&
     [ -f "${CANDIDATE_DIR}/docker-compose.yml" ] &&
     [ -f "${CANDIDATE_DIR}/scripts/install-wizard.mjs" ] &&
     [ -f "${CANDIDATE_DIR}/scripts/autoupdate.mjs" ]; then
    LOCAL_REPO_DIR="$CANDIDATE_DIR"
    return 0
  fi
  LOCAL_REPO_DIR=""
}

check_host_node24() {
  HOST_NODE_OK=0
  if command -v node >/dev/null 2>&1; then
    NODE_MAJOR=$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || printf '0')
    case "$NODE_MAJOR" in
      ''|*[!0-9]*) NODE_MAJOR=0 ;;
    esac
    if [ "$NODE_MAJOR" -ge 24 ]; then
      HOST_NODE_OK=1
    fi
  fi
}

print_bare_metal_prerequisites() {
  BM_MISSING=0
  log_info "Checking bare-metal native prerequisites:"

  if [ "$HOST_NODE_OK" -eq 1 ]; then
    log_info "  [pass] Node.js $(node --version 2>/dev/null || printf '24+')"
  else
    log_info "  [fail] Node.js 24+ not found"
    BM_MISSING=1
  fi

  if command -v pnpm >/dev/null 2>&1; then
    log_info "  [pass] pnpm $(pnpm --version 2>/dev/null || printf 'available')"
  else
    log_info "  [fail] pnpm not found"
    BM_MISSING=1
  fi

  if command -v git >/dev/null 2>&1; then
    log_info "  [pass] $(git --version 2>/dev/null || printf 'git available')"
  else
    log_info "  [fail] git not found"
    BM_MISSING=1
  fi

  if command -v psql >/dev/null 2>&1; then
    log_info "  [pass] $(psql --version 2>/dev/null || printf 'psql available')"
  elif command -v pg_isready >/dev/null 2>&1; then
    log_info "  [pass] $(pg_isready --version 2>/dev/null || printf 'pg_isready available')"
  else
    log_info "  [warn] PostgreSQL client (psql/pg_isready) not found"
    BM_MISSING=1
  fi

  if [ "$BM_MISSING" -eq 1 ]; then
    OS_NAME=$(uname -s 2>/dev/null || printf 'Linux')
    log_info ""
    log_info "Install missing bare-metal prerequisites for your OS:"
    if [ "$OS_NAME" = "Darwin" ]; then
      log_info "  macOS (Homebrew): brew install node@24 pnpm git postgresql@17"
    elif [ -f /etc/fedora-release ]; then
      log_info "  Fedora / RHEL:    sudo dnf install -y nodejs pnpm git postgresql-server"
    else
      log_info "  Debian / Ubuntu:  sudo apt-get update && sudo apt-get install -y git postgresql-17 curl ca-certificates && corepack enable pnpm"
      log_info "  Fedora / RHEL:    sudo dnf install -y nodejs pnpm git postgresql-server"
      log_info "  macOS (Homebrew): brew install node@24 pnpm git postgresql@17"
    fi
    log_info ""
  fi
}

detect_runtime() {
  DETECTED_MODE=""
  DETECTED_COMPOSE_KIND=""

  if [ -n "$OPT_MODE" ]; then
    DETECTED_MODE="$OPT_MODE"
    case "$OPT_MODE" in
      docker) DETECTED_COMPOSE_KIND="docker-compose-plugin" ;;
      podman)
        if command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
          DETECTED_COMPOSE_KIND="podman-compose-plugin"
        elif command -v podman-compose >/dev/null 2>&1; then
          DETECTED_COMPOSE_KIND="podman-compose-standalone"
        else
          DETECTED_COMPOSE_KIND="podman-compose-plugin"
        fi
        ;;
      nerdctl) DETECTED_COMPOSE_KIND="nerdctl-compose-plugin" ;;
      bare-metal) DETECTED_COMPOSE_KIND="none" ;;
    esac
    return 0
  fi

  # 1. Docker + Docker Compose v2 (verify daemon reachable)
  if command -v docker >/dev/null 2>&1; then
    if docker compose version >/dev/null 2>&1; then
      if docker info >/dev/null 2>&1; then
        DETECTED_MODE="docker"
        DETECTED_COMPOSE_KIND="docker-compose-plugin"
        return 0
      else
        log_warn "Docker CLI found, but the Docker daemon is not reachable. Checking next runtime."
      fi
    else
      log_warn "Docker CLI found, but docker compose v2 plugin is unavailable. Checking next runtime."
    fi
  fi

  # 2. Podman + (podman compose | podman-compose) (rootless-ready)
  if command -v podman >/dev/null 2>&1; then
    if podman info >/dev/null 2>&1; then
      if podman compose version >/dev/null 2>&1; then
        DETECTED_MODE="podman"
        DETECTED_COMPOSE_KIND="podman-compose-plugin"
        return 0
      elif command -v podman-compose >/dev/null 2>&1; then
        DETECTED_MODE="podman"
        DETECTED_COMPOSE_KIND="podman-compose-standalone"
        return 0
      else
        log_warn "Podman is reachable, but neither podman compose nor podman-compose is installed."
      fi
    else
      log_warn "Podman CLI found, but podman info failed. Checking next runtime."
    fi
  fi

  # 3. nerdctl + nerdctl compose (Colima / Lima / containerd)
  if command -v nerdctl >/dev/null 2>&1; then
    if nerdctl compose version >/dev/null 2>&1 && nerdctl info >/dev/null 2>&1; then
      DETECTED_MODE="nerdctl"
      DETECTED_COMPOSE_KIND="nerdctl-compose-plugin"
      return 0
    fi
  fi

  # 4. Bare-Metal Native Mode fallback
  DETECTED_MODE="bare-metal"
  DETECTED_COMPOSE_KIND="none"
}

download_file() {
  DL_URL="$1"
  DL_DEST="$2"
  DL_TMP="${DL_DEST}.tmp.$$"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$DL_URL" -o "$DL_TMP"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$DL_TMP" "$DL_URL"
  else
    log_err "Neither curl nor wget is available to fetch Panoptes files."
    exit 1
  fi
  mv -f "$DL_TMP" "$DL_DEST"
}

stage_one_file() {
  REL_PATH="$1"
  DEST_PATH="${OPT_DIR}/${REL_PATH}"
  mkdir -p "$(dirname -- "$DEST_PATH")"
  if [ -n "$LOCAL_REPO_DIR" ] && [ -f "${LOCAL_REPO_DIR}/${REL_PATH}" ]; then
    SRC_REAL=$(CDPATH='' cd -- "$(dirname -- "${LOCAL_REPO_DIR}/${REL_PATH}")" && pwd)/$(basename -- "$REL_PATH")
    DST_REAL=$(CDPATH='' cd -- "$(dirname -- "$DEST_PATH")" && pwd)/$(basename -- "$DEST_PATH")
    if [ "$SRC_REAL" != "$DST_REAL" ]; then
      cp -f "${LOCAL_REPO_DIR}/${REL_PATH}" "$DEST_PATH"
    fi
  else
    download_file "${RAW_BASE_URL}/${OPT_REF}/${REL_PATH}" "$DEST_PATH"
  fi
}

stage_runtime_bundle() {
  mkdir -p "$OPT_DIR" "${OPT_DIR}/scripts" "${OPT_DIR}/infra/systemd" "${OPT_DIR}/secrets"
  chmod 0700 "$OPT_DIR" "${OPT_DIR}/secrets"

  for BUNDLE_FILE in \
    docker-compose.yml \
    compose.models.yaml \
    compose.scanner.yaml \
    compose.access.yaml \
    scripts/entrypoint.mjs \
    scripts/install-wizard.mjs \
    scripts/autoupdate.mjs \
    scripts/backup.mjs \
    scripts/restore.mjs \
    infra/systemd/panoptes-autoupdate.service \
    infra/systemd/panoptes-autoupdate.timer; do
    stage_one_file "$BUNDLE_FILE"
  done
}

run_compose_cmd() {
  case "$DETECTED_COMPOSE_KIND" in
    docker-compose-plugin)
      docker compose "$@"
      ;;
    podman-compose-plugin)
      podman compose "$@"
      ;;
    podman-compose-standalone)
      podman-compose "$@"
      ;;
    nerdctl-compose-plugin)
      nerdctl compose "$@"
      ;;
    *)
      log_err "No container compose command available for mode: $DETECTED_MODE"
      return 1
      ;;
  esac
}

generate_hex_secret() {
  BYTE_COUNT="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$BYTE_COUNT"
  else
    od -An -tx1 -N "$BYTE_COUNT" /dev/urandom | tr -d ' \n'
    printf '\n'
  fi
}

run_posix_fallback_wizard() {
  log_info ""
  log_info "Node.js 24 is not installed on this host; running POSIX setup fallback."

  FB_PORT="${OPT_PORT:-8080}"
  FB_CLIENT_PORT="${OPT_CLIENT_PORT:-8081}"
  FB_SCANNER="$OPT_ENABLE_SCANNER"
  FB_CHANNEL="$OPT_CHANNEL"

  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    prompt_tty_line "Browser console loopback port (127.0.0.1)" "$FB_PORT"
    FB_PORT="$PROMPT_RESULT"
    prompt_tty_line "Private MCP/CLI loopback port (127.0.0.1)" "$FB_CLIENT_PORT"
    FB_CLIENT_PORT="$PROMPT_RESULT"
    prompt_tty_line "Enable 10-engine scanner suite? (y/N)" "n"
    case "$PROMPT_RESULT" in
      y|Y|yes|YES) FB_SCANNER=1 ;;
      *) FB_SCANNER=0 ;;
    esac
  fi

  FB_PUBLIC_URL="${OPT_PUBLIC_URL:-http://127.0.0.1:${FB_PORT}}"
  mkdir -p "${OPT_DIR}/secrets"
  chmod 0700 "${OPT_DIR}/secrets"

  # Always keep 32-byte vault key in 0400 file, never in .env.
  VAULT_FILE="${OPT_DIR}/secrets/model-key-encryption.private"
  if [ ! -e "$VAULT_FILE" ]; then
    generate_hex_secret 32 > "${VAULT_FILE}.tmp.$$"
    chmod 0400 "${VAULT_FILE}.tmp.$$"
    mv -f "${VAULT_FILE}.tmp.$$" "$VAULT_FILE"
  fi

  ENV_FILE="${OPT_DIR}/.env"
  if [ ! -e "$ENV_FILE" ]; then
    PG_PASS=$(generate_hex_secret 24)
    APP_PASS=$(generate_hex_secret 24)
    SCAN_PASS=$(generate_hex_secret 24)
    USAGE_SEC=$(generate_hex_secret 32)
    {
      printf '# Generated by Panoptes install.sh POSIX fallback (mode 0600).\n'
      printf '# Never place LLM API keys or vault encryption keys in this file.\n'
      printf 'COMPOSE_PROJECT_NAME=panoptes\n'
      printf 'COMPOSE_FILE=docker-compose.yml:compose.local.yaml\n'
      if [ "$FB_SCANNER" -eq 1 ]; then
        printf 'COMPOSE_PROFILES=scanner\n'
      fi
      printf 'PANOPTES_IMAGE_TAG=%s\n' "$FB_CHANNEL"
      printf 'PANOPTES_PORT=%s\n' "$FB_PORT"
      printf 'PANOPTES_CLIENT_PORT=%s\n' "$FB_CLIENT_PORT"
      printf 'PANOPTES_DB_PORT=55432\n'
      printf 'PANOPTES_DB_NAME=panoptes\n'
      printf 'POSTGRES_PASSWORD=%s\n' "$PG_PASS"
      printf 'PANOPTES_APP_DB_PASSWORD=%s\n' "$APP_PASS"
      printf 'PANOPTES_SCANNER_DB_PASSWORD=%s\n' "$SCAN_PASS"
      printf 'DATABASE_URL=postgresql://postgres:%s@127.0.0.1:55432/panoptes\n' "$PG_PASS"
      printf 'PANOPTES_APP_DATABASE_URL=postgresql://panoptes_app:%s@127.0.0.1:55432/panoptes\n' "$APP_PASS"
      printf 'PANOPTES_SCANNER_DATABASE_URL=postgresql://panoptes_scanner:%s@127.0.0.1:55432/panoptes\n' "$SCAN_PASS"
      printf 'PANOPTES_PUBLIC_URL=%s\n' "$FB_PUBLIC_URL"
      printf 'PANOPTES_INVESTIGATOR_ORIGIN=%s\n' "$FB_PUBLIC_URL"
      printf 'PANOPTES_USAGE_ENABLED=false\n'
      printf 'PANOPTES_USAGE_SECRET=%s\n' "$USAGE_SEC"
      if [ "$OPT_DEMO" -eq 1 ]; then
        printf 'PANOPTES_DEMO_SEED=true\n'
      fi
      printf 'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE=\n'
    } > "${ENV_FILE}.tmp.$$"
    chmod 0600 "${ENV_FILE}.tmp.$$"
    mv -f "${ENV_FILE}.tmp.$$" "$ENV_FILE"
  fi

  SCANNER_ENV="${OPT_DIR}/scanner.env"
  if [ "$FB_SCANNER" -eq 1 ] && [ ! -e "$SCANNER_ENV" ]; then
    {
      printf 'PANOPTES_SCANNER_INVENTORY_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_POSTURE_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_INTEL_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_SUPPLY_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_IMAGES_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_CODE_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_TRIVY_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_KINGFISHER_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_SYFT_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_OSV_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_ZIZMOR_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_ACTIONLINT_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_PQC_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_K8S_POSTURE_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_HOST_CIS_ENABLED=true\n'
      printf 'PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=false\n'
      printf 'PANOPTES_SCANNER_NUCLEI_HOSTS=\n'
    } > "${SCANNER_ENV}.tmp.$$"
    chmod 0600 "${SCANNER_ENV}.tmp.$$"
    mv -f "${SCANNER_ENV}.tmp.$$" "$SCANNER_ENV"
  fi

  OVERLAY_FILE="${OPT_DIR}/compose.local.yaml"
  if [ ! -e "$OVERLAY_FILE" ]; then
    {
      cat <<'YAML'
# Host-local Panoptes overlay (mode 0600).
services:
  migrate:
    environment:
      PANOPTES_SCANNER_DB_PASSWORD: ${PANOPTES_SCANNER_DB_PASSWORD:-}
  api:
    environment:
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: "/run/secrets/model_key_encryption_key"
    secrets:
      - source: model_key_encryption_key
        target: /run/secrets/model_key_encryption_key
  worker:
    environment:
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: "/run/secrets/model_key_encryption_key"
    secrets:
      - source: model_key_encryption_key
        target: /run/secrets/model_key_encryption_key
YAML
      if [ "$FB_SCANNER" -eq 1 ]; then
        cat <<'YAML'
  scanner:
    environment:
      PANOPTES_SCANNER_DATABASE_URL: postgresql://panoptes_scanner:${PANOPTES_SCANNER_DB_PASSWORD}@db:5432/${PANOPTES_DB_NAME:-panoptes}
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: "/run/secrets/model_key_encryption_key"
    env_file:
      - ./scanner.env
    secrets:
      - source: model_key_encryption_key
        target: /run/secrets/model_key_encryption_key
YAML
      fi
      cat <<'YAML'
secrets:
  model_key_encryption_key:
    file: "./secrets/model-key-encryption.private"
YAML
    } > "${OVERLAY_FILE}.tmp.$$"
    chmod 0600 "${OVERLAY_FILE}.tmp.$$"
    mv -f "${OVERLAY_FILE}.tmp.$$" "$OVERLAY_FILE"
  fi

  host_compose_finish "$FB_SCANNER" "$FB_PORT"
}

host_compose_finish() {
  FINISH_SCANNER="$1"
  FINISH_PORT="$2"
  (
    cd "$OPT_DIR"
    set -- -f docker-compose.yml
    if grep -q '^COMPOSE_FILE=.*compose\.access\.yaml' .env 2>/dev/null && [ -f compose.access.yaml ]; then
      set -- "$@" -f compose.access.yaml
    fi
    set -- "$@" -f compose.local.yaml
    if [ "$FINISH_SCANNER" -eq 1 ] || grep -q '^COMPOSE_PROFILES=scanner' .env 2>/dev/null; then
      set -- "$@" --profile scanner
    fi
    run_compose_cmd "$@" config -q
    if [ "$OPT_DRY_RUN" -eq 1 ]; then
      log_info "[pass] Compose configuration validated (dry-run skipped pull and launch)."
      return 0
    fi
    run_compose_cmd "$@" pull
    run_compose_cmd "$@" up -d --wait
    if command -v curl >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:${FINISH_PORT}/healthz" >/dev/null 2>&1; then
      log_info "[pass] Panoptes is healthy at http://127.0.0.1:${FINISH_PORT}/healthz"
    else
      log_warn "Services started; verify http://127.0.0.1:${FINISH_PORT}/healthz manually."
    fi
  )
}

run_node_wizard_on_host() {
  WIZARD_PATH="${OPT_DIR}/scripts/install-wizard.mjs"
  set -- "$WIZARD_PATH" --dir "$OPT_DIR" --mode "$DETECTED_MODE" --channel "$OPT_CHANNEL"
  [ "$OPT_NON_INTERACTIVE" -eq 1 ] && set -- "$@" --non-interactive
  [ "$OPT_YES" -eq 1 ] && set -- "$@" --yes
  [ "$OPT_DRY_RUN" -eq 1 ] && set -- "$@" --dry-run
  [ "$OPT_DEMO" -eq 1 ] && set -- "$@" --demo
  [ "$OPT_ENABLE_SCANNER" -eq 1 ] && set -- "$@" --enable-scanner
  [ "$OPT_NUCLEI_PASSIVE" -eq 1 ] && set -- "$@" --enable-nuclei-passive
  [ -n "$OPT_NUCLEI_HOSTS" ] && set -- "$@" --nuclei-hosts "$OPT_NUCLEI_HOSTS"
  [ -n "$OPT_PORT" ] && set -- "$@" --port "$OPT_PORT"
  [ -n "$OPT_CLIENT_PORT" ] && set -- "$@" --client-port "$OPT_CLIENT_PORT"
  [ -n "$OPT_PUBLIC_URL" ] && set -- "$@" --public-url "$OPT_PUBLIC_URL"
  [ -n "$OPT_ACCESS_MODE" ] && set -- "$@" --access-mode "$OPT_ACCESS_MODE"
  [ -n "$OPT_AUTOUPDATE" ] && set -- "$@" --autoupdate "$OPT_AUTOUPDATE"
  [ "$OPT_DAILY_BACKUP" = "yes" ] && set -- "$@" --daily-backup
  [ "$OPT_DAILY_BACKUP" = "no" ] && set -- "$@" --no-daily-backup
  [ "$OPT_MCP_CONFIG" = "yes" ] && set -- "$@" --mcp-config
  [ "$OPT_MCP_CONFIG" = "no" ] && set -- "$@" --no-mcp-config

  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ ! -t 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    node "$@" </dev/tty
  else
    node "$@"
  fi
}

run_container_node_wizard() {
  CTR_IMAGE="${DESK_IMAGE_REPO}:${OPT_CHANNEL}"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    return 1
  fi
  log_info "Host Node.js 24 not found; running interactive setup wizard inside ${CTR_IMAGE}..."
  if ! "$DETECTED_MODE" pull "$CTR_IMAGE" >/dev/null 2>&1; then
    return 1
  fi

  set -- run --rm
  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    set -- "$@" -it
  fi
  set -- "$@" -v "${OPT_DIR}:/install" -w /install --entrypoint node "$CTR_IMAGE" \
    /install/scripts/install-wizard.mjs --dir /install --host-dir "$OPT_DIR" \
    --mode "$DETECTED_MODE" --channel "$OPT_CHANNEL" --no-launch
  [ "$OPT_NON_INTERACTIVE" -eq 1 ] && set -- "$@" --non-interactive
  [ "$OPT_YES" -eq 1 ] && set -- "$@" --yes
  [ "$OPT_DEMO" -eq 1 ] && set -- "$@" --demo
  [ "$OPT_ENABLE_SCANNER" -eq 1 ] && set -- "$@" --enable-scanner
  [ "$OPT_NUCLEI_PASSIVE" -eq 1 ] && set -- "$@" --enable-nuclei-passive
  [ -n "$OPT_NUCLEI_HOSTS" ] && set -- "$@" --nuclei-hosts "$OPT_NUCLEI_HOSTS"
  [ -n "$OPT_PORT" ] && set -- "$@" --port "$OPT_PORT"
  [ -n "$OPT_CLIENT_PORT" ] && set -- "$@" --client-port "$OPT_CLIENT_PORT"
  [ -n "$OPT_PUBLIC_URL" ] && set -- "$@" --public-url "$OPT_PUBLIC_URL"
  [ -n "$OPT_ACCESS_MODE" ] && set -- "$@" --access-mode "$OPT_ACCESS_MODE"
  [ -n "$OPT_AUTOUPDATE" ] && set -- "$@" --autoupdate "$OPT_AUTOUPDATE"
  [ "$OPT_DAILY_BACKUP" = "yes" ] && set -- "$@" --daily-backup
  [ "$OPT_DAILY_BACKUP" = "no" ] && set -- "$@" --no-daily-backup
  [ "$OPT_MCP_CONFIG" = "yes" ] && set -- "$@" --mcp-config
  [ "$OPT_MCP_CONFIG" = "no" ] && set -- "$@" --no-mcp-config

  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ ! -t 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    "$DETECTED_MODE" "$@" </dev/tty
  else
    "$DETECTED_MODE" "$@"
  fi

  LAUNCH_PORT="${OPT_PORT:-8080}"
  if [ -f "${OPT_DIR}/.env" ]; then
    ENV_PORT=$(awk -F= '$1 == "PANOPTES_PORT" { print $2; exit }' "${OPT_DIR}/.env" 2>/dev/null || true)
    if [ -n "$ENV_PORT" ]; then
      LAUNCH_PORT="$ENV_PORT"
    fi
  fi
  host_compose_finish "$OPT_ENABLE_SCANNER" "$LAUNCH_PORT"
}

main() {
  parse_args "$@"
  check_tty
  detect_local_repo
  check_host_node24
  detect_runtime

  log_info "Panoptes Installer"
  log_info "Detected runtime: ${DETECTED_MODE}"
  log_info "Install directory: ${OPT_DIR}"

  if [ "$DETECTED_MODE" = "bare-metal" ]; then
    if [ -z "$OPT_MODE" ]; then
      log_info "No reachable container runtime (docker, podman, nerdctl) was detected."
    fi
    print_bare_metal_prerequisites
    if [ -z "$OPT_MODE" ] && [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
      prompt_tty_line "Continue with Bare-Metal Native Mode? (Y/n)" "Y"
      case "$PROMPT_RESULT" in
        n|N|no|NO)
          log_info "Install a container runtime (Docker, Podman, or nerdctl) or Node.js 24 and re-run install.sh."
          exit 0
          ;;
      esac
    fi

    if [ "$HOST_NODE_OK" -eq 0 ]; then
      log_err "Bare-Metal Native Mode requires Node.js 24 or later. Install Node.js 24 and re-run."
      exit 1
    fi

    if [ ! -f "${OPT_DIR}/package.json" ]; then
      if [ "$OPT_DRY_RUN" -eq 0 ] && command -v git >/dev/null 2>&1 && [ -z "$LOCAL_REPO_DIR" ]; then
        mkdir -p "$(dirname -- "$OPT_DIR")"
        log_info "Cloning ${REPO_GIT_URL} into ${OPT_DIR}..."
        git clone --depth 1 --branch "$OPT_REF" "$REPO_GIT_URL" "$OPT_DIR"
      else
        stage_runtime_bundle
      fi
    fi

    run_node_wizard_on_host
    exit 0
  fi

  # Container runtime path (docker / podman / nerdctl)
  stage_runtime_bundle

  if [ "$HOST_NODE_OK" -eq 1 ]; then
    run_node_wizard_on_host
    exit 0
  fi

  if run_container_node_wizard; then
    exit 0
  fi

  run_posix_fallback_wizard
}

main "$@"
