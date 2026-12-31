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
OPT_DOCTOR=0
OPT_JSON=0
OPT_STRICT=0
OPT_NO_HEALTH=0
OPT_ENV_FILE=""
OPT_BACKUP_DIR=""
OPT_HEALTH_URL=""
OPT_MODE=""
OPT_DIR="${PANOPTES_INSTALL_DIR:-${HOME}/.local/share/panoptes}"
OPT_CHANNEL="${PANOPTES_CHANNEL:-latest}"
OPT_REF="${PANOPTES_INSTALL_REF:-main}"
OPT_ENABLE_SCANNER=0
OPT_NUCLEI_PASSIVE=0
OPT_NUCLEI_HOSTS=""
OPT_PORT=""
OPT_CLIENT_PORT=""
OPT_DB_PORT=""
OPT_PROJECT_NAME=""
OPT_DB_NAME=""
OPT_PUBLIC_URL=""
OPT_ACCESS_MODE=""
OPT_ALLOWED_HOSTS=""
OPT_BIND=""
OPT_VPN_TLS_TEMPLATE=""
OPT_TAILSCALE_AUTH=""
OPT_PROXY_TYPE=""
OPT_PROXY_AUTH=""
OPT_TRUSTED_PROXY_IPS=""
OPT_TRUSTED_PROXY_EMAILS=""
OPT_TRUSTED_PROXY_DOMAINS=""
OPT_TRUSTED_PROXY_REQUIRED_GROUP=""
OPT_TRUSTED_PROXY_EMAIL_HEADER=""
OPT_TRUSTED_PROXY_NAME_HEADER=""
OPT_TRUSTED_PROXY_GROUPS_HEADER=""
OPT_CF_TEAM=""
OPT_CF_AUD=""
OPT_CF_EMAILS=""
OPT_OIDC_PRESET=""
OPT_OIDC_ISSUER=""
OPT_OIDC_CLIENT_ID=""
OPT_OIDC_SECRET_FILE=""
OPT_OIDC_ALLOWED_DOMAINS=""
OPT_OIDC_ALLOWED_EMAILS=""
OPT_OIDC_ADMIN_GROUPS=""
OPT_OIDC_SCOPES=""
OPT_OIDC_LABEL=""
OPT_BOOTSTRAP_ADMIN=0
OPT_ADMIN_EMAIL=""
OPT_ADMIN_NAME=""
OPT_ADMIN_PASSWORD_FILE=""
OPT_K8S_NAMESPACE=""
OPT_K8S_RELEASE=""
OPT_K8S_DB_MODE=""
OPT_K8S_CNPG_CLUSTER=""
OPT_K8S_CNPG_NAMESPACE=""
OPT_K8S_DB_HOST=""
OPT_K8S_DB_CIDR=""
OPT_K8S_INGRESS_CLASS=""
OPT_K8S_INGRESS_NS=""
OPT_K8S_EXTERNAL_TLS=""
OPT_K8S_EGRESS_CIDRS=""
OPT_K8S_IPV6_EGRESS=""
OPT_K8S_STORAGE_SIZE=""
OPT_K8S_VALUES_OUT=""
OPT_GATEWAY_JWT_PROVIDER=""
OPT_GATEWAY_JWT_HEADER=""
OPT_GATEWAY_JWT_JWKS_URL=""
OPT_GATEWAY_JWT_ISSUER=""
OPT_GATEWAY_JWT_AUDIENCE=""
OPT_GATEWAY_JWT_AWS_REGION=""
OPT_GATEWAY_JWT_AWS_SIGNER=""
OPT_GATEWAY_JWT_EMAILS=""
OPT_GATEWAY_JWT_DOMAINS=""
OPT_AI_PROVIDER=""
OPT_AI_KEY_FILE=""
OPT_OLLAMA_URL=""
OPT_LLAMACPP_URL=""
OPT_LITELLM_URL=""
OPT_LITELLM_PRIVATE_NETWORK=""
OPT_LITELLM_INSECURE_HTTP=""
OPT_DAILY_CAP=""
OPT_MONTHLY_CAP=""
OPT_ZDR=""
OPT_AUTOUPDATE=""
OPT_DAILY_BACKUP=""
OPT_MCP_CONFIG=""

DETECTED_MODE=""
DETECTED_COMPOSE_KIND=""
LOCAL_REPO_DIR=""
TTY_AVAILABLE=0
HOST_NODE_OK=0
CURRENT_DL_TMP=""

cleanup_tmp() {
  if [ -n "$CURRENT_DL_TMP" ] && [ -e "$CURRENT_DL_TMP" ]; then
    rm -f "$CURRENT_DL_TMP"
  fi
}

trap cleanup_tmp EXIT INT TERM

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
  --doctor                   Run operator diagnostic checks (scripts/doctor.mjs)
  --json                     Emit JSON output (for --doctor or wizard summary)
  --strict                   With --doctor, exit 1 on any WARN as well as FAIL
  --no-health                With --doctor, skip local /healthz probe
  --env-file <path>          With --doctor, override .env path
  --backup-dir <path>        With --doctor, override backup directory
  --health-url <url>         With --doctor, override /healthz URL
  --mode <runtime>           docker | podman | nerdctl | bare-metal | kubernetes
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
  --db-port <1-65535>        Loopback PostgreSQL port (default: 55432; published only with compose.db-loopback.yaml)
  --project-name <name>      Compose project name (default: panoptes)
  --db-name <name>           PostgreSQL database name (default: panoptes)
  --public-url <url>         Public origin URL
  --access-mode <mode>       localhost | tailscale | cloudflare-access | reverse-proxy | oidc | gateway-jwt | vpn-lan
  --allowed-hosts <hosts>    Comma-separated extra allowed Host headers
  --bind <ip>                Explicit host bind address for vpn-lan mode
  --vpn-tls-template <type>  none | caddy | nginx (internal TLS template for vpn-lan)
  --tailscale-auth <mode>    tailscale-identity | builtin
  --proxy-type <type>        caddy | nginx | traefik | pangolin | haproxy
  --proxy-auth <mode>        builtin | authelia | authentik | oauth2-proxy | custom
  --trusted-proxy-ips <cidr> Comma-separated trusted proxy peer IPv4/IPv6 CIDRs
  --trusted-proxy-emails <e> Comma-separated approved emails for trusted-proxy / Tailscale
  --trusted-proxy-domains <d> Comma-separated approved domains for trusted-proxy / Tailscale
  --trusted-proxy-required-group <g> Exact required group name
  --trusted-proxy-email-header <h>   Custom email header (for --proxy-auth custom)
  --trusted-proxy-name-header <h>    Optional custom display name header
  --trusted-proxy-groups-header <h>  Optional custom groups header
  --cf-team <domain>         Cloudflare Access team domain or issuer URL
  --cf-aud <hex64>           Cloudflare Access 64-hex application AUD tag
  --cf-emails <emails>       Comma-separated approved Cloudflare Access emails
  --oidc-preset <name>       OIDC preset: authentik | authelia | keycloak | okta | google | entra | generic
  --oidc-issuer <url>        OIDC HTTPS issuer URL (origin or IdP path)
  --oidc-client-id <id>      OIDC client ID
  --oidc-secret-file <path>  Host file containing OIDC client secret
  --oidc-allowed-domains <d> Comma-separated allowed email domains for OIDC
  --oidc-allowed-emails <e>  Comma-separated allowed email addresses for OIDC
  --oidc-admin-groups <g>    Optional comma-separated OIDC groups for admin role
  --oidc-scopes <scopes>     Optional space-separated OIDC scopes (must include openid)
  --oidc-label <label>       Optional OIDC button label (default: preset name or SSO)
  --gateway-jwt-provider <p> pomerium | google-iap | aws-alb | custom-jwt
  --gateway-jwt-header <h>   Explicit JWT header name (for custom-jwt)
  --gateway-jwt-jwks-url <u> HTTPS JWKS URL
  --gateway-jwt-issuer <i>   Expected JWT issuer (iss)
  --gateway-jwt-audience <a> Expected JWT audience (aud)
  --gateway-jwt-aws-region <r> AWS region for aws-alb
  --gateway-jwt-aws-signer <arn> AWS ALB ARN signer pin for aws-alb
  --gateway-jwt-emails <e>   Comma-separated approved emails for gateway-jwt
  --gateway-jwt-domains <d>  Comma-separated approved domains for gateway-jwt
  --ai-provider <name>       none | openrouter | anthropic | openai | gemini | ollama | llamacpp | litellm
  --ai-key-file <path>       Host file containing LLM provider API key
  --ollama-url <url>         Local Ollama endpoint URL
  --llamacpp-url <url>       Local llama.cpp (llama-server) endpoint URL
  --litellm-url <url>        LiteLLM AI gateway base URL (a path is fine)
  --litellm-private-network  The gateway name resolves to a private address
  --litellm-insecure-http    Allow plain HTTP to a gateway on a private network
  --daily-cap <usd>          Daily AI spend cap preference (0-100)
  --monthly-cap <usd>        Monthly AI spend cap preference (0-100)
  --zdr / --no-zdr           Zero Data Retention routing preference
  --autoupdate <mode>        latest | main | nightly | manual
  --daily-backup             Enable daily local backup timer
  --no-daily-backup          Disable daily local backup timer
  --mcp-config               Generate redacted mcp-quickstart.json
  --no-mcp-config            Skip mcp-quickstart.json generation
  --bootstrap-admin          Bootstrap local admin safely via --password-stdin
  --admin-email <email>      Initial local admin email (for --bootstrap-admin)
  --admin-name <name>        Initial local admin display name
  --admin-password-file <p>  File containing admin password (piped to stdin, never argv)
  --k8s-namespace <ns>       Kubernetes namespace (for --mode kubernetes)
  --k8s-release <name>       Helm release name (for --mode kubernetes)
  --k8s-db-mode <mode>       Kubernetes DB: bundled | cnpg | external
  --k8s-cnpg-cluster <name>  CloudNativePG cluster name
  --k8s-cnpg-namespace <ns>  CloudNativePG namespace
  --k8s-db-host <host>       External PostgreSQL hostname
  --k8s-db-cidr <cidrs>      External PostgreSQL NetworkPolicy CIDRs
  --k8s-ingress-class <cls>  Kubernetes Ingress className
  --k8s-ingress-ns <ns>      Ingress controller namespace selector
  --k8s-external-tls         External proxy terminates TLS (ingress.tls: [])
  --no-k8s-external-tls      Cluster-managed TLS secret on Ingress
  --k8s-egress-cidrs <cidrs> Pin networkPolicy.externalHttpsEgressCidrs
  --k8s-ipv6-egress          Emit IPv6 egress NetworkPolicy rules
  --no-k8s-ipv6-egress       Disable IPv6 egress NetworkPolicy rules
  --k8s-storage-size <size>  Bundled Postgres PVC size (default: 20Gi)
  --k8s-values-out <path>    Output path for panoptes-values.yaml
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
      --doctor)
        OPT_DOCTOR=1
        ;;
      --json)
        OPT_JSON=1
        ;;
      --strict)
        OPT_STRICT=1
        ;;
      --no-health)
        OPT_NO_HEALTH=1
        ;;
      --env-file)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --env-file."; exit 2; }
        OPT_ENV_FILE="$1"
        ;;
      --env-file=*)
        OPT_ENV_FILE="${1#*=}"
        ;;
      --backup-dir)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --backup-dir."; exit 2; }
        OPT_BACKUP_DIR="$1"
        ;;
      --backup-dir=*)
        OPT_BACKUP_DIR="${1#*=}"
        ;;
      --health-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --health-url."; exit 2; }
        OPT_HEALTH_URL="$1"
        ;;
      --health-url=*)
        OPT_HEALTH_URL="${1#*=}"
        ;;
      --bootstrap-admin)
        OPT_BOOTSTRAP_ADMIN=1
        ;;
      --admin-email)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --admin-email."; exit 2; }
        OPT_ADMIN_EMAIL="$1"
        ;;
      --admin-email=*)
        OPT_ADMIN_EMAIL="${1#*=}"
        ;;
      --admin-name)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --admin-name."; exit 2; }
        OPT_ADMIN_NAME="$1"
        ;;
      --admin-name=*)
        OPT_ADMIN_NAME="${1#*=}"
        ;;
      --admin-password-file)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --admin-password-file."; exit 2; }
        OPT_ADMIN_PASSWORD_FILE="$1"
        ;;
      --admin-password-file=*)
        OPT_ADMIN_PASSWORD_FILE="${1#*=}"
        ;;
      --k8s-namespace)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-namespace."; exit 2; }
        OPT_K8S_NAMESPACE="$1"
        ;;
      --k8s-namespace=*)
        OPT_K8S_NAMESPACE="${1#*=}"
        ;;
      --k8s-release)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-release."; exit 2; }
        OPT_K8S_RELEASE="$1"
        ;;
      --k8s-release=*)
        OPT_K8S_RELEASE="${1#*=}"
        ;;
      --k8s-db-mode)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-db-mode."; exit 2; }
        OPT_K8S_DB_MODE="$1"
        ;;
      --k8s-db-mode=*)
        OPT_K8S_DB_MODE="${1#*=}"
        ;;
      --k8s-cnpg-cluster)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-cnpg-cluster."; exit 2; }
        OPT_K8S_CNPG_CLUSTER="$1"
        ;;
      --k8s-cnpg-cluster=*)
        OPT_K8S_CNPG_CLUSTER="${1#*=}"
        ;;
      --k8s-cnpg-namespace)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-cnpg-namespace."; exit 2; }
        OPT_K8S_CNPG_NAMESPACE="$1"
        ;;
      --k8s-cnpg-namespace=*)
        OPT_K8S_CNPG_NAMESPACE="${1#*=}"
        ;;
      --k8s-db-host)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-db-host."; exit 2; }
        OPT_K8S_DB_HOST="$1"
        ;;
      --k8s-db-host=*)
        OPT_K8S_DB_HOST="${1#*=}"
        ;;
      --k8s-db-cidr)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-db-cidr."; exit 2; }
        OPT_K8S_DB_CIDR="$1"
        ;;
      --k8s-db-cidr=*)
        OPT_K8S_DB_CIDR="${1#*=}"
        ;;
      --k8s-ingress-class)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-ingress-class."; exit 2; }
        OPT_K8S_INGRESS_CLASS="$1"
        ;;
      --k8s-ingress-class=*)
        OPT_K8S_INGRESS_CLASS="${1#*=}"
        ;;
      --k8s-ingress-ns)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-ingress-ns."; exit 2; }
        OPT_K8S_INGRESS_NS="$1"
        ;;
      --k8s-ingress-ns=*)
        OPT_K8S_INGRESS_NS="${1#*=}"
        ;;
      --k8s-external-tls)
        OPT_K8S_EXTERNAL_TLS="yes"
        ;;
      --no-k8s-external-tls)
        OPT_K8S_EXTERNAL_TLS="no"
        ;;
      --k8s-egress-cidrs)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-egress-cidrs."; exit 2; }
        OPT_K8S_EGRESS_CIDRS="$1"
        ;;
      --k8s-egress-cidrs=*)
        OPT_K8S_EGRESS_CIDRS="${1#*=}"
        ;;
      --k8s-ipv6-egress)
        OPT_K8S_IPV6_EGRESS="yes"
        ;;
      --no-k8s-ipv6-egress)
        OPT_K8S_IPV6_EGRESS="no"
        ;;
      --k8s-storage-size)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-storage-size."; exit 2; }
        OPT_K8S_STORAGE_SIZE="$1"
        ;;
      --k8s-storage-size=*)
        OPT_K8S_STORAGE_SIZE="${1#*=}"
        ;;
      --k8s-values-out)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --k8s-values-out."; exit 2; }
        OPT_K8S_VALUES_OUT="$1"
        ;;
      --k8s-values-out=*)
        OPT_K8S_VALUES_OUT="${1#*=}"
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
      --zdr)
        OPT_ZDR="yes"
        ;;
      --no-zdr)
        OPT_ZDR="no"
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
      --db-port)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --db-port."; exit 2; }
        OPT_DB_PORT="$1"
        ;;
      --db-port=*)
        OPT_DB_PORT="${1#*=}"
        ;;
      --project-name)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --project-name."; exit 2; }
        OPT_PROJECT_NAME="$1"
        ;;
      --project-name=*)
        OPT_PROJECT_NAME="${1#*=}"
        ;;
      --db-name)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --db-name."; exit 2; }
        OPT_DB_NAME="$1"
        ;;
      --db-name=*)
        OPT_DB_NAME="${1#*=}"
        ;;
      --allowed-hosts)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --allowed-hosts."; exit 2; }
        OPT_ALLOWED_HOSTS="$1"
        ;;
      --allowed-hosts=*)
        OPT_ALLOWED_HOSTS="${1#*=}"
        ;;
      --bind)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --bind."; exit 2; }
        OPT_BIND="$1"
        ;;
      --bind=*)
        OPT_BIND="${1#*=}"
        ;;
      --vpn-tls-template)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --vpn-tls-template."; exit 2; }
        OPT_VPN_TLS_TEMPLATE="$1"
        ;;
      --vpn-tls-template=*)
        OPT_VPN_TLS_TEMPLATE="${1#*=}"
        ;;
      --tailscale-auth)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --tailscale-auth."; exit 2; }
        OPT_TAILSCALE_AUTH="$1"
        ;;
      --tailscale-auth=*)
        OPT_TAILSCALE_AUTH="${1#*=}"
        ;;
      --proxy-type)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --proxy-type."; exit 2; }
        OPT_PROXY_TYPE="$1"
        ;;
      --proxy-type=*)
        OPT_PROXY_TYPE="${1#*=}"
        ;;
      --proxy-auth)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --proxy-auth."; exit 2; }
        OPT_PROXY_AUTH="$1"
        ;;
      --proxy-auth=*)
        OPT_PROXY_AUTH="${1#*=}"
        ;;
      --trusted-proxy-ips)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-ips."; exit 2; }
        OPT_TRUSTED_PROXY_IPS="$1"
        ;;
      --trusted-proxy-ips=*)
        OPT_TRUSTED_PROXY_IPS="${1#*=}"
        ;;
      --trusted-proxy-emails)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-emails."; exit 2; }
        OPT_TRUSTED_PROXY_EMAILS="$1"
        ;;
      --trusted-proxy-emails=*)
        OPT_TRUSTED_PROXY_EMAILS="${1#*=}"
        ;;
      --trusted-proxy-domains)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-domains."; exit 2; }
        OPT_TRUSTED_PROXY_DOMAINS="$1"
        ;;
      --trusted-proxy-domains=*)
        OPT_TRUSTED_PROXY_DOMAINS="${1#*=}"
        ;;
      --trusted-proxy-required-group)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-required-group."; exit 2; }
        OPT_TRUSTED_PROXY_REQUIRED_GROUP="$1"
        ;;
      --trusted-proxy-required-group=*)
        OPT_TRUSTED_PROXY_REQUIRED_GROUP="${1#*=}"
        ;;
      --trusted-proxy-email-header)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-email-header."; exit 2; }
        OPT_TRUSTED_PROXY_EMAIL_HEADER="$1"
        ;;
      --trusted-proxy-email-header=*)
        OPT_TRUSTED_PROXY_EMAIL_HEADER="${1#*=}"
        ;;
      --trusted-proxy-name-header)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-name-header."; exit 2; }
        OPT_TRUSTED_PROXY_NAME_HEADER="$1"
        ;;
      --trusted-proxy-name-header=*)
        OPT_TRUSTED_PROXY_NAME_HEADER="${1#*=}"
        ;;
      --trusted-proxy-groups-header)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --trusted-proxy-groups-header."; exit 2; }
        OPT_TRUSTED_PROXY_GROUPS_HEADER="$1"
        ;;
      --trusted-proxy-groups-header=*)
        OPT_TRUSTED_PROXY_GROUPS_HEADER="${1#*=}"
        ;;
      --cf-team)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --cf-team."; exit 2; }
        OPT_CF_TEAM="$1"
        ;;
      --cf-team=*)
        OPT_CF_TEAM="${1#*=}"
        ;;
      --cf-aud)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --cf-aud."; exit 2; }
        OPT_CF_AUD="$1"
        ;;
      --cf-aud=*)
        OPT_CF_AUD="${1#*=}"
        ;;
      --cf-emails)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --cf-emails."; exit 2; }
        OPT_CF_EMAILS="$1"
        ;;
      --cf-emails=*)
        OPT_CF_EMAILS="${1#*=}"
        ;;
      --oidc-preset)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-preset."; exit 2; }
        OPT_OIDC_PRESET="$1"
        ;;
      --oidc-preset=*)
        OPT_OIDC_PRESET="${1#*=}"
        ;;
      --oidc-issuer)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-issuer."; exit 2; }
        OPT_OIDC_ISSUER="$1"
        ;;
      --oidc-issuer=*)
        OPT_OIDC_ISSUER="${1#*=}"
        ;;
      --oidc-client-id)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-client-id."; exit 2; }
        OPT_OIDC_CLIENT_ID="$1"
        ;;
      --oidc-client-id=*)
        OPT_OIDC_CLIENT_ID="${1#*=}"
        ;;
      --oidc-secret-file)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-secret-file."; exit 2; }
        OPT_OIDC_SECRET_FILE="$1"
        ;;
      --oidc-secret-file=*)
        OPT_OIDC_SECRET_FILE="${1#*=}"
        ;;
      --oidc-allowed-domains)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-allowed-domains."; exit 2; }
        OPT_OIDC_ALLOWED_DOMAINS="$1"
        ;;
      --oidc-allowed-domains=*)
        OPT_OIDC_ALLOWED_DOMAINS="${1#*=}"
        ;;
      --oidc-allowed-emails)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-allowed-emails."; exit 2; }
        OPT_OIDC_ALLOWED_EMAILS="$1"
        ;;
      --oidc-allowed-emails=*)
        OPT_OIDC_ALLOWED_EMAILS="${1#*=}"
        ;;
      --oidc-admin-groups)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-admin-groups."; exit 2; }
        OPT_OIDC_ADMIN_GROUPS="$1"
        ;;
      --oidc-admin-groups=*)
        OPT_OIDC_ADMIN_GROUPS="${1#*=}"
        ;;
      --oidc-scopes)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-scopes."; exit 2; }
        OPT_OIDC_SCOPES="$1"
        ;;
      --oidc-scopes=*)
        OPT_OIDC_SCOPES="${1#*=}"
        ;;
      --oidc-label)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --oidc-label."; exit 2; }
        OPT_OIDC_LABEL="$1"
        ;;
      --oidc-label=*)
        OPT_OIDC_LABEL="${1#*=}"
        ;;
      --gateway-jwt-provider)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-provider."; exit 2; }
        OPT_GATEWAY_JWT_PROVIDER="$1"
        ;;
      --gateway-jwt-provider=*)
        OPT_GATEWAY_JWT_PROVIDER="${1#*=}"
        ;;
      --gateway-jwt-header)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-header."; exit 2; }
        OPT_GATEWAY_JWT_HEADER="$1"
        ;;
      --gateway-jwt-header=*)
        OPT_GATEWAY_JWT_HEADER="${1#*=}"
        ;;
      --gateway-jwt-jwks-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-jwks-url."; exit 2; }
        OPT_GATEWAY_JWT_JWKS_URL="$1"
        ;;
      --gateway-jwt-jwks-url=*)
        OPT_GATEWAY_JWT_JWKS_URL="${1#*=}"
        ;;
      --gateway-jwt-issuer)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-issuer."; exit 2; }
        OPT_GATEWAY_JWT_ISSUER="$1"
        ;;
      --gateway-jwt-issuer=*)
        OPT_GATEWAY_JWT_ISSUER="${1#*=}"
        ;;
      --gateway-jwt-audience)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-audience."; exit 2; }
        OPT_GATEWAY_JWT_AUDIENCE="$1"
        ;;
      --gateway-jwt-audience=*)
        OPT_GATEWAY_JWT_AUDIENCE="${1#*=}"
        ;;
      --gateway-jwt-aws-region)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-aws-region."; exit 2; }
        OPT_GATEWAY_JWT_AWS_REGION="$1"
        ;;
      --gateway-jwt-aws-region=*)
        OPT_GATEWAY_JWT_AWS_REGION="${1#*=}"
        ;;
      --gateway-jwt-aws-signer)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-aws-signer."; exit 2; }
        OPT_GATEWAY_JWT_AWS_SIGNER="$1"
        ;;
      --gateway-jwt-aws-signer=*)
        OPT_GATEWAY_JWT_AWS_SIGNER="${1#*=}"
        ;;
      --gateway-jwt-emails)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-emails."; exit 2; }
        OPT_GATEWAY_JWT_EMAILS="$1"
        ;;
      --gateway-jwt-emails=*)
        OPT_GATEWAY_JWT_EMAILS="${1#*=}"
        ;;
      --gateway-jwt-domains)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --gateway-jwt-domains."; exit 2; }
        OPT_GATEWAY_JWT_DOMAINS="$1"
        ;;
      --gateway-jwt-domains=*)
        OPT_GATEWAY_JWT_DOMAINS="${1#*=}"
        ;;
      --ai-provider)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --ai-provider."; exit 2; }
        OPT_AI_PROVIDER="$1"
        ;;
      --ai-provider=*)
        OPT_AI_PROVIDER="${1#*=}"
        ;;
      --ai-key-file)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --ai-key-file."; exit 2; }
        OPT_AI_KEY_FILE="$1"
        ;;
      --ai-key-file=*)
        OPT_AI_KEY_FILE="${1#*=}"
        ;;
      --ollama-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --ollama-url."; exit 2; }
        OPT_OLLAMA_URL="$1"
        ;;
      --ollama-url=*)
        OPT_OLLAMA_URL="${1#*=}"
        ;;
      --llamacpp-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --llamacpp-url."; exit 2; }
        OPT_LLAMACPP_URL="$1"
        ;;
      --llamacpp-url=*)
        OPT_LLAMACPP_URL="${1#*=}"
        ;;
      --litellm-url)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --litellm-url."; exit 2; }
        OPT_LITELLM_URL="$1"
        ;;
      --litellm-url=*)
        OPT_LITELLM_URL="${1#*=}"
        ;;
      --litellm-private-network)
        OPT_LITELLM_PRIVATE_NETWORK="yes"
        ;;
      --litellm-insecure-http)
        OPT_LITELLM_INSECURE_HTTP="yes"
        ;;
      --daily-cap)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --daily-cap."; exit 2; }
        OPT_DAILY_CAP="$1"
        ;;
      --daily-cap=*)
        OPT_DAILY_CAP="${1#*=}"
        ;;
      --monthly-cap)
        shift
        [ "$#" -gt 0 ] || { log_err "Missing value for --monthly-cap."; exit 2; }
        OPT_MONTHLY_CAP="$1"
        ;;
      --monthly-cap=*)
        OPT_MONTHLY_CAP="${1#*=}"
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
      docker|podman|nerdctl|bare-metal|kubernetes) ;;
      *)
        log_err "Unsupported --mode: $OPT_MODE (choose docker, podman, nerdctl, bare-metal, or kubernetes)."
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
      bare-metal|kubernetes) DETECTED_COMPOSE_KIND="none" ;;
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
  CURRENT_DL_TMP="$DL_TMP"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$DL_URL" -o "$DL_TMP"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --secure-protocol=TLSv1_2 -qO "$DL_TMP" "$DL_URL"
  else
    log_err "Neither curl nor wget is available to fetch Panoptes files."
    exit 1
  fi
  mv -f "$DL_TMP" "$DL_DEST"
  CURRENT_DL_TMP=""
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

  # Going back to PostgreSQL 17 after a database upgrade needs the Compose file that ran it.
  if grep -q '^ *image: postgres:17@' "${OPT_DIR}/docker-compose.yml" 2>/dev/null; then
    cp -p "${OPT_DIR}/docker-compose.yml" "${OPT_DIR}/docker-compose.postgres17.yml"
  fi

  for BUNDLE_FILE in \
    docker-compose.yml \
    compose.db-loopback.yaml \
    compose.models.yaml \
    compose.litellm.yaml \
    compose.scanner.yaml \
    compose.access.yaml \
    scripts/entrypoint.mjs \
    scripts/install-wizard.mjs \
    scripts/doctor.mjs \
    scripts/autoupdate.mjs \
    scripts/backup.mjs \
    scripts/restore.mjs \
    scripts/db-upgrade.mjs \
    scripts/demo-seed.mjs \
    scripts/panoptes-cli.mjs \
    scripts/panoptes-dogfood.mjs \
    infra/systemd/panoptes-autoupdate.service \
    infra/systemd/panoptes-autoupdate.timer; do
    stage_one_file "$BUNDLE_FILE"
  done

  if [ -n "$LOCAL_REPO_DIR" ] && [ -d "${LOCAL_REPO_DIR}/packages/db/migrations" ]; then
    mkdir -p "${OPT_DIR}/packages/db/migrations"
    for MIG_FILE in "${LOCAL_REPO_DIR}/packages/db/migrations"/*.sql; do
      [ -f "$MIG_FILE" ] || continue
      stage_one_file "packages/db/migrations/$(basename -- "$MIG_FILE")"
    done
  fi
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
      cat <<YAML
# Host-local Panoptes overlay (mode 0600).
services:
  migrate:
    environment:
      PANOPTES_SCANNER_DB_PASSWORD: \${PANOPTES_SCANNER_DB_PASSWORD:-}
  api:
    environment:
      PANOPTES_PORT: "${FB_PORT}"
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: "/run/secrets/model_key_encryption_key"
    ports: !override
      - "127.0.0.1:${FB_PORT}:${FB_PORT}"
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

# Prints the compose command for this runtime, for messages the operator can paste.
compose_command_text() {
  case "$DETECTED_COMPOSE_KIND" in
    podman-compose-plugin) printf 'podman compose' ;;
    podman-compose-standalone) printf 'podman-compose' ;;
    nerdctl-compose-plugin) printf 'nerdctl compose' ;;
    *) printf 'docker compose' ;;
  esac
}

shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# The address is loopback, so a proxy set in the environment must not get the request.
probe_healthz() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --noproxy '*' --max-time 5 "$1" >/dev/null 2>&1
  else
    http_proxy='' HTTP_PROXY='' wget -q -t 1 -T 5 -O /dev/null "$1" >/dev/null 2>&1
  fi
}

# Returns 0 when healthy, 1 when it never answers, and 2 when this host has no HTTP client.
wait_for_healthz() {
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    return 2
  fi
  HEALTH_TRIES=45
  while [ "$HEALTH_TRIES" -gt 0 ]; do
    if probe_healthz "$1"; then
      return 0
    fi
    HEALTH_TRIES=$((HEALTH_TRIES - 1))
    sleep 2
  done
  return 1
}

warn_admin_not_created() {
  ADMIN_PASSWORD_PATH="${OPT_ADMIN_PASSWORD_FILE:-/path/to/admin-password-file}"
  case "$ADMIN_PASSWORD_PATH" in
    /*) ;;
    *) ADMIN_PASSWORD_PATH="$(pwd)/${ADMIN_PASSWORD_PATH}" ;;
  esac
  log_warn "--bootstrap-admin needs Node.js 24 on this host, so no administrator was created. Run this in ${OPT_DIR}:"
  log_warn "  $(compose_command_text) exec -T api node /opt/desk/api/bin/admin-create.js --email $(shell_quote "${OPT_ADMIN_EMAIL:-owner@example.com}") --name $(shell_quote "${OPT_ADMIN_NAME:-Desk owner}") --password-stdin < $(shell_quote "$ADMIN_PASSWORD_PATH")"
}

# Prints one value from the .env in the install directory, or nothing. Like Compose, it accepts an
# export prefix, a quoted value and a trailing comment, and the last line wins.
saved_env_value() {
  awk -v key="$1" '
    { sub(/\r$/, ""); sub(/^[ \t]*(export[ \t]+)?/, "") }
    index($0, "=") > 0 {
      name = substr($0, 1, index($0, "=") - 1)
      sub(/[ \t]+$/, "", name)
      if (name != key) next
      value = substr($0, index($0, "=") + 1)
      trimmed = value
      sub(/^[ \t]+/, "", trimmed)
      quote = substr(trimmed, 1, 1)
      rest = substr(trimmed, 2)
      if ((quote == "\"" || quote == "\047") && index(rest, quote) > 0) {
        value = substr(rest, 1, index(rest, quote) - 1)
      } else {
        sub(/[ \t]+#.*$/, "", value)
        sub(/^[ \t]+/, "", value)
        sub(/[ \t]+$/, "", value)
      }
    }
    END { print value }
  ' "${OPT_DIR}/.env" 2>/dev/null || true
}

# Call this as a plain command. POSIX sh ignores set -e inside an if condition and beside && or ||,
# so a failed pull or start would look like a finished install.
host_compose_finish() {
  FINISH_SCANNER="$1"
  FINISH_PORT="$2"
  # An existing .env is never rewritten, so its settings are the ones the desk uses.
  SAVED_PORT=$(saved_env_value PANOPTES_PORT)
  case "$SAVED_PORT" in
    *[!0-9]*) SAVED_PORT='' ;;
  esac
  SAVED_FILES=$(saved_env_value COMPOSE_FILE)
  SAVED_PROFILES=$(saved_env_value COMPOSE_PROFILES)
  FINISH_HEALTH_URL="http://127.0.0.1:${SAVED_PORT:-$FINISH_PORT}/healthz"
  (
    cd "$OPT_DIR"
    # Split the saved lists on their own separator only, without expanding any pattern in them.
    set -f
    set --
    SAVED_IFS=$IFS
    IFS=:
    for COMPOSE_PART in ${SAVED_FILES:-docker-compose.yml}; do
      [ -z "$COMPOSE_PART" ] || set -- "$@" -f "$COMPOSE_PART"
    done
    case ":${SAVED_FILES}:" in
      *:compose.local.yaml:*) ;;
      *) set -- "$@" -f compose.local.yaml ;;
    esac
    IFS=,
    for COMPOSE_PART in $SAVED_PROFILES; do
      [ -z "$COMPOSE_PART" ] || set -- "$@" --profile "$COMPOSE_PART"
    done
    IFS=$SAVED_IFS
    set +f
    case ",${SAVED_PROFILES}," in
      *,scanner,*) ;;
      *) [ "$FINISH_SCANNER" -eq 0 ] || set -- "$@" --profile scanner ;;
    esac
    run_compose_cmd "$@" config -q
    if [ "$OPT_DRY_RUN" -eq 1 ]; then
      log_info "[pass] Compose configuration validated (dry-run skipped pull and launch)."
      return 0
    fi
    run_compose_cmd "$@" pull
    # Keep this check the same as UPGRADE_CHECK in scripts/db-upgrade.mjs.
    if run_compose_cmd "$@" run --rm --no-deps -T --entrypoint sh db -c \
      '[ -s /var/lib/postgresql/PG_VERSION ] && [ ! -s /var/lib/postgresql/19/docker/PG_VERSION ]' \
      >/dev/null 2>&1; then
      log_err "This installation still holds PostgreSQL 17 data. Nothing was restarted. Before you start any service in ${OPT_DIR}, do one of these:"
      log_err "  Upgrade: install Node.js 24 or later, run node scripts/db-upgrade.mjs, then docker compose up -d --wait."
      if [ -f docker-compose.postgres17.yml ]; then
        log_err "  Stay on PostgreSQL 17: cp docker-compose.postgres17.yml docker-compose.yml, then docker compose up -d --wait."
      fi
      exit 1
    fi
    if [ "$DETECTED_COMPOSE_KIND" = "docker-compose-plugin" ] ||
       run_compose_cmd up --help 2>/dev/null | grep -q -- '--wait'; then
      run_compose_cmd "$@" up -d --wait
    else
      run_compose_cmd "$@" up -d
    fi
    HEALTH_RESULT=0
    wait_for_healthz "$FINISH_HEALTH_URL" || HEALTH_RESULT=$?
    case "$HEALTH_RESULT" in
      0) log_info "[pass] Panoptes is healthy at ${FINISH_HEALTH_URL}" ;;
      2) log_warn "Services started. Health was not checked, because this host has neither curl nor wget. Open ${FINISH_HEALTH_URL} to check it." ;;
      *)
        log_err "Panoptes did not become healthy at ${FINISH_HEALTH_URL}. To see why, run this in ${OPT_DIR}: $(compose_command_text) logs migrate api worker"
        exit 1
        ;;
    esac
    if [ "$OPT_DEMO" -eq 1 ]; then
      run_compose_cmd "$@" exec -T -e PANOPTES_DEMO_SEED=true api node /opt/desk/api/bin/demo-seed.js
    fi
  )
  if [ "$OPT_DRY_RUN" -eq 0 ] && [ "$OPT_BOOTSTRAP_ADMIN" -eq 1 ]; then
    warn_admin_not_created
  fi
}

run_doctor_on_host() {
  if [ "$HOST_NODE_OK" -eq 0 ]; then
    log_err "Operator doctor (--doctor) requires Node.js 24 or later."
    exit 1
  fi
  DOCTOR_SCRIPT=""
  if [ -f "${OPT_DIR}/scripts/doctor.mjs" ]; then
    DOCTOR_SCRIPT="${OPT_DIR}/scripts/doctor.mjs"
  elif [ -n "$LOCAL_REPO_DIR" ] && [ -f "${LOCAL_REPO_DIR}/scripts/doctor.mjs" ]; then
    DOCTOR_SCRIPT="${LOCAL_REPO_DIR}/scripts/doctor.mjs"
  else
    mkdir -p "${OPT_DIR}/scripts"
    stage_one_file "scripts/entrypoint.mjs"
    stage_one_file "scripts/doctor.mjs"
    DOCTOR_SCRIPT="${OPT_DIR}/scripts/doctor.mjs"
  fi
  set -- "$DOCTOR_SCRIPT" --dir "$OPT_DIR"
  [ "$OPT_JSON" -eq 1 ] && set -- "$@" --json
  [ "$OPT_STRICT" -eq 1 ] && set -- "$@" --strict
  [ "$OPT_NO_HEALTH" -eq 1 ] && set -- "$@" --no-health
  [ -n "$OPT_ENV_FILE" ] && set -- "$@" --env-file "$OPT_ENV_FILE"
  [ -n "$OPT_BACKUP_DIR" ] && set -- "$@" --backup-dir "$OPT_BACKUP_DIR"
  [ -n "$OPT_HEALTH_URL" ] && set -- "$@" --health-url "$OPT_HEALTH_URL"
  node "$@"
}

run_node_wizard_on_host() {
  WIZARD_PATH="${OPT_DIR}/scripts/install-wizard.mjs"
  set -- "$WIZARD_PATH" --dir "$OPT_DIR" --mode "$DETECTED_MODE" --channel "$OPT_CHANNEL"
  [ "$OPT_NON_INTERACTIVE" -eq 1 ] && set -- "$@" --non-interactive
  [ "$OPT_YES" -eq 1 ] && set -- "$@" --yes
  [ "$OPT_DRY_RUN" -eq 1 ] && set -- "$@" --dry-run
  [ "$OPT_DEMO" -eq 1 ] && set -- "$@" --demo
  [ "$OPT_JSON" -eq 1 ] && set -- "$@" --json
  [ "$OPT_ENABLE_SCANNER" -eq 1 ] && set -- "$@" --enable-scanner
  [ "$OPT_NUCLEI_PASSIVE" -eq 1 ] && set -- "$@" --enable-nuclei-passive
  [ -n "$OPT_NUCLEI_HOSTS" ] && set -- "$@" --nuclei-hosts "$OPT_NUCLEI_HOSTS"
  [ -n "$OPT_PORT" ] && set -- "$@" --port "$OPT_PORT"
  [ -n "$OPT_CLIENT_PORT" ] && set -- "$@" --client-port "$OPT_CLIENT_PORT"
  [ -n "$OPT_DB_PORT" ] && set -- "$@" --db-port "$OPT_DB_PORT"
  [ -n "$OPT_PROJECT_NAME" ] && set -- "$@" --project-name "$OPT_PROJECT_NAME"
  [ -n "$OPT_DB_NAME" ] && set -- "$@" --db-name "$OPT_DB_NAME"
  [ -n "$OPT_PUBLIC_URL" ] && set -- "$@" --public-url "$OPT_PUBLIC_URL"
  [ -n "$OPT_ACCESS_MODE" ] && set -- "$@" --access-mode "$OPT_ACCESS_MODE"
  [ -n "$OPT_ALLOWED_HOSTS" ] && set -- "$@" --allowed-hosts "$OPT_ALLOWED_HOSTS"
  [ -n "$OPT_BIND" ] && set -- "$@" --bind "$OPT_BIND"
  [ -n "$OPT_VPN_TLS_TEMPLATE" ] && set -- "$@" --vpn-tls-template "$OPT_VPN_TLS_TEMPLATE"
  [ -n "$OPT_TAILSCALE_AUTH" ] && set -- "$@" --tailscale-auth "$OPT_TAILSCALE_AUTH"
  [ -n "$OPT_PROXY_TYPE" ] && set -- "$@" --proxy-type "$OPT_PROXY_TYPE"
  [ -n "$OPT_PROXY_AUTH" ] && set -- "$@" --proxy-auth "$OPT_PROXY_AUTH"
  [ -n "$OPT_TRUSTED_PROXY_IPS" ] && set -- "$@" --trusted-proxy-ips "$OPT_TRUSTED_PROXY_IPS"
  [ -n "$OPT_TRUSTED_PROXY_EMAILS" ] && set -- "$@" --trusted-proxy-emails "$OPT_TRUSTED_PROXY_EMAILS"
  [ -n "$OPT_TRUSTED_PROXY_DOMAINS" ] && set -- "$@" --trusted-proxy-domains "$OPT_TRUSTED_PROXY_DOMAINS"
  [ -n "$OPT_TRUSTED_PROXY_REQUIRED_GROUP" ] && set -- "$@" --trusted-proxy-required-group "$OPT_TRUSTED_PROXY_REQUIRED_GROUP"
  [ -n "$OPT_TRUSTED_PROXY_EMAIL_HEADER" ] && set -- "$@" --trusted-proxy-email-header "$OPT_TRUSTED_PROXY_EMAIL_HEADER"
  [ -n "$OPT_TRUSTED_PROXY_NAME_HEADER" ] && set -- "$@" --trusted-proxy-name-header "$OPT_TRUSTED_PROXY_NAME_HEADER"
  [ -n "$OPT_TRUSTED_PROXY_GROUPS_HEADER" ] && set -- "$@" --trusted-proxy-groups-header "$OPT_TRUSTED_PROXY_GROUPS_HEADER"
  [ -n "$OPT_CF_TEAM" ] && set -- "$@" --cf-team "$OPT_CF_TEAM"
  [ -n "$OPT_CF_AUD" ] && set -- "$@" --cf-aud "$OPT_CF_AUD"
  [ -n "$OPT_CF_EMAILS" ] && set -- "$@" --cf-emails "$OPT_CF_EMAILS"
  [ -n "$OPT_OIDC_PRESET" ] && set -- "$@" --oidc-preset "$OPT_OIDC_PRESET"
  [ -n "$OPT_OIDC_ISSUER" ] && set -- "$@" --oidc-issuer "$OPT_OIDC_ISSUER"
  [ -n "$OPT_OIDC_CLIENT_ID" ] && set -- "$@" --oidc-client-id "$OPT_OIDC_CLIENT_ID"
  [ -n "$OPT_OIDC_SECRET_FILE" ] && set -- "$@" --oidc-secret-file "$OPT_OIDC_SECRET_FILE"
  [ -n "$OPT_OIDC_ALLOWED_DOMAINS" ] && set -- "$@" --oidc-allowed-domains "$OPT_OIDC_ALLOWED_DOMAINS"
  [ -n "$OPT_OIDC_ALLOWED_EMAILS" ] && set -- "$@" --oidc-allowed-emails "$OPT_OIDC_ALLOWED_EMAILS"
  [ -n "$OPT_OIDC_ADMIN_GROUPS" ] && set -- "$@" --oidc-admin-groups "$OPT_OIDC_ADMIN_GROUPS"
  [ -n "$OPT_OIDC_SCOPES" ] && set -- "$@" --oidc-scopes "$OPT_OIDC_SCOPES"
  [ -n "$OPT_OIDC_LABEL" ] && set -- "$@" --oidc-label "$OPT_OIDC_LABEL"
  [ "$OPT_BOOTSTRAP_ADMIN" -eq 1 ] && set -- "$@" --bootstrap-admin
  [ -n "$OPT_ADMIN_EMAIL" ] && set -- "$@" --admin-email "$OPT_ADMIN_EMAIL"
  [ -n "$OPT_ADMIN_NAME" ] && set -- "$@" --admin-name "$OPT_ADMIN_NAME"
  [ -n "$OPT_ADMIN_PASSWORD_FILE" ] && set -- "$@" --admin-password-file "$OPT_ADMIN_PASSWORD_FILE"
  [ -n "$OPT_K8S_NAMESPACE" ] && set -- "$@" --k8s-namespace "$OPT_K8S_NAMESPACE"
  [ -n "$OPT_K8S_RELEASE" ] && set -- "$@" --k8s-release "$OPT_K8S_RELEASE"
  [ -n "$OPT_K8S_DB_MODE" ] && set -- "$@" --k8s-db-mode "$OPT_K8S_DB_MODE"
  [ -n "$OPT_K8S_CNPG_CLUSTER" ] && set -- "$@" --k8s-cnpg-cluster "$OPT_K8S_CNPG_CLUSTER"
  [ -n "$OPT_K8S_CNPG_NAMESPACE" ] && set -- "$@" --k8s-cnpg-namespace "$OPT_K8S_CNPG_NAMESPACE"
  [ -n "$OPT_K8S_DB_HOST" ] && set -- "$@" --k8s-db-host "$OPT_K8S_DB_HOST"
  [ -n "$OPT_K8S_DB_CIDR" ] && set -- "$@" --k8s-db-cidr "$OPT_K8S_DB_CIDR"
  [ -n "$OPT_K8S_INGRESS_CLASS" ] && set -- "$@" --k8s-ingress-class "$OPT_K8S_INGRESS_CLASS"
  [ -n "$OPT_K8S_INGRESS_NS" ] && set -- "$@" --k8s-ingress-ns "$OPT_K8S_INGRESS_NS"
  [ "$OPT_K8S_EXTERNAL_TLS" = "yes" ] && set -- "$@" --k8s-external-tls
  [ "$OPT_K8S_EXTERNAL_TLS" = "no" ] && set -- "$@" --no-k8s-external-tls
  [ -n "$OPT_K8S_EGRESS_CIDRS" ] && set -- "$@" --k8s-egress-cidrs "$OPT_K8S_EGRESS_CIDRS"
  [ "$OPT_K8S_IPV6_EGRESS" = "yes" ] && set -- "$@" --k8s-ipv6-egress
  [ "$OPT_K8S_IPV6_EGRESS" = "no" ] && set -- "$@" --no-k8s-ipv6-egress
  [ -n "$OPT_K8S_STORAGE_SIZE" ] && set -- "$@" --k8s-storage-size "$OPT_K8S_STORAGE_SIZE"
  [ -n "$OPT_K8S_VALUES_OUT" ] && set -- "$@" --k8s-values-out "$OPT_K8S_VALUES_OUT"
  [ -n "$OPT_GATEWAY_JWT_PROVIDER" ] && set -- "$@" --gateway-jwt-provider "$OPT_GATEWAY_JWT_PROVIDER"
  [ -n "$OPT_GATEWAY_JWT_HEADER" ] && set -- "$@" --gateway-jwt-header "$OPT_GATEWAY_JWT_HEADER"
  [ -n "$OPT_GATEWAY_JWT_JWKS_URL" ] && set -- "$@" --gateway-jwt-jwks-url "$OPT_GATEWAY_JWT_JWKS_URL"
  [ -n "$OPT_GATEWAY_JWT_ISSUER" ] && set -- "$@" --gateway-jwt-issuer "$OPT_GATEWAY_JWT_ISSUER"
  [ -n "$OPT_GATEWAY_JWT_AUDIENCE" ] && set -- "$@" --gateway-jwt-audience "$OPT_GATEWAY_JWT_AUDIENCE"
  [ -n "$OPT_GATEWAY_JWT_AWS_REGION" ] && set -- "$@" --gateway-jwt-aws-region "$OPT_GATEWAY_JWT_AWS_REGION"
  [ -n "$OPT_GATEWAY_JWT_AWS_SIGNER" ] && set -- "$@" --gateway-jwt-aws-signer "$OPT_GATEWAY_JWT_AWS_SIGNER"
  [ -n "$OPT_GATEWAY_JWT_EMAILS" ] && set -- "$@" --gateway-jwt-emails "$OPT_GATEWAY_JWT_EMAILS"
  [ -n "$OPT_GATEWAY_JWT_DOMAINS" ] && set -- "$@" --gateway-jwt-domains "$OPT_GATEWAY_JWT_DOMAINS"
  [ -n "$OPT_AI_PROVIDER" ] && set -- "$@" --ai-provider "$OPT_AI_PROVIDER"
  [ -n "$OPT_AI_KEY_FILE" ] && set -- "$@" --ai-key-file "$OPT_AI_KEY_FILE"
  [ -n "$OPT_OLLAMA_URL" ] && set -- "$@" --ollama-url "$OPT_OLLAMA_URL"
  [ -n "$OPT_LLAMACPP_URL" ] && set -- "$@" --llamacpp-url "$OPT_LLAMACPP_URL"
  [ -n "$OPT_LITELLM_URL" ] && set -- "$@" --litellm-url "$OPT_LITELLM_URL"
  [ "$OPT_LITELLM_PRIVATE_NETWORK" = "yes" ] && set -- "$@" --litellm-private-network
  [ "$OPT_LITELLM_INSECURE_HTTP" = "yes" ] && set -- "$@" --litellm-insecure-http
  [ -n "$OPT_DAILY_CAP" ] && set -- "$@" --daily-cap "$OPT_DAILY_CAP"
  [ -n "$OPT_MONTHLY_CAP" ] && set -- "$@" --monthly-cap "$OPT_MONTHLY_CAP"
  [ "$OPT_ZDR" = "yes" ] && set -- "$@" --zdr
  [ "$OPT_ZDR" = "no" ] && set -- "$@" --no-zdr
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

# Whether the desk image is here to run the wizard in. A dry run pulls nothing.
pull_wizard_image() {
  CTR_IMAGE="${DESK_IMAGE_REPO}:${OPT_CHANNEL}"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    return 1
  fi
  log_info "Host Node.js 24 not found; pulling ${CTR_IMAGE} to run the setup wizard in a container..."
  "$DETECTED_MODE" pull "$CTR_IMAGE" >/dev/null 2>&1
}

# Call this as a plain command, for the reason given at host_compose_finish.
run_container_node_wizard() {
  HOST_PLATFORM=$(uname -s 2>/dev/null || printf 'Linux')
  set -- run --rm
  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    set -- "$@" -it
  fi
  if [ "$DETECTED_MODE" = "podman" ] && [ "$(id -u)" -ne 0 ]; then
    set -- "$@" --userns=keep-id
  else
    set -- "$@" --user "$(id -u):$(id -g)"
  fi
  set -- "$@" -e "HOME=/tmp" -e "PANOPTES_HOST_PLATFORM=${HOST_PLATFORM}"
  CTR_OIDC_SECRET_ARG=""
  if [ -n "$OPT_OIDC_SECRET_FILE" ] && [ -f "$OPT_OIDC_SECRET_FILE" ]; then
    set -- "$@" -v "${OPT_OIDC_SECRET_FILE}:/tmp/panoptes-oidc-secret:ro"
    CTR_OIDC_SECRET_ARG="/tmp/panoptes-oidc-secret"
  fi
  CTR_AI_KEY_ARG=""
  if [ -n "$OPT_AI_KEY_FILE" ] && [ -f "$OPT_AI_KEY_FILE" ]; then
    set -- "$@" -v "${OPT_AI_KEY_FILE}:/tmp/panoptes-ai-key:ro"
    CTR_AI_KEY_ARG="/tmp/panoptes-ai-key"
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
  [ -n "$OPT_DB_PORT" ] && set -- "$@" --db-port "$OPT_DB_PORT"
  [ -n "$OPT_PROJECT_NAME" ] && set -- "$@" --project-name "$OPT_PROJECT_NAME"
  [ -n "$OPT_DB_NAME" ] && set -- "$@" --db-name "$OPT_DB_NAME"
  [ -n "$OPT_PUBLIC_URL" ] && set -- "$@" --public-url "$OPT_PUBLIC_URL"
  [ -n "$OPT_ACCESS_MODE" ] && set -- "$@" --access-mode "$OPT_ACCESS_MODE"
  [ -n "$OPT_ALLOWED_HOSTS" ] && set -- "$@" --allowed-hosts "$OPT_ALLOWED_HOSTS"
  [ -n "$OPT_BIND" ] && set -- "$@" --bind "$OPT_BIND"
  [ -n "$OPT_VPN_TLS_TEMPLATE" ] && set -- "$@" --vpn-tls-template "$OPT_VPN_TLS_TEMPLATE"
  [ -n "$OPT_TAILSCALE_AUTH" ] && set -- "$@" --tailscale-auth "$OPT_TAILSCALE_AUTH"
  [ -n "$OPT_PROXY_TYPE" ] && set -- "$@" --proxy-type "$OPT_PROXY_TYPE"
  [ -n "$OPT_PROXY_AUTH" ] && set -- "$@" --proxy-auth "$OPT_PROXY_AUTH"
  [ -n "$OPT_TRUSTED_PROXY_IPS" ] && set -- "$@" --trusted-proxy-ips "$OPT_TRUSTED_PROXY_IPS"
  [ -n "$OPT_TRUSTED_PROXY_EMAILS" ] && set -- "$@" --trusted-proxy-emails "$OPT_TRUSTED_PROXY_EMAILS"
  [ -n "$OPT_TRUSTED_PROXY_DOMAINS" ] && set -- "$@" --trusted-proxy-domains "$OPT_TRUSTED_PROXY_DOMAINS"
  [ -n "$OPT_TRUSTED_PROXY_REQUIRED_GROUP" ] && set -- "$@" --trusted-proxy-required-group "$OPT_TRUSTED_PROXY_REQUIRED_GROUP"
  [ -n "$OPT_TRUSTED_PROXY_EMAIL_HEADER" ] && set -- "$@" --trusted-proxy-email-header "$OPT_TRUSTED_PROXY_EMAIL_HEADER"
  [ -n "$OPT_TRUSTED_PROXY_NAME_HEADER" ] && set -- "$@" --trusted-proxy-name-header "$OPT_TRUSTED_PROXY_NAME_HEADER"
  [ -n "$OPT_TRUSTED_PROXY_GROUPS_HEADER" ] && set -- "$@" --trusted-proxy-groups-header "$OPT_TRUSTED_PROXY_GROUPS_HEADER"
  [ -n "$OPT_CF_TEAM" ] && set -- "$@" --cf-team "$OPT_CF_TEAM"
  [ -n "$OPT_CF_AUD" ] && set -- "$@" --cf-aud "$OPT_CF_AUD"
  [ -n "$OPT_CF_EMAILS" ] && set -- "$@" --cf-emails "$OPT_CF_EMAILS"
  [ -n "$OPT_OIDC_PRESET" ] && set -- "$@" --oidc-preset "$OPT_OIDC_PRESET"
  [ -n "$OPT_OIDC_ISSUER" ] && set -- "$@" --oidc-issuer "$OPT_OIDC_ISSUER"
  [ -n "$OPT_OIDC_CLIENT_ID" ] && set -- "$@" --oidc-client-id "$OPT_OIDC_CLIENT_ID"
  [ -n "$CTR_OIDC_SECRET_ARG" ] && set -- "$@" --oidc-secret-file "$CTR_OIDC_SECRET_ARG"
  [ -n "$OPT_OIDC_ALLOWED_DOMAINS" ] && set -- "$@" --oidc-allowed-domains "$OPT_OIDC_ALLOWED_DOMAINS"
  [ -n "$OPT_OIDC_ALLOWED_EMAILS" ] && set -- "$@" --oidc-allowed-emails "$OPT_OIDC_ALLOWED_EMAILS"
  [ -n "$OPT_OIDC_ADMIN_GROUPS" ] && set -- "$@" --oidc-admin-groups "$OPT_OIDC_ADMIN_GROUPS"
  [ -n "$OPT_OIDC_SCOPES" ] && set -- "$@" --oidc-scopes "$OPT_OIDC_SCOPES"
  [ -n "$OPT_OIDC_LABEL" ] && set -- "$@" --oidc-label "$OPT_OIDC_LABEL"
  [ -n "$OPT_GATEWAY_JWT_PROVIDER" ] && set -- "$@" --gateway-jwt-provider "$OPT_GATEWAY_JWT_PROVIDER"
  [ -n "$OPT_GATEWAY_JWT_HEADER" ] && set -- "$@" --gateway-jwt-header "$OPT_GATEWAY_JWT_HEADER"
  [ -n "$OPT_GATEWAY_JWT_JWKS_URL" ] && set -- "$@" --gateway-jwt-jwks-url "$OPT_GATEWAY_JWT_JWKS_URL"
  [ -n "$OPT_GATEWAY_JWT_ISSUER" ] && set -- "$@" --gateway-jwt-issuer "$OPT_GATEWAY_JWT_ISSUER"
  [ -n "$OPT_GATEWAY_JWT_AUDIENCE" ] && set -- "$@" --gateway-jwt-audience "$OPT_GATEWAY_JWT_AUDIENCE"
  [ -n "$OPT_GATEWAY_JWT_AWS_REGION" ] && set -- "$@" --gateway-jwt-aws-region "$OPT_GATEWAY_JWT_AWS_REGION"
  [ -n "$OPT_GATEWAY_JWT_AWS_SIGNER" ] && set -- "$@" --gateway-jwt-aws-signer "$OPT_GATEWAY_JWT_AWS_SIGNER"
  [ -n "$OPT_GATEWAY_JWT_EMAILS" ] && set -- "$@" --gateway-jwt-emails "$OPT_GATEWAY_JWT_EMAILS"
  [ -n "$OPT_GATEWAY_JWT_DOMAINS" ] && set -- "$@" --gateway-jwt-domains "$OPT_GATEWAY_JWT_DOMAINS"
  [ -n "$OPT_AI_PROVIDER" ] && set -- "$@" --ai-provider "$OPT_AI_PROVIDER"
  [ -n "$CTR_AI_KEY_ARG" ] && set -- "$@" --ai-key-file "$CTR_AI_KEY_ARG"
  [ -n "$OPT_OLLAMA_URL" ] && set -- "$@" --ollama-url "$OPT_OLLAMA_URL"
  [ -n "$OPT_LLAMACPP_URL" ] && set -- "$@" --llamacpp-url "$OPT_LLAMACPP_URL"
  [ -n "$OPT_LITELLM_URL" ] && set -- "$@" --litellm-url "$OPT_LITELLM_URL"
  [ "$OPT_LITELLM_PRIVATE_NETWORK" = "yes" ] && set -- "$@" --litellm-private-network
  [ "$OPT_LITELLM_INSECURE_HTTP" = "yes" ] && set -- "$@" --litellm-insecure-http
  [ -n "$OPT_DAILY_CAP" ] && set -- "$@" --daily-cap "$OPT_DAILY_CAP"
  [ -n "$OPT_MONTHLY_CAP" ] && set -- "$@" --monthly-cap "$OPT_MONTHLY_CAP"
  [ "$OPT_ZDR" = "yes" ] && set -- "$@" --zdr
  [ "$OPT_ZDR" = "no" ] && set -- "$@" --no-zdr
  [ -n "$OPT_AUTOUPDATE" ] && set -- "$@" --autoupdate "$OPT_AUTOUPDATE"
  [ "$OPT_DAILY_BACKUP" = "yes" ] && set -- "$@" --daily-backup
  [ "$OPT_DAILY_BACKUP" = "no" ] && set -- "$@" --no-daily-backup
  [ "$OPT_MCP_CONFIG" = "yes" ] && set -- "$@" --mcp-config
  [ "$OPT_MCP_CONFIG" = "no" ] && set -- "$@" --no-mcp-config
  # Only for the command in the summary. The password file stays on the host.
  [ -n "$OPT_ADMIN_EMAIL" ] && set -- "$@" --admin-email "$OPT_ADMIN_EMAIL"
  [ -n "$OPT_ADMIN_NAME" ] && set -- "$@" --admin-name "$OPT_ADMIN_NAME"

  if [ "$OPT_NON_INTERACTIVE" -eq 0 ] && [ ! -t 0 ] && [ "$TTY_AVAILABLE" -eq 1 ]; then
    "$DETECTED_MODE" "$@" </dev/tty
  else
    "$DETECTED_MODE" "$@"
  fi

  host_compose_finish "$OPT_ENABLE_SCANNER" "${OPT_PORT:-8080}"
}

main() {
  parse_args "$@"
  check_tty
  detect_local_repo
  check_host_node24

  if [ "$OPT_DOCTOR" -eq 1 ]; then
    run_doctor_on_host
    exit $?
  fi

  detect_runtime

  if [ "$DETECTED_MODE" = "kubernetes" ]; then
    if [ "$HOST_NODE_OK" -eq 0 ]; then
      log_err "Kubernetes Helm generator (--mode kubernetes) requires Node.js 24 or later."
      exit 1
    fi
    mkdir -p "$OPT_DIR" "${OPT_DIR}/scripts"
    chmod 0700 "$OPT_DIR"
    stage_one_file "scripts/entrypoint.mjs"
    stage_one_file "scripts/install-wizard.mjs"
    run_node_wizard_on_host
    exit 0
  fi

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

  if pull_wizard_image; then
    run_container_node_wizard
    exit 0
  fi

  run_posix_fallback_wizard
}

main "$@"
