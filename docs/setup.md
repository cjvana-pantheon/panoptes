# Install Panoptes

[Documentation](./README.md) / [Configuration](./configuration.md) / [Operations runbook](./operations-runbook.md)

Use one installation for the internal team that shares these reports and incidents. The supplied Compose setup binds the application to loopback and keeps PostgreSQL internal to the Compose network (`db:5432`) by default; layer [compose.db-loopback.yaml](../compose.db-loopback.yaml) only when host tools or tests need `127.0.0.1:${PANOPTES_DB_PORT:-55432}`. Keep it on a trusted machine with restricted local accounts. It has no public ingress or tenant isolation. A person with access to Docker, the host database credentials or the application data volumes is a trusted operator.

For an installation shared over HTTPS, follow [Shared desk](shared-access.md) before putting a hostname into service. The commands below start a local desk. Keep its ports on loopback.

## One-line installer and interactive setup wizard

Use the POSIX installer ([install.sh](../install.sh)) and zero-dependency Node.js 24 wizard ([scripts/install-wizard.mjs](../scripts/install-wizard.mjs), also runnable locally as `pnpm run install:wizard`) to stage and configure a self-hosted installation under `~/.local/share/panoptes` (`mode 0700`).

### Run or inspect the installer

Direct installation:

```sh
curl -fsSL https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh | sh
```

Verify-first download (inspect before running):

```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh
less install.sh
sh install.sh
```

Non-interactive and preview flags:

```sh
# Validate generated configs without pulling images or starting services
sh install.sh --non-interactive --yes --dry-run --dir "$HOME/.local/share/panoptes"

# Interactive Demo Sandbox with synthetic data and zero external credentials
sh install.sh --demo --yes

# Enable the full scanner suite (9 upstream external binaries + native engines) plus explicit opt-in passive Nuclei on owned hosts
sh install.sh --non-interactive --yes --enable-scanner \
  --enable-nuclei-passive --nuclei-hosts app.example.com,*.example.com \
  --autoupdate latest --daily-backup --mcp-config

# Generate hardened Kubernetes Helm values (panoptes-values.yaml) and secret creation snippet (k8s-create-secrets.sh)
sh install.sh --non-interactive --yes --mode kubernetes --dir "$HOME/.local/share/panoptes" \
  --k8s-db-mode cnpg --k8s-cnpg-cluster panoptes-pg --k8s-external-tls \
  --k8s-egress-cidrs 203.0.113.20/32 --public-url https://panoptes.example.com

# Run zero-dependency operator diagnostics (runtime, .env permissions, /healthz, service state, backups, disk space)
sh install.sh --doctor --dir "$HOME/.local/share/panoptes"
node scripts/doctor.mjs --dir "$HOME/.local/share/panoptes" --json
```

### Runtime auto-detection

`install.sh` and `scripts/install-wizard.mjs` check container runtimes in priority order and verify that the daemon is reachable before selecting it:

1. `docker` with `docker compose` (`docker info` reachable)
2. `podman` with `podman compose` or standalone `podman-compose` (rootless-ready)
3. `nerdctl` with `nerdctl compose` (Colima, Lima, or containerd)
4. Bare-metal native fallback when no container runtime is reachable (or whenever `--mode bare-metal` is selected)
5. Kubernetes Helm generator (`--mode kubernetes`), outputting a hardened `0600` `panoptes-values.yaml` (with `serviceAccount.create: true`, bundled PostgreSQL 17 or external CloudNativePG internal DNS `<cluster>-rw.<ns>.svc.cluster.local:5432`, optional external reverse-proxy `ingress.tls: []`, and pinned `networkPolicy.externalHttpsEgressCidrs`) plus a `0700` `k8s-create-secrets.sh` snippet using `openssl rand -hex 24` and zero plaintext passwords in YAML.

When invoked over a pipe (`curl ... | sh`), `install.sh` re-attaches interactive input to `/dev/tty`. If the host does not have Node.js 24 installed, `install.sh` runs `scripts/install-wizard.mjs` inside `ghcr.io/eventools-io/panoptes/desk:<channel>` without mounting the container socket. For a dry run, or when it cannot pull that image, it falls back to a POSIX `sh` setup flow, which preserves the same `0400`/`0600` secret file boundaries.

On a host without Node.js 24, `install.sh` checks the Compose files, pulls the images and starts the services itself after the wizard finishes. It exits non-zero when the wizard, that check, the pull or the start fails, or when `/healthz` does not answer in time. Two things need Node.js 24 on the host:

- **Update and backup timers:** the wizard writes them but reports `warn`. Install Node.js 24, then run `install.sh` again with the same `--autoupdate` and `--daily-backup` options to enable them.
- **`--bootstrap-admin`:** `install.sh` creates no administrator. It prints the command to run instead.

### Run setup again

Setup never rewrites `.env`, `compose.local.yaml` or the files under `secrets/`. When it finds an `.env`, it uses the ports, database name, project name, public URL, access mode, `COMPOSE_FILE` and `COMPOSE_PROFILES` saved there, so you do not need to repeat those options.

If you give a port, name, public URL or access mode that differs from the saved one, the wizard stops before it changes your configuration and names the key. To change a saved value, edit it in `.env` and in the matching lines of `compose.local.yaml`. The update timer reads the port from `.env` on every run, unless an [earlier version of setup](./auto-updates.md#cli-flags-reference) wrote it. To refresh the MCP config, run setup again with `--mcp-config`. A non-interactive run writes timers and the MCP config only when you repeat `--autoupdate`, `--daily-backup` and `--mcp-config`.

The wizard does not compare anything else. `--channel`, `--enable-scanner` and the settings within an access mode, such as an OIDC issuer or an email allowlist, do not change `.env` or `compose.local.yaml`, so edit those files instead. The POSIX setup flow compares no options at all and keeps the saved values.

### Interactive wizard steps and security contract

1. **Runtime, profile, and location:** Choose **Production / Self-Hosted** or **Interactive Demo Sandbox** (`--demo`, sets `PANOPTES_DEMO_SEED=true` and skips external credentials), confirm or override the runtime (`docker`, `podman`, `nerdctl`, or `bare-metal`), set the installation directory (`~/.local/share/panoptes`), browser loopback port (`127.0.0.1:8080`), private MCP/CLI loopback port (`127.0.0.1:8081`), and PostgreSQL loopback port (`127.0.0.1:55432`, used for bare-metal installs or when opting into [compose.db-loopback.yaml](../compose.db-loopback.yaml); default Compose deployments keep PostgreSQL internal on `db:5432`).
2. **Scanner suite and access mode:**
   - Choose **Standard Desk** (API, worker, and PostgreSQL 19 with zero outbound scanners) or **Full Security Scanner Suite** (9 upstream external binaries + native engines: enables OpenGrep, Gitleaks, Kingfisher, Trivy, Syft, OSV-Scanner, Zizmor, Actionlint, native PQC/HNDL, Agent Guard, Auth-Parity, Intent-Drift, Attack-Path Delta, and Cloud/K8s/Host CIS across the 13 core `SCANNER_ENGINES` toggles in `0600` `scanner.env`).
   - Passive Nuclei stays off by default (`PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=false`). When you explicitly opt in (`y` or `--enable-nuclei-passive`), the wizard requires non-empty owned public hostnames in `PANOPTES_SCANNER_NUCLEI_HOSTS` and rejects IP literals, loopback, and `.local`/`.internal` names.
   - Select how operators reach Panoptes across all 7 [universal access gateway modes](access-gateways.md) (`--access-mode`): **Localhost only** (`localhost`), **Tailscale Serve** (`tailscale`, with Tailscale Identity forward-auth or built-in sign-in links), **Cloudflare Access Zero Trust** (`cloudflare-access`, attaches [compose.access.yaml](../compose.access.yaml) and sets `PANOPTES_ACCESS_*`), **Reverse proxy** (`reverse-proxy`, generates hardened Caddy, Nginx, Traefik, Pangolin, or HAProxy configs with built-in login or fail-closed Authelia, Authentik, oauth2-proxy, or Custom forward-auth), **Standard OIDC SSO** (`oidc`, with provider presets `--oidc-preset` for `authentik`, `authelia`, `keycloak`, `okta`, `google`, `entra`, and `generic`, generating `PANOPTES_OIDC_*` templates, exact callback URL `<public-url>/auth/oidc/callback`, Authentik's required custom `email` Scope Mapping `email_verified: true` reminder, and storing the client secret strictly in `0400` `secrets/oidc-client-secret.private`), **Zero-Trust / Cloud Gateway JWT** (`gateway-jwt`, for Pomerium, Google Cloud IAP, AWS ALB OIDC, or custom HTTPS JWKS), or **Private WireGuard / VPN / LAN** (`vpn-lan`, explicit interface bind with optional internal TLS template).
3. **Agent and AI model keys (optional):** The wizard automatically creates a fresh 32-byte AES-256-GCM host vault key at `secrets/model-key-encryption.private` (`mode 0400`) and mounts it read-only via `compose.local.yaml`. Optional provider keys (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, or a LiteLLM gateway) are read with masked hidden TTY input, never echoed, never written into `.env`, and stored in `0400` `secrets/<provider>.key` mounted via `PANOPTES_<PROVIDER>_KEY_FILE=/run/secrets/...`. For a LiteLLM gateway the wizard also asks for the address, which may have a path, and writes the `PANOPTES_LITELLM_` address settings to `.env`. The key can stay empty for an [OIDC broker](models.md#get-keys-from-an-oidc-broker) or a key pasted later. An administrator attests data retention in the console afterwards. All AI features remain draft-only and off until enabled by an administrator.
4. **Cloud, SCM, identity, and alert integrations (optional):** Repeatable menu (`[0] Done / skip`) writing read-only provider credentials strictly to `0600` `worker.env` and `0400` files under `secrets/`:
   - **AWS** (`PANOPTES_PROVIDER_AWS_ACCOUNTS`, `PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID`, `PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY`, optional `PANOPTES_PROVIDER_AWS_S3_BUCKETS`, plus `0400` `secrets/aws-creds.json` for scanner CSPM)
   - **GCP** (`PANOPTES_PROVIDER_GCP_PROJECTS` with Service Account JSON copied to `0400` `secrets/gcp-sa.json` or masked token)
   - **Azure / Entra ID** (`PANOPTES_PROVIDER_AZURE_TENANTS`, `PANOPTES_PROVIDER_AZURE_CLIENT_ID`, `PANOPTES_PROVIDER_AZURE_CLIENT_SECRET`, plus `0400` `secrets/azure-creds.json` for scanner posture)
   - **Cloudflare** (`PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT`, `PANOPTES_PROVIDER_CLOUDFLARE_TOKEN`)
   - **GitHub** (`0400` `secrets/scanner-github-token.private` plus optional `PANOPTES_PROVIDER_GITHUB_REPOS` / `PANOPTES_PROVIDER_GITHUB_TOKEN`)
   - **Netlify** (`PANOPTES_PROVIDER_NETLIFY_SITES`, `PANOPTES_PROVIDER_NETLIFY_TOKEN`, and optional `PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED` / `PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS` in `scanner.env`)
   - **More SaaS and identity providers:** Supabase, Vercel, GitLab, Okta, Auth0, Google Workspace, Stripe, Sentry, and Datadog
   - **Alert sinks:** Optional Discord webhook URL in `worker.env`, or add Slack, PagerDuty, Linear, Jira, and HMAC-SHA256 webhooks encrypted at rest in the web console under `/providers`
5. **Automatic updates, daily backups, and MCP quick-config:**
   - Choose `latest` (stable), `main`, `nightly`, or `manual` updates. On Linux, the wizard writes hardened user systemd units (`panoptes-autoupdate.{service,timer}`) running [scripts/autoupdate.mjs](../scripts/autoupdate.mjs) every 15 minutes with pre-update backup and automatic rollback; on macOS, it generates `io.eventools.panoptes.autoupdate.plist` (`launchctl load -w`).
   - Optionally enable automated daily local backups (`panoptes-backup.timer` on Linux or `io.eventools.panoptes.backup.plist` on macOS, running `scripts/install-wizard.mjs --run-daily-backup --retain-days 14`).
   - Optionally write a redacted `0600` `mcp-quickstart.json` containing ready-to-paste Streamable HTTP MCP configs for Claude Code, Codex, Cursor, and Antigravity with `<PASTE_TOKEN_FROM_/tokens>`.
6. **Hardened config generation, local admin bootstrap, and doctor verification:** Generates CSPRNG `base64url` passwords for `postgres`, `panoptes_app`, and `panoptes_scanner` in `0600` `.env`, writes `0600` `compose.local.yaml` without overwriting existing secrets or overlays on re-run, validates `<runtime> compose config -q`, pulls and launches services (skipped under `--dry-run`), checks `/healthz`, optionally bootstraps the initial local administrator safely via `--password-stdin` (never passing passwords on CLI argv or echoing them to logs; non-interactive automation uses `--bootstrap-admin --admin-email ... --admin-name ... --admin-password-file <path>`), and prints a Post-Install Doctor summary with explicit `pass`, `warn`, `fail`, and `not_run` states. Run `sh install.sh --doctor` (or `node scripts/doctor.mjs`) anytime afterward for ongoing diagnostics.

## Bare-metal native mode

When running without Docker, Podman, or nerdctl (or when selecting `--mode bare-metal`):

1. Install prerequisites if missing:
   - macOS (Homebrew): `brew install node@24 pnpm git postgresql@17`
   - Debian / Ubuntu: `sudo apt-get update && sudo apt-get install -y git postgresql-17 curl ca-certificates && corepack enable pnpm`
   - Fedora / RHEL: `sudo dnf install -y nodejs pnpm git postgresql-server`
2. Run `sh install.sh --mode bare-metal --dir "$HOME/.local/share/panoptes"` (or `pnpm run install:wizard -- --mode bare-metal --dir .` inside an existing checkout). The wizard writes `0600` `.env` (referencing `0400` secret file paths under `secrets/`, never raw key bytes) and generates `systemd` (`panoptes-api.service`, `panoptes-worker.service`, optional `panoptes-scanner.service`) or macOS `launchd` templates under `<install-dir>/services/`.
3. Create the PostgreSQL 17 or 19 database matching `PANOPTES_DB_NAME`, install dependencies, build workspaces, and run migrations:

```sh
pnpm install --frozen-lockfile
pnpm build
node --env-file=.env apps/api/dist/bin/migrate-main.js
```

4. Start the API and worker processes from the generated service templates, check `http://127.0.0.1:8080/healthz`, and create the first administrator account with `pnpm admin:create`.

## First start

Install Node.js 24 or newer, the [pnpm version in the manifest](../package.json) and Docker with a current Compose plugin that supports `--wait` and [symbolic copy permissions](https://docs.docker.com/reference/dockerfile/#copy---chmod) in Dockerfile 1.14 or newer. The image grants the runtime group read access to packaged bundles, rules and migrations even when the checkout is private. Plan profiles remain private to the account running the service. Use a private checkout and a local filesystem with hard links. Check `node --version`, `pnpm --version` and `docker compose version` before starting. Run the commands below from the repository root. Include `run` in `pnpm run setup` because bare `pnpm setup` configures the package manager itself.

```sh
pnpm install --frozen-lockfile
pnpm run setup
pnpm start
docker compose ps -a
```

The [setup script](../scripts/setup.mjs) writes a new `.env` with independent random database credentials and a separate usage secret. Existing files remain unchanged. Protect this file and any backups. Copying [.env.example](../.env.example) leaves required values blank. Compose runs PostgreSQL 19, applies [migrations](../packages/db/migrations), then starts the API with the compiled web app and a separate worker. The API and worker connect as the limited application role.

[Usage sharing](./usage.md) starts off. The generated secret alone cannot enable it. Keep reporting off in tests and check for shell overrides before launching Compose. An authorized operator can later [configure reporting](./configuration.md#optional-usage-sharing) for the API and worker.

For a second installation, use another checkout, a fresh browser port and a **unique project name** so that the volumes stay separate. Choose these settings on the first setup run, in place of the default setup command. If you also layer [compose.db-loopback.yaml](../compose.db-loopback.yaml) for host-side development or database tests, pick a distinct `PANOPTES_DB_PORT` as well:

```sh
COMPOSE_PROJECT_NAME=security-sandbox PANOPTES_PORT=58180 PANOPTES_DB_PORT=55532 pnpm run setup
```

Shell variables take precedence over Compose settings. Check for prior overrides. For multiple installations on the same host, use separate browser profiles because cookies can be shared across ports.

## Sign in and add people

On non-gateway installations (`PANOPTES_LOCAL_AUTH_ENABLED` enabled by default), `/signin` supports **Email & Password** sign-in, **WebAuthn / FIDO2 Passkeys**, optional **OIDC SSO**, and **one-time sign-in links**:

- If someone already manages the installation and you do not yet have a password, passkey, or SSO configured, choose **Copy access request** on `/signin` and paste the message in a private channel to your workspace administrator. No request leaves the browser until you send it.
- For a new installation, expand **Setting up this installation?** on `/signin` to copy the exact bootstrap command for **Local checkout** (`pnpm admin:create`), **Docker Compose** (`docker compose exec -T api node /opt/desk/api/bin/admin-create.js --email ... --name "..." --password-stdin`), or **Kubernetes** (`kubectl exec -i deploy/panoptes-api -- node /opt/desk/api/bin/admin-create.js --email ... --name "..." --password-stdin`).

```sh
# Recommended for Docker Compose (internal db:5432, zero host DB port, hidden prompt via stdin):
printf 'Admin password: ' && IFS= read -rs pw && printf '\n' && printf '%s\n' "$pw" | docker compose exec -T api \
  node /opt/desk/api/bin/admin-create.js --email owner@example.test --name "Desk owner" --password-stdin; unset pw

# Optional one-time link inside the read-only API container (use a fresh unique filename, then delete):
link_file="/tmp/first-$(date +%s).signin"
docker compose exec -T api node /opt/desk/api/bin/admin-create.js \
  --email owner@example.test --name "Desk owner" --out "$link_file"
docker compose exec -T api cat "$link_file"
docker compose exec -T api rm -f "$link_file"

# Local checkout host CLI (only when compose.db-loopback.yaml is layered or on bare-metal Postgres):
pnpm admin:create --email owner@example.test --name "Desk owner" --out "$HOME/first-$(date +%s).signin"
```

When using `--password-stdin`, always pipe hidden input from the host shell (`IFS= read -rs pw ... | docker compose exec -T api ... --password-stdin`) rather than typing directly into `docker compose exec -T`: `-T` disables pseudo-TTY allocation so raw terminal typing echoes characters on screen. The CLI reads until the first newline (`\n` / `\r\n`) or EOF and exits immediately without waiting for `Ctrl+D`.

When using `--out`, the CLI creates the file exclusively (`wx`, mode `0600`) and refuses to overwrite any existing file or symlink, so pass a fresh unique filename each time (for example `/tmp/first-$(date +%s).signin`, or `/var/lib/panoptes/plan/signin-$(date +%s).url` if you intentionally target the private API-only plan volume). Inside the hardened read-only API container, `/tmp` (ephemeral tmpfs) is preferred for temporary sign-in links; delete the file immediately after opening the URL. The command creates an administrator or updates/issues credentials for the same active administrator; it refuses to promote a member or reactivate a suspended account. One-time links work once for 15 minutes (issuing a newer link immediately invalidates any prior unused link for that account), sessions last 12 hours, and no email is sent. Note that when an external access gateway (Cloudflare Access, Trusted Forward-Auth Proxy, or Gateway JWT) is enabled, one-time sign-in links and local passwords are disabled (`403`): create the admin account row and sign in through the gateway instead.

For remote browsers, set `PANOPTES_PUBLIC_URL` to the exact HTTPS origin your browser opens and terminate TLS in front of Panoptes. Panoptes always marks the `panoptes_session` cookie `Secure` on non-loopback hosts, so plain HTTP on a remote IP or LAN hostname causes browsers to drop the cookie immediately after sign-in (burning a one-time link without staying signed in). If you run behind a TLS reverse proxy, ensure it forwards `Cookie` and `Set-Cookie` headers unchanged for the exact `PANOPTES_PUBLIC_URL` host and path. For temporary remote access without TLS, use SSH local port forwarding (`ssh -L 58080:127.0.0.1:58080 <host>`) and open `http://127.0.0.1:58080` with `PANOPTES_PUBLIC_URL=http://127.0.0.1:58080`. Once signed in, open **Account menu -> Account security** to set or rotate your local password (12 to 128 characters, scrypt-hashed) and register up to 10 discoverable WebAuthn passkeys.

Use [Team access](./access.md) to add members, issue private links, reset a teammate's local password or passkeys, change roles, and suspend access. Administrators can also configure live OIDC SSO without restarting containers under **Settings -> Integrations** (`/providers`; see [OIDC SSO](oidc-sso.md)). An administrator manages accounts, API tokens, workflow settings and approvals. A member can read shared evidence, triage work and use supported run operations. Changing a role or suspending access revokes that account's sign-in links, sessions and keys. Review [integration permissions](api.md) before issuing replacements. Connecting an [AI drafting provider](investigations.md) is a separate, optional step.

## Check the installation

- Run the zero-dependency operator doctor (`sh install.sh --doctor --dir "$HOME/.local/share/panoptes"` or `node scripts/doctor.mjs --json`) to verify container/bare-metal runtime health, `.env` `0600` permissions, HTTPS `PANOPTES_PUBLIC_URL`, gateway/OIDC completeness (including Authentik `email_verified` reminders), `/healthz` migration readiness and `clientsOnly` bridge alignment, Compose service state, newest backup age and completeness, and free disk space without printing any secrets.
- Open `http://127.0.0.1:58080/healthz` on the default port. Look for `ok` and the applied migration list. Check **Jobs** for worker activity and **Integrations** for provider state.
- Preview the [sample issue report](../examples/checkout.issues.json) and a [component inventory](../examples/checkout.cyclonedx.json) in **CI reports**. Choose a disposable installation if you plan to save examples.
- Expect `db`, `api` and `worker` to be healthy. The one-time `migrate` task should exit with code 0. If those results differ, [inspect the first failure privately](./operations-runbook.md#inspect-a-failure-privately).
- Open **Usage sharing** while signed in. With default settings the browser reports that sharing is off. A browser privacy signal can also disable sharing in that browser. **My draft usage** controls personal case drafts separately.
- A first visit with no imports has no findings. [Add a report](report-intake.md) or [connect a feed](providers.md) to populate the desk. New installations have no external providers, Discord or AI connection configured.

## Stop or upgrade

`pnpm stop` removes the project containers and retains its data volumes. `pnpm start` builds and starts the selected version. Stop separately started local investigator terminals as well.

Before switching releases, follow the [upgrade procedure](./operations-runbook.md#upgrade-an-installation). It covers the write pause, [backup and recovery](./recovery.md), the [move to PostgreSQL 19](./operations-runbook.md#move-compose-data-to-postgresql-19), migration checks and rollback.
