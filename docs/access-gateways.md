# Universal access gateways

[Operator handbook](./README.md) / [Configuration](./configuration.md) / [OIDC SSO](./oidc-sso.md) / [Cloudflare Access](./shared-access.md)

Panoptes can be exposed securely behind any modern zero-trust gateway, private mesh, reverse proxy, or cloud load balancer -- not only Cloudflare Tunnel and Cloudflare Access. Every gateway mode starts **off** by default, enforces mutual exclusion (at most one gateway or SSO mode active at a time), and fails closed on missing or invalid identity assertions.

## Choose an access mode

The setup wizard (`pnpm run install:wizard` or `node scripts/install-wizard.mjs`) provides a guided picker for all seven access modes interactively and via `--access-mode`:

| Mode                | Best for                                                                 | Authentication layer                                                                                       | Private MCP/CLI listener (`PANOPTES_ACCESS_CLIENT_PORT`)   |
| ------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `localhost`         | Single-machine workstations and local evaluations                        | Built-in Panoptes one-time sign-in links                                                                   | Same loopback port (`http://127.0.0.1:<port>`)             |
| `tailscale`         | Private Tailnet access without opening public firewall ports             | Tailscale Identity (`Tailscale-User-Login`) or built-in sign-in links                                      | Separated loopback port when Tailscale Identity is enabled |
| `cloudflare-access` | Teams on Cloudflare Zero Trust + Cloudflare Tunnel                       | Signed `Cf-Access-Jwt-Assertion` RS256 JWKS verification                                                   | Separated loopback port (`compose.access.yaml`)            |
| `reverse-proxy`     | Self-hosted Caddy, Nginx, Traefik, Pangolin, or HAProxy                  | Built-in sign-in links, or forward-auth via Authelia, Authentik, oauth2-proxy, Pangolin, or Custom headers | Separated loopback port when forward-auth is enabled       |
| `oidc`              | Direct enterprise SSO behind any TLS reverse proxy or Kubernetes Ingress | Standard OIDC Authorization Code + PKCE `S256` + JWKS (`RS256`, `ES256`, `EdDSA`)                          | Optional separated loopback port                           |
| `gateway-jwt`       | Zero-trust proxies and cloud load balancers issuing signed JWT headers   | Pomerium, Google Cloud IAP, AWS ALB OIDC, or Custom HTTPS JWKS JWT                                         | Separated loopback port                                    |
| `vpn-lan`           | Private WireGuard, corporate VPN, or isolated LAN segments               | Built-in sign-in links over explicit bind address with optional internal TLS proxy                         | Loopback or bound listener                                 |

## Security model and fail-closed guarantees

All gateway integrations (`apps/api/src/trusted-proxy.ts`, `apps/api/src/cloudflare-access.ts`, `apps/api/src/oidc.ts`) enforce these invariants:

1. **Mutual exclusion:** At most one of Cloudflare Access, OIDC SSO, Trusted Forward-Auth Proxy, or Gateway JWT may be enabled at once. Configuring more than one refuses startup.
2. **Real TCP peer IP / CIDR verification (never `X-Forwarded-For`):** Trusted forward-auth proxy mode checks the immediate TCP socket peer address (`getConnInfo(c).remote.address`) against `PANOPTES_TRUSTED_PROXY_IPS` using strict bitwise IPv4 and IPv6 CIDR matching with IPv4-mapped IPv6 (`::ffff:`) normalization. When unset, it defaults strictly to loopback (`127.0.0.1,::1`). Wildcards (`*`, `any`, `0.0.0.0/0`, `::/0`, `::ffff:0:0/96`), unspecified zero addresses (`0.0.0.0`, `::`), and invalid CIDRs are hard-refused at startup.
3. **Shared proxy secret defense-in-depth:** `PANOPTES_TRUSTED_PROXY_SECRET_FILE` reads a 32-byte random secret from an owner-only (`0400`) regular file (symlinks and raw `PANOPTES_TRUSTED_PROXY_SECRET` env vars are refused) and verifies the `X-Panoptes-Proxy-Secret` header in constant time (`timingSafeEqual`). Even a compromised container on the same Docker bridge network cannot spoof identity headers without the secret.
4. **Header injection hardening:** Rejects duplicate wire headers (inspected via raw HTTP headers and comma-coalesced values), ASCII control characters (`0x00-0x1f`, `0x7f`), oversize identity headers (`> 512` bytes), and missing or malformed email addresses. For `oauth2-proxy`, conflicting `X-Auth-Request-Email` and `X-Forwarded-Email` headers fail closed.
5. **Fail-closed identity allowlists:** Every trusted proxy requires at least one of `PANOPTES_TRUSTED_PROXY_EMAILS`, `PANOPTES_TRUSTED_PROXY_DOMAINS`, or `PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP`. Every Gateway JWT mode requires at least one of `PANOPTES_GATEWAY_JWT_EMAILS` or `PANOPTES_GATEWAY_JWT_DOMAINS`.
6. **Cryptographic JWT verification:** Uses Node.js `node:crypto` with strict per-provider algorithm allowlists (never `none`, never symmetric `HS256` with public keys), bounded JWKS/PEM caches with rotation cooldown, SSRF-hardened DNS-pinned HTTPS fetches blocking redirects and private/loopback/metadata IPs, and strict `exp`, `nbf`, and `iat` checks.
7. **Session binding and generalized recovery:** Gateway browser sessions exchange at `POST /api/v1/session/access`, bind the `panoptes_session` cookie to the verified `email` + `subject` digest + `expiresAt`, disable `POST /api/v1/session` and `accounts.create_signin_link`, and render a CSP-locked HTML recovery page tailored to the active gateway provider without leaking claim values or refusal details.
8. **Generalized private loopback listener (`PANOPTES_ACCESS_CLIENT_PORT`):** Separates bearer-authenticated REST, Streamable HTTP MCP (`/mcp`), and OTLP (`/v1/logs`) traffic onto a dedicated loopback port for **any** gateway mode (`cloudflare`, `trustedProxy`, `gatewayJwt`, or `oidc`). Gateway assertion headers, browser cookies, and proxy-forwarded headers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`, `True-Client-IP`, `X-Forwarded-Host`, `Cf-Access-Jwt-Assertion`) are strictly blocked on local `/healthz` probes and the private client listener. On bare metal, the private listener binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`); inside detected Docker/Kubernetes containers with a wildcard `PANOPTES_BIND` (`0.0.0.0` or `::`), it inherits the wildcard bind (unless overridden by `PANOPTES_ACCESS_CLIENT_BIND`) and accepts private container-bridge/pod peers while excluding public IPs and Tailscale CGNAT (`100.64.0.0/10`).
9. **Multi-host allowlist (`PANOPTES_ALLOWED_HOSTS`):** Optional comma-separated list of additional allowed `Host` headers (`hostname` or `hostname:port`, e.g., `panoptes.tail1234.ts.net,desk.northwind.example`) validated strictly at startup without wildcards, allowing safe dual-hostname access while preserving Host-header and CSRF `Origin` checks.
10. **Strictly opt-in public proxied MCP (`PANOPTES_PUBLIC_MCP_ENABLED`):** Off (`false`) by default. When explicitly set to `true` on a gateway or dual-listener OIDC deployment, carves out ONLY `POST /mcp` on the public listener when `Host` matches `PANOPTES_PUBLIC_URL` (or `PANOPTES_ALLOWED_HOSTS`), `Cookie` is absent (`403` if any browser cookie is attached), `Authorization: Bearer <token>` is present, and `Origin` (if supplied) passes `serveMcp`'s strict check. Gateway identity headers are never trusted on `/mcp`, and every other route (`/`, `/api/v1/*`, `/signin`, `/v1/logs`, `/healthz`) retains 100% of its gateway or OIDC enforcement. This eliminates any need to deploy an unguarded secondary API container or pod just to expose `https://<host>/mcp`.

## Mode 1: Localhost only (`--access-mode localhost`)

Safest default for a single workstation. Panoptes binds strictly to `127.0.0.1:<port>` and authenticates operators via one-time sign-in links issued with `pnpm admin:create`.

```sh
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode localhost --port 8080
```

## Mode 2: Tailscale Serve / Funnel (`--access-mode tailscale`)

Publish Panoptes privately to your Tailnet over automatic HTTPS using `tailscale serve`.

- **Tailscale Identity forward-auth (`--tailscale-auth tailscale-identity`):** Configures `PANOPTES_TRUSTED_PROXY_PRESET=tailscale`, reads `Tailscale-User-Login` (and ignores `Tailscale-User-Profile-Pic`), enforces `PANOPTES_TRUSTED_PROXY_EMAILS` or `PANOPTES_TRUSTED_PROXY_DOMAINS`, separates MCP/CLI onto `PANOPTES_ACCESS_CLIENT_PORT`, and writes an executable `tailscale-serve.sh` (`mode 0700`) helper.
- **Built-in Panoptes login (`--tailscale-auth builtin`):** Terminates private Tailnet HTTPS with Tailscale Serve while keeping Panoptes one-time sign-in links active.
- **Peer IP note for Docker:** When `tailscale serve` runs on the Docker host and forwards into the `api` container, set `PANOPTES_TRUSTED_PROXY_IPS` to the exact Docker bridge gateway IP (for example, `127.0.0.1,::1,172.17.0.1/32`) or run Tailscale as a sidecar sharing the container network namespace. Never use `0.0.0.0/0`.
- **Avoid unintended Funnel exposure:** Keep Panoptes on private `tailscale serve` (tailnet-only). Only use `tailscale funnel` if you explicitly intend public internet exposure with a separate authentication gate.

```sh
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode tailscale \
  --public-url https://panoptes.tail1234.ts.net \
  --tailscale-auth tailscale-identity \
  --trusted-proxy-domains northwind.example \
  --allowed-hosts desk.northwind.example
```

## Mode 3: Cloudflare Tunnel + Cloudflare Access (`--access-mode cloudflare-access`)

See [Cloudflare Access shared desk](./shared-access.md) for the full deployment, policy, and troubleshooting guide.

## Mode 4: Reverse proxy (`--access-mode reverse-proxy`)

Supports **Caddy**, **Nginx**, **Traefik**, **Pangolin**, and **HAProxy** (`--proxy-type caddy|nginx|traefik|pangolin|haproxy`) with six authentication layers (`--proxy-auth`):

| `--proxy-auth` | Preset (`PANOPTES_TRUSTED_PROXY_PRESET`) | Identity headers read                                                                                  | Default recovery logout path                 |
| -------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------- |
| `builtin`      | Off (Panoptes sign-in links)             | None                                                                                                   | None                                         |
| `authelia`     | `authelia`                               | `Remote-Email`, `Remote-Name`, `Remote-User`, `Remote-Groups` (comma-separated)                        | Authelia portal note                         |
| `authentik`    | `authentik`                              | `X-Authentik-Email`, `X-Authentik-Name`, `X-Authentik-Username`, `X-Authentik-Groups` (pipe-separated) | `/outpost.goauthentik.io/sign_out`           |
| `oauth2-proxy` | `oauth2-proxy`                           | `X-Auth-Request-Email` (fallback `X-Forwarded-Email`), `X-Auth-Request-User`, `X-Auth-Request-Groups`  | `/oauth2/sign_out`                           |
| `pangolin`     | `pangolin`                               | `Remote-Email`, `Remote-Name`, `Remote-User` (optional for email-only OTP), `Remote-Role`              | Pangolin session note                        |
| `custom`       | `custom`                                 | `PANOPTES_TRUSTED_PROXY_EMAIL_HEADER` (+ optional name, user, groups headers)                          | Optional `PANOPTES_TRUSTED_PROXY_LOGOUT_URL` |

When any forward-auth layer is chosen, the setup wizard automatically:

1. Generates a 32-byte random shared proxy secret in `secrets/trusted_proxy_secret` (`mode 0400`, never written to `.env`), mounted read-only into `api` at `/run/secrets/trusted_proxy_secret`.
2. Writes a hardened proxy configuration file under `proxy/` (`proxy/Caddyfile`, `proxy/nginx.conf`, `proxy/traefik-dynamic.yml`, `proxy/haproxy.cfg`, or `proxy/pangolin-notes.md`) with header stripping, `X-Panoptes-Proxy-Secret`, HSTS and security headers, and WebSocket/SSE streaming settings.
3. Configures `PANOPTES_TRUSTED_PROXY_IPS` and separates MCP/CLI traffic onto `PANOPTES_ACCESS_CLIENT_PORT`.

```sh
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode reverse-proxy \
  --public-url https://desk.northwind.example \
  --proxy-type caddy \
  --proxy-auth authelia \
  --trusted-proxy-ips 127.0.0.1,172.18.0.0/16 \
  --trusted-proxy-domains northwind.example \
  --trusted-proxy-required-group secops
```

### Pangolin forward-auth (`PANOPTES_TRUSTED_PROXY_PRESET=pangolin`)

Pangolin's native preset reads `Remote-Email`, `Remote-Name`, `Remote-User`, and `Remote-Role` while enforcing the same fail-closed peer CIDR allowlist, email/domain/role checks, and optional shared secret (`PANOPTES_TRUSTED_PROXY_SECRET_FILE`) as Authelia and Authentik. When Pangolin authenticates a user via email-only OTP without sending `Remote-User`, Panoptes derives the subject cleanly from `Remote-Email` (`proxy:pangolin:<email>`). Set `PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP` to match an exact role in `Remote-Role`.

```sh
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode reverse-proxy \
  --public-url https://desk.northwind.example \
  --proxy-type pangolin \
  --proxy-auth pangolin \
  --trusted-proxy-ips 127.0.0.1,172.18.0.0/16 \
  --trusted-proxy-domains northwind.example \
  --trusted-proxy-required-group admin
```

For Kubernetes deployments using the Helm chart ([Kubernetes deployment](./kubernetes.md)), enable the `pangolin` preset in `values.yaml` with `config.trustedProxy.ips` scoped to your in-cluster Pangolin/Newt/Traefik peer CIDR:

```yaml
config:
  publicUrl: 'https://desk.northwind.example'
  trustedProxy:
    enabled: true
    preset: pangolin
    ips: '10.42.0.0/16'
    domains: 'northwind.example'
    requiredGroup: 'admin'
    secretExistingSecret: 'panoptes-trusted-proxy'
```

To expose `https://desk.northwind.example/mcp` directly on the same `panoptes-api` pods behind Pangolin (instead of running a separate unguarded API pod), set `config.publicMcp.enabled: true` (`PANOPTES_PUBLIC_MCP_ENABLED=true`) and optionally enable `ingress.mcp.enabled: true` with a higher Traefik `router.priority`, then configure an exact-path Pangolin bypass rule for `/mcp` while keeping Pangolin browser authentication enforced on `/*`. See [Kubernetes deployment](./kubernetes.md#opt-in-public-proxied-mcp-route-configpublicmcpenabled-and-ingressmcp) for the complete Helm example.

## Mode 5: Standard OIDC SSO (`--access-mode oidc`)

Works behind any TLS reverse proxy or Kubernetes Ingress with Okta, Microsoft Entra ID, Auth0, Keycloak, Authentik OIDC, Google Workspace, or GitHub-compatible OIDC brokers. See [OIDC single sign-on](./oidc-sso.md) for full details.

## Mode 6: Zero-Trust and Cloud Gateway JWT (`--access-mode gateway-jwt`)

Cryptographically verifies gateway-signed JWT assertion headers on every browser request:

| Provider (`PANOPTES_GATEWAY_JWT_PROVIDER`) | Header                        | Allowed algorithms        | Key source and required variables                                                                                                                                                                                           |
| ------------------------------------------ | ----------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pomerium`                                 | `x-pomerium-jwt-assertion`    | `ES256`, `RS256`, `EdDSA` | `PANOPTES_GATEWAY_JWT_ISSUER`, `PANOPTES_GATEWAY_JWT_AUDIENCE`, optional `PANOPTES_GATEWAY_JWT_JWKS_URL` (defaults to `<issuer>/.well-known/pomerium/jwks.json`)                                                            |
| `google-iap`                               | `x-goog-iap-jwt-assertion`    | `ES256` only              | Pinned `https://www.gstatic.com/iap/verify/public_key-jwk`, `iss=https://cloud.google.com/iap`, required `PANOPTES_GATEWAY_JWT_AUDIENCE` (`/projects/<num>/global/backendServices/<id>` or `/projects/<num>/apps/<app-id>`) |
| `aws-alb`                                  | `x-amzn-oidc-data`            | `ES256` only              | `https://public-keys.auth.elb.<region>.amazonaws.com/<kid>` with strict `PANOPTES_GATEWAY_JWT_AWS_REGION` (`^[a-z]{2}-[a-z]+-[0-9]$`), strict UUID `kid`, and optional `PANOPTES_GATEWAY_JWT_AWS_SIGNER` ALB ARN            |
| `custom-jwt`                               | `PANOPTES_GATEWAY_JWT_HEADER` | `RS256`, `ES256`, `EdDSA` | Required `PANOPTES_GATEWAY_JWT_JWKS_URL` (HTTPS), `PANOPTES_GATEWAY_JWT_ISSUER`, `PANOPTES_GATEWAY_JWT_AUDIENCE`                                                                                                            |

Every provider also requires at least one of `PANOPTES_GATEWAY_JWT_EMAILS` or `PANOPTES_GATEWAY_JWT_DOMAINS`, and optionally supports `PANOPTES_GATEWAY_JWT_TRUSTED_IPS` for additional peer CIDR pinning.

```sh
# Google Cloud IAP example
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode gateway-jwt \
  --public-url https://desk.northwind.example \
  --gateway-jwt-provider google-iap \
  --gateway-jwt-audience /projects/123456789/global/backendServices/987654321 \
  --gateway-jwt-domains northwind.example

# AWS ALB OIDC example
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode gateway-jwt \
  --public-url https://desk.northwind.example \
  --gateway-jwt-provider aws-alb \
  --gateway-jwt-aws-region us-east-1 \
  --gateway-jwt-domains northwind.example
```

## Mode 7: Private network / WireGuard / VPN / LAN (`--access-mode vpn-lan`)

Binds Panoptes to an explicit private interface IP (`--bind`, for example `10.8.0.1` on a WireGuard tunnel) with explicit `PANOPTES_PUBLIC_URL`, optional `PANOPTES_ALLOWED_HOSTS`, and an optional internal TLS template (`--vpn-tls-template caddy|nginx`):

```sh
node scripts/install-wizard.mjs --non-interactive --yes --dry-run \
  --access-mode vpn-lan \
  --bind 10.8.0.1 \
  --public-url https://panoptes.corp.internal \
  --allowed-hosts panoptes.corp.internal,10.8.0.1:8080 \
  --vpn-tls-template caddy
```

Security requirements for `vpn-lan`:

- Keep PostgreSQL internal to Compose by default (no host port published); if host tools need direct access, layer [compose.db-loopback.yaml](../compose.db-loopback.yaml) so `PANOPTES_DB_PORT` (default `55432`) stays bound strictly to `127.0.0.1`.
- Restrict the bound API port with host firewall rules so only your WireGuard/VPN or trusted management subnet can connect.
- Terminate TLS (using the optional Caddy `tls internal` or Nginx internal CA template) before issuing browser sessions across shared LANs.

## Troubleshooting gateway refusals

When a trusted proxy or gateway JWT assertion is refused, the API logs one fixed code in `reason` on the API request log and in the `auth.failed` audit entry (never logging header values, emails, secrets, or tokens):

- `untrusted_peer`: The real TCP socket remote address is not in `PANOPTES_TRUSTED_PROXY_IPS` (or `PANOPTES_GATEWAY_JWT_TRUSTED_IPS`). `X-Forwarded-For` is never used for this check.
- `missing_secret` / `invalid_secret`: `X-Panoptes-Proxy-Secret` is absent or does not match `PANOPTES_TRUSTED_PROXY_SECRET_FILE`.
- `missing_header` / `duplicate_header` / `invalid_header` / `invalid_email`: Identity header was absent, sent more than once, contained control characters, exceeded 512 bytes, or held an invalid email address.
- `not_allowed` / `missing_group`: Verified email/domain did not match the configured allowlist, or the exact required group was absent from the groups header.
- `missing` / `malformed` / `alg` / `typ` / `kid` / `signer` / `no_key` / `many_keys` / `signature` / `claim_*` / `issued_ahead` / `expired`: Gateway JWT verification failed on the named check.
- HTTP `503`: Upstream JWKS or AWS ALB key endpoint was temporarily unreachable or blocked by SSRF policy; existing sessions are preserved until connectivity returns.
