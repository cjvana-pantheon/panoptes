# OIDC single sign-on (SSO)

[Operator handbook](./README.md) / [Access and permissions](./access.md) / [Configuration](./configuration.md)

Panoptes supports standard OpenID Connect (OIDC) Authorization Code Flow with PKCE (`S256`) and JWKS signature verification using built-in Node.js `node:crypto` and `fetch`. OIDC SSO is **off by default** and can be configured either via environment variables (read-only precedence, requiring a `0400`/`0440` client secret file) or live in the web console under **Settings -> Integrations** (`/providers`, backed by `oidc.config_get`, `oidc.config_save`, `oidc.config_clear`, and `POST /api/v1/auth/oidc/test`) with zero pod restarts.

## Supported identity providers

Any standards-compliant OIDC provider that publishes `/.well-known/openid-configuration`, supports PKCE `S256`, and signs `id_token` assertions with `RS256`, `ES256`, or `EdDSA` works with Panoptes -- including Okta, Microsoft Entra ID, Google Workspace, Auth0, Keycloak, and Authentik.

Register the callback URL on your identity provider as:

```text
https://<your-panoptes-origin>/auth/oidc/callback
```

## Configuration settings

All `PANOPTES_OIDC_*` variables apply to the API service only. Leave all of them blank or unset to keep OIDC disabled. OIDC SSO cannot be enabled at the same time as any other external access gateway ([Cloudflare Access](./shared-access.md), [Trusted Proxy, or Gateway JWT](./access-gateways.md)).

| Setting                            | Required   | Accepted input and security boundary                                                                                                                                                      |
| ---------------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PANOPTES_OIDC_ISSUER`             | Yes        | Canonical HTTPS issuer URL (for example, `https://id.northwind.example`). Must match the discovery document `issuer` and ID token `iss` exactly. Private/loopback IPs are blocked.        |
| `PANOPTES_OIDC_CLIENT_ID`          | Yes        | OIDC client identifier issued by your identity provider.                                                                                                                                  |
| `PANOPTES_OIDC_CLIENT_SECRET_FILE` | Yes        | Absolute path to an owner-only (`0400`) regular file containing the client secret. Symlinks and group/world-readable files are refused. Never set `PANOPTES_OIDC_CLIENT_SECRET`.          |
| `PANOPTES_OIDC_ALLOWED_DOMAINS`    | One of two | Comma-separated lowercase email domains allowed to sign in (for example, `northwind.example,acme.example`).                                                                               |
| `PANOPTES_OIDC_ALLOWED_EMAILS`     | One of two | Comma-separated lowercase email addresses allowed to sign in (for example, `auditor@partner.example`). At least one domain or email allowlist entry is required (fail-closed).            |
| `PANOPTES_OIDC_LABEL`              | Optional   | Button label shown on `/signin` as **Sign in with `<label>`**. Defaults to `SSO`. 1 to 48 printable ASCII characters.                                                                     |
| `PANOPTES_OIDC_ADMIN_GROUPS`       | Optional   | Comma-separated OIDC `groups` claim values that grant the Panoptes `admin` role. Users outside these groups receive the `member` role. When unset, existing account roles stay unchanged. |
| `PANOPTES_OIDC_SCOPES`             | Optional   | Space-separated OIDC scopes. Defaults to `openid email profile`. Must include `openid`.                                                                                                   |

### Live database-backed configuration (Settings -> Integrations, zero restarts)

When no `PANOPTES_OIDC_ISSUER` environment variable and no upstream access gateway (`PANOPTES_ACCESS_ISSUER`, `PANOPTES_TRUSTED_PROXY_PRESET`, `PANOPTES_GATEWAY_JWT_PROVIDER`) is configured, signed-in administrators can configure, test discovery, enable, disable, and clear OIDC SSO directly from **Settings -> Integrations** (`/providers`) in the **OIDC single sign-on (SSO)** panel (backed by `oidc.config_get`, `oidc.config_save`, `oidc.config_clear`, and `POST /api/v1/auth/oidc/test`):

- **Copyable callback URL and discovery test:** The Integrations panel displays the exact callback URL (`<publicUrl>/auth/oidc/callback`) with one-click copy and a **Test discovery** action that validates `/.well-known/openid-configuration` over SSRF-guarded HTTPS before enabling SSO.
- **Hot reload across all replicas:** Changes written to `oidc_settings` take effect immediately on `/signin`, `/auth/oidc/status`, `/api/v1/auth/methods`, `/auth/oidc/start`, and `/auth/oidc/callback` without restarting API pods. A shared 32-byte `state_cookie_key` (derived via HKDF-SHA256, mixed with the host vault key when present) allows `/auth/oidc/start` on one API replica and `/auth/oidc/callback` on another replica to seal and open `panoptes_oidc_state` cookies seamlessly.
- **Encrypted optional client secret:** Confidential OIDC clients encrypt `client_secret` at rest in `oidc_client_secrets` using AES-256-GCM under `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` with AAD `panoptes:oidc_client_secret:v1`. Public PKCE (`S256`) clients omit `client_secret` and work even when `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` is not set.
- **Environment precedence and backup exclusion:** If `PANOPTES_OIDC_ISSUER` is set in the environment, the Integrations panel renders a read-only **Managed by environment** summary (`source: "env"`, `locked_by_env: true`) with a working **Test discovery** check, and `oidc.config_save` / `oidc.config_clear` fail closed with HTTP `409`. Both `oidc_settings` and `oidc_client_secrets` are excluded from logical backups (`scripts/backup.mjs`) and have zero privileges for `panoptes_scanner`.

### Create the client secret file

Store the OIDC client secret in a dedicated `0400` file mounted into the API container, never in `.env`:

```sh
install -d -m 0755 /etc/panoptes
(umask 077; printf '%s\n' '<your-client-secret>' > /etc/panoptes/oidc-client-secret)
chmod 0400 /etc/panoptes/oidc-client-secret
```

## Authentication flow and security controls

1. **Discovery status (`GET /auth/oidc/status`):** Returns only `{ "enabled": boolean, "label": string }` so the sign-in page shows **Sign in with `<label>`** only when configured. Zero issuer URLs, client IDs, or secrets are exposed.
2. **Start (`GET /auth/oidc/start`):** Generates CSPRNG `state`, `nonce`, and PKCE `S256` `code_verifier`/`code_challenge`, seals them in a 10-minute AES-256-GCM encrypted `HttpOnly`, `SameSite=Lax` cookie (`panoptes_oidc_state`, `Path=/auth/oidc`), and redirects to the IdP `authorization_endpoint`.
3. **Callback (`GET /auth/oidc/callback`):** Clears `panoptes_oidc_state` immediately, checks `state` in constant time, exchanges `code` + `code_verifier` at `token_endpoint` over an SSRF-guarded DNS-pinned HTTPS connection (no redirects), fetches and caches `jwks_uri` (with one key-rotation refresh retry on unknown `kid`), and verifies the `id_token` signature (`RS256`, `ES256`, or `EdDSA`) using `node:crypto`.
4. **Claim enforcement:** Requires exact `iss`, `aud` (plus `azp` when multiple audiences are present), unexpired `exp`, bounded `iat`/`nbf`, constant-time `nonce` match, strict `email_verified === true`, and an explicit match in `PANOPTES_OIDC_ALLOWED_DOMAINS` or `PANOPTES_OIDC_ALLOWED_EMAILS`.
5. **Account resolution and session issuance:** Upserts or resolves the active Panoptes account in PostgreSQL, refuses disabled/suspended accounts (`403`), records `auth.signin` (or `auth.failed` with a fixed reason code on refusal) in the append-only `audit_log`, sets the standard `panoptes_session` `HttpOnly; SameSite=Strict` cookie, and redirects to `/`.

## Authentik OIDC setup

When connecting **Authentik** as an OAuth2/OpenID Connect provider (either via environment variables or live under **Settings -> Integrations**):

1. Create an **OAuth2/OpenID Provider** in Authentik:
   - **Client type:** Confidential (with `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` or mounted `PANOPTES_OIDC_CLIENT_SECRET_FILE`) or Public (PKCE `S256`, no client secret required).
   - **Redirect URIs / Origins (Strict):** `https://<your-panoptes-origin>/auth/oidc/callback` (exact match, matching the **Callback URL** shown in `/providers`).
   - **Include claims in ID token:** **Enabled** (Panoptes verifies identity claims directly from the signed `id_token`).
2. **Required `email_verified` Scope Mapping:** Authentik's built-in `authentik default OAuth Mapping: OpenID 'email'` emits `email_verified: false` unless explicitly mapped, which Panoptes rejects fail-closed (`401` with `email_unverified` in `audit_log`). Create a custom **Scope Mapping** with scope name `email`:

```python
# Standard top-level user attribute:
return {
    "email": request.user.email,
    "email_verified": bool(request.user.attributes.get("email_verified", False)),
}
```

If your Authentik flow stores verification status under nested `settings.email_verified`, use:

```python
settings = request.user.attributes.get("settings")
verified = isinstance(settings, dict) and bool(settings.get("email_verified", False))
return {
    "email": request.user.email,
    "email_verified": verified or bool(request.user.attributes.get("email_verified", False)),
}
```

3. **Replace the default `email` mapping on the provider:** Under **Advanced protocol settings -> Scopes**, select your custom `email` Scope Mapping and **remove** Authentik's default `OpenID 'email'` mapping (do not combine both, or Authentik may merge them unpredictably). Only set `email_verified: true` on user accounts after verifying that the person controls that email address.

## Troubleshooting

- **Startup fails with `PANOPTES_OIDC_CLIENT_SECRET_FILE must have owner-only permissions (0400)`:** Run `chmod 0400` on the mounted secret file and ensure it is a regular file, not a symlink.
- **Callback returns `401`:** Inspect `audit_log` for `capability = 'auth.failed'`. Fixed `reason` codes distinguish `state_mismatch`, `cookie_expired`, `claim_nonce`, `signature`, `claim_exp`, and `email_unverified` without recording token payloads.
- **Callback returns `403`:** Confirm the verified email matches `PANOPTES_OIDC_ALLOWED_DOMAINS` or `PANOPTES_OIDC_ALLOWED_EMAILS` and that the account is not suspended in **Team access**.
- **Interactive local demo mode:** To explore Panoptes locally with synthetic `Northwind Ledger` (`acme.example`) fixtures before wiring SSO, run `PANOPTES_DEMO_SEED=true pnpm demo` against a local development database and open the printed one-time sign-in URL for `demo@northwind.example`.
