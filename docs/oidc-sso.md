# OIDC single sign-on (SSO)

[Operator handbook](./README.md) / [Access and permissions](./access.md) / [Configuration](./configuration.md)

Panoptes supports standard OpenID Connect (OIDC) Authorization Code Flow with PKCE (`S256`) and JWKS signature verification using built-in Node.js `node:crypto` and `fetch`. OIDC SSO is **off by default** and can be configured either via environment variables (read-only precedence, requiring a `0400`/`0440` client secret file) or live in the web console under **Settings -> Integrations** (`/providers`, backed by `oidc.config_get`, `oidc.config_save`, `oidc.config_clear`, and `POST /api/v1/auth/oidc/test`) with zero pod restarts.

Browser sign-in and the [LiteLLM token broker](models.md#get-keys-from-an-oidc-broker) use separate settings. The worker can request a short-lived gateway key without enabling browser SSO. Keep the broker token file out of the API service and configure browser sign-in independently.

## Supported identity providers

Any standards-compliant OIDC provider that publishes `/.well-known/openid-configuration`, supports PKCE `S256`, and signs `id_token` assertions with `RS256`, `ES256`, or `EdDSA` works with Panoptes -- including Okta, Microsoft Entra ID, Google Workspace, Auth0, Keycloak, and Authentik.

Register the callback URL on your identity provider as:

```text
https://<your-panoptes-origin>/auth/oidc/callback
```

## Configuration settings

All `PANOPTES_OIDC_*` variables apply to the API service only. Leave all of them blank or unset to keep OIDC disabled. OIDC SSO cannot be enabled at the same time as any other external access gateway ([Cloudflare Access](./shared-access.md), [Trusted Proxy, or Gateway JWT](./access-gateways.md)).

| Setting                            | Required                | Accepted input and security boundary                                                                                                                                                                                                      |
| ---------------------------------- | ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PANOPTES_OIDC_ISSUER`             | Yes                     | Canonical HTTPS issuer URL (for example, `https://id.northwind.example`). Must match the discovery document `issuer` and ID token `iss` exactly. Private/loopback IPs are blocked.                                                        |
| `PANOPTES_OIDC_CLIENT_ID`          | Yes                     | OIDC client identifier issued by your identity provider.                                                                                                                                                                                  |
| `PANOPTES_OIDC_CLIENT_SECRET_FILE` | Yes                     | Absolute path to an owner-only (`0400`) or Kubernetes projected (`0440`) regular file containing the client secret. Arbitrary symlinks and world-readable files are refused. Never set `PANOPTES_OIDC_CLIENT_SECRET`.                     |
| `PANOPTES_OIDC_TRUST_MODE`         | Optional                | Authorization and provisioning policy: `allowlist` (default), `existing_accounts`, `idp_groups`, or `issuer`. All four modes strictly require `email_verified === true`, cryptographic signature, `iss`, `aud`, `nonce`, `exp`, and PKCE. |
| `PANOPTES_OIDC_ALLOWED_DOMAINS`    | `allowlist` mode        | Comma-separated lowercase email domains allowed to sign in (for example, `northwind.example,acme.example`). Required with `allowlist` unless `PANOPTES_OIDC_ALLOWED_EMAILS` is set; optional additional filter in `existing_accounts`.    |
| `PANOPTES_OIDC_ALLOWED_EMAILS`     | `allowlist` mode        | Comma-separated lowercase email addresses allowed to sign in (for example, `auditor@partner.example`). Required with `allowlist` unless `PANOPTES_OIDC_ALLOWED_DOMAINS` is set; optional additional filter in `existing_accounts`.        |
| `PANOPTES_OIDC_ALLOWED_GROUPS`     | `idp_groups` mode       | Comma-separated OIDC `groups` claim values granting `member` access in `idp_groups` mode (up to 100 entries). Required with `idp_groups` unless `PANOPTES_OIDC_ADMIN_GROUPS` is set.                                                      |
| `PANOPTES_OIDC_ADMIN_GROUPS`       | Optional / `idp_groups` | Comma-separated OIDC `groups` claim values granting the Panoptes `admin` role. Users outside these groups receive `member` when `PANOPTES_OIDC_ADMIN_GROUPS` is configured; when unset, existing account roles stay unchanged.            |
| `PANOPTES_OIDC_LABEL`              | Optional                | Button label shown on `/signin` as **Sign in with `<label>`**. Defaults to `SSO`. 1 to 48 printable ASCII characters.                                                                                                                     |
| `PANOPTES_OIDC_SCOPES`             | Optional                | Space-separated OIDC scopes. Defaults to `openid email profile`. Must include `openid`. Include `groups` when using `idp_groups` or `PANOPTES_OIDC_ADMIN_GROUPS` with IdPs that require it.                                               |

## Trust modes

All four trust modes enforce identical cryptographic ID token validation (`RS256`/`ES256`/`EdDSA` via JWKS), PKCE `S256`, `state`, `nonce`, `iss`, `aud`/`azp`, `exp`/`iat`/`nbf`, and strict boolean `email_verified === true`. They differ only in how verified users are authorized and whether Panoptes auto-provisions new accounts:

| Trust mode            | Required policy inputs                                     | Auto-provisioning | Email domain restriction                           | Best fit                                                                                 |
| --------------------- | ---------------------------------------------------------- | ----------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `allowlist` (default) | `allowed_domains` or `allowed_emails` (at least one)       | Yes               | Required match against configured domains/emails   | Corporate workspaces with one or more verified email domains.                            |
| `existing_accounts`   | None (existing active rows in Panoptes `accounts` table)   | No (fail-closed)  | Optional (leave blank for any email domain)        | Homelabs or invite-only teams managing users directly in **Team access** (`/people`).    |
| `idp_groups`          | `allowed_groups` or `admin_groups` (at least one)          | Yes               | None (authorized strictly via OIDC `groups` claim) | Authentik, Keycloak, or Okta teams using IdP groups with mixed or personal emails.       |
| `issuer`              | None (explicit operator opt-in; enforce policy in the IdP) | Yes               | None (trusts IdP application-policy boundary)      | IdPs enforcing per-application access policies (for example, Authentik Policy Bindings). |

- **`allowlist` (default):** Preserves strict fail-closed backwards-compatible behavior. Users whose verified email or domain matches `allowed_emails` / `allowed_domains` sign in and auto-provision as `member` (or `admin` if `admin_groups` matches).
- **`existing_accounts`:** Looks up an existing active (`disabled_at is null`) account by email in Panoptes. Users with any verified email domain (for example, `ops@personal-mail.example`) sign in cleanly once added in **Team access** (`/people`), preserving their assigned Panoptes role when `admin_groups` is empty. Unknown emails and suspended accounts are rejected with HTTP `403` without creating a row in `accounts`. Operators may optionally layer `allowed_domains` or `allowed_emails` on top.
- **`idp_groups`:** Authorizes any verified user whose OIDC `groups` claim matches `admin_groups` (`admin` role) or `allowed_groups` (`member` role), regardless of email domain, and auto-provisions active accounts. Users outside both group lists are rejected with HTTP `403`. Ensure your IdP emits the `groups` claim in the ID token (often requiring `PANOPTES_OIDC_SCOPES="openid email profile groups"`).
- **`issuer`:** Opt-in mode for operators whose IdP already restricts who can obtain an ID token for this client (such as Authentik Application Policy Bindings or Okta application assignments). Any cryptographically verified user with `email_verified === true` auto-provisions as `member` (or `admin` if `admin_groups` matches). Always restrict client access inside your IdP before selecting `issuer`.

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
4. **Claim enforcement:** Requires exact `iss`, `aud` (plus `azp` when multiple audiences are present), unexpired `exp`, bounded `iat`/`nbf`, constant-time `nonce` match, strict `email_verified === true`, and authorization under the active `PANOPTES_OIDC_TRUST_MODE` (`allowlist`, `existing_accounts`, `idp_groups`, or `issuer`).
5. **Account resolution and session issuance:** Resolves or auto-provisions (except in `existing_accounts` mode, which strictly refuses unknown emails without creating an account) the active Panoptes account in PostgreSQL, refuses disabled/suspended accounts (`403`), records `auth.signin` (or `auth.failed` with a fixed reason code on refusal) in the append-only `audit_log`, sets the standard `panoptes_session` `HttpOnly; SameSite=Strict` cookie, and redirects to `/`.

## Red-team permissions after SSO

SSO establishes identity; the current Panoptes account role still controls [red-team operations](redteam.md#api-and-mcp-boundaries). Creating or changing execution rules, saving principal authorization, and queuing execution require an active administrator's browser session. Target traffic additionally requires workflow consent and, for offensive actions, a fresh action acknowledgement. Recon drafts remain available without active-testing consent. A member can perform permitted human review with `triage`. An IdP assertion, API token, or MCP grant cannot replace an account-only administrator action.

Review workflow consent separately when changing access. Removing an IdP group is not workflow cancellation. **Revoke execution consent** blocks future dispatches; an in-flight request or build may finish. See [demotion behavior](#demote-an-administrator) before relying on a group change to remove access.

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
4. **Choose a trust mode that eliminates manual email allowlist drift:**
   - **Manage users in Panoptes (`existing_accounts`):** Set `PANOPTES_OIDC_TRUST_MODE=existing_accounts` (or select **Existing Panoptes accounts** in `/providers`). Add teammates in **Team access** (`/people`) with any email domain and leave `allowed_domains`/`allowed_emails` blank -- only existing active Panoptes accounts can sign in.
   - **Manage access in Authentik groups (`idp_groups`):** Set `PANOPTES_OIDC_TRUST_MODE=idp_groups`, `PANOPTES_OIDC_ALLOWED_GROUPS=panoptes-users`, `PANOPTES_OIDC_ADMIN_GROUPS=panoptes-admins`, and `PANOPTES_OIDC_SCOPES="openid email profile groups"`. Add users to `panoptes-users` or `panoptes-admins` in Authentik with no email-domain allowlist required.
   - **Manage access in Authentik Application Policy Bindings (`issuer`):** Attach group or user policy bindings directly on your Authentik Application for Panoptes, then set `PANOPTES_OIDC_TRUST_MODE=issuer` (with optional `PANOPTES_OIDC_ADMIN_GROUPS=panoptes-admins`). Only users permitted by Authentik's application policy receive an ID token for the Panoptes client.

## Demote an administrator

A member retains triage authority for [behavioral insights](behavioral-edr-siem.md#capabilities-and-console-views). The hourly analysis runs under the worker identity independently of browser sign-in.

With `PANOPTES_OIDC_ADMIN_GROUPS` set, a person removed from every administrator group is demoted when they next complete single sign-on. Panoptes changes the role to `member`, revokes their API tokens and unused sign-in links, and clears their runner pairing. Sessions that are still open keep working with member access. **Audit log** records the role change with the number of tokens revoked.

Some removals do not end the tokens and links. In these cases use **Suspend access** or **Revoke sessions and tokens** in **Team access** (`/people`):

- **The person has not signed in since the removal.** Panoptes does not poll the identity provider.
- **The trust mode is `idp_groups` and the person is in none of the listed groups.** Sign-in is refused with `403` and the account does not change. The administrator role, tokens and links all stay. Use **Suspend access**.
- **The ID token has no `groups` claim.** In the other trust modes the role changes, but the tokens and links stay, and no later sign-in revokes them. The audit entry has the reason `no_groups_claim`. Request the `groups` scope. Some identity providers leave the claim out when a person is in no group.

The last active administrator keeps the role and credentials. Make another person an administrator first.

## Troubleshooting

A browser that is refused on `/auth/oidc/start` or `/auth/oidc/callback` gets a page with a link back to sign-in. Other clients get the JSON error. Both keep the status code, and neither names the failed check.

- **Startup fails with `PANOPTES_OIDC_CLIENT_SECRET_FILE must have owner-only permissions (0400)`:** Run `chmod 0400` on the mounted secret file and ensure it is a regular file, not a symlink.
- **Callback returns `401` ("Sign-in did not finish"):** Inspect `audit_log` for `capability = 'auth.failed'`. Fixed `reason` codes distinguish `state_mismatch`, `cookie_expired`, `claim_nonce`, `signature`, `claim_exp`, and `email_unverified` without recording token payloads.
- **Callback returns `403` ("This account does not have access"):** Check the active trust mode: in `allowlist` mode confirm the verified email matches `allowed_domains`/`allowed_emails`; in `existing_accounts` mode confirm an active (non-suspended) account exists in **Team access** (`/people`); in `idp_groups` mode confirm the ID token `groups` claim includes an entry from `allowed_groups` or `admin_groups` and `groups` is requested in `scopes`; in all modes confirm the account is not suspended in **Team access**.
- **`429` ("Too many sign-in attempts"):** More than 10 refused attempts came from one address within a minute. Wait the number of seconds in `Retry-After`.
- **`503` ("Single sign-on is not available"):** Panoptes could not reach the identity provider, read its response or load the client secret. Check the issuer address, DNS and outbound access from the API. Check that the API can read the file in `PANOPTES_OIDC_CLIENT_SECRET_FILE`. For a secret saved in **Settings -> Integrations**, check that `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` still holds the key that encrypted it. If the key changed, save the client secret again.
- **Interactive local demo mode:** To explore Panoptes locally with synthetic `Northwind Ledger` (`acme.example`) fixtures before wiring SSO, run `PANOPTES_DEMO_SEED=true pnpm demo` against a local development database and open the printed one-time sign-in URL for `demo@northwind.example`.
