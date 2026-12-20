# OIDC single sign-on (SSO)

[Operator handbook](./README.md) / [Access and permissions](./access.md) / [Configuration](./configuration.md)

Panoptes supports standard OpenID Connect (OIDC) Authorization Code Flow with PKCE (`S256`) and JWKS signature verification using built-in Node.js `node:crypto` and `fetch`. OIDC SSO is **off by default** and requires explicit allowlists and a server-side `0400` client secret file before starting.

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

### Create the client secret file

Store the OIDC client secret in a dedicated `0400` file mounted into the API container, never in `.env`:

```sh
install -m 0400 /dev/null /etc/panoptes/oidc-client-secret
printf '%s\n' '<your-client-secret>' > /etc/panoptes/oidc-client-secret
chmod 0400 /etc/panoptes/oidc-client-secret
```

## Authentication flow and security controls

1. **Discovery status (`GET /auth/oidc/status`):** Returns only `{ "enabled": boolean, "label": string }` so the sign-in page shows **Sign in with `<label>`** only when configured. Zero issuer URLs, client IDs, or secrets are exposed.
2. **Start (`GET /auth/oidc/start`):** Generates CSPRNG `state`, `nonce`, and PKCE `S256` `code_verifier`/`code_challenge`, seals them in a 10-minute AES-256-GCM encrypted `HttpOnly`, `SameSite=Lax` cookie (`panoptes_oidc_state`, `Path=/auth/oidc`), and redirects to the IdP `authorization_endpoint`.
3. **Callback (`GET /auth/oidc/callback`):** Clears `panoptes_oidc_state` immediately, checks `state` in constant time, exchanges `code` + `code_verifier` at `token_endpoint` over an SSRF-guarded DNS-pinned HTTPS connection (no redirects), fetches and caches `jwks_uri` (with one key-rotation refresh retry on unknown `kid`), and verifies the `id_token` signature (`RS256`, `ES256`, or `EdDSA`) using `node:crypto`.
4. **Claim enforcement:** Requires exact `iss`, `aud` (plus `azp` when multiple audiences are present), unexpired `exp`, bounded `iat`/`nbf`, constant-time `nonce` match, strict `email_verified === true`, and an explicit match in `PANOPTES_OIDC_ALLOWED_DOMAINS` or `PANOPTES_OIDC_ALLOWED_EMAILS`.
5. **Account resolution and session issuance:** Upserts or resolves the active Panoptes account in PostgreSQL, refuses disabled/suspended accounts (`403`), records `auth.signin` (or `auth.failed` with a fixed reason code on refusal) in the append-only `audit_log`, sets the standard `panoptes_session` `HttpOnly; SameSite=Strict` cookie, and redirects to `/`.

## Troubleshooting

- **Startup fails with `PANOPTES_OIDC_CLIENT_SECRET_FILE must have owner-only permissions (0400)`:** Run `chmod 0400` on the mounted secret file and ensure it is a regular file, not a symlink.
- **Callback returns `401`:** Inspect `audit_log` for `capability = 'auth.failed'`. Fixed `reason` codes distinguish `state_mismatch`, `cookie_expired`, `claim_nonce`, `signature`, `claim_exp`, and `email_unverified` without recording token payloads.
- **Callback returns `403`:** Confirm the verified email matches `PANOPTES_OIDC_ALLOWED_DOMAINS` or `PANOPTES_OIDC_ALLOWED_EMAILS` and that the account is not suspended in **Team access**.
- **Interactive local demo mode:** To explore Panoptes locally with synthetic `Northwind Ledger` (`acme.example`) fixtures before wiring SSO, run `PANOPTES_DEMO_SEED=true pnpm demo` against a local development database and open the printed one-time sign-in URL for `demo@northwind.example`.
