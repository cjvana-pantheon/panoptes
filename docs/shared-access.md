# Sign in to the shared desk

[Handbook](README.md) / [Universal access gateways](access-gateways.md) / [OIDC SSO](oidc-sso.md) / [Team access](access.md) / [Service checks](operations-runbook.md)

Panoptes supports operating a shared desk behind **any of 7 access gateway and deployment modes** -- never locking teams into a single vendor:

1. **Localhost only (`localhost`):** Loopback-only workstation deployment with built-in one-time sign-in links.
2. **Tailscale Serve (`tailscale`):** Private Tailnet HTTPS with optional Tailscale Identity (`Tailscale-User-Login`) forward-auth or built-in sign-in links.
3. **Cloudflare Access (`cloudflare-access`):** Cloudflare Zero Trust + Cloudflare Tunnel with signed `Cf-Access-Jwt-Assertion` RS256 JWKS verification (detailed walkthrough below).
4. **Reverse proxy (`reverse-proxy`):** Caddy, Nginx, Traefik, Pangolin, or HAProxy with built-in login or fail-closed forward-auth via **Authelia**, **Authentik**, **oauth2-proxy**, or custom headers (pinned TCP peer CIDR allowlists + `0400` shared proxy secret).
5. **Standard OIDC SSO (`oidc`):** Direct Authorization Code + PKCE `S256` + JWKS verification against Okta, Microsoft Entra ID, Google Workspace, Auth0, Keycloak, or Authentik. See [OIDC single sign-on](oidc-sso.md).
6. **Zero-Trust and Cloud Gateway JWT (`gateway-jwt`):** Signed JWT verification for **Pomerium**, **Google Cloud IAP**, **AWS ALB OIDC**, or custom HTTPS JWKS gateways.
7. **Private network / WireGuard / VPN / LAN (`vpn-lan`):** Explicit private interface bind with internal TLS proxy templates.

See [Universal access gateways](access-gateways.md) for setup wizard commands (`pnpm run install:wizard -- --access-mode <mode>`), exact environment variables, peer CIDR rules, and troubleshooting across all 7 modes. All shared gateway modes support **multi-host allowlists (`PANOPTES_ALLOWED_HOSTS`)** and **separated private bearer/MCP/CLI listeners (`PANOPTES_ACCESS_CLIENT_PORT`)**.

## Sign in as an operator

Open your team's private HTTPS address. Use your own approved email address. A desk account belongs to one person. You can investigate a case without connecting a personal AI runner or ChatGPT account.

1. Complete authentication at your organization's configured gateway (Tailscale Identity, Authelia, Authentik, oauth2-proxy, Pomerium, Google Cloud IAP, AWS ALB, OIDC SSO, or Cloudflare Access).
2. Confirm your name and role in the account menu. An administrator can open **Team access**. If you opened a case link, you should land on that case.
3. For Cloudflare Access email-PIN deployments, enter your work address and the one-time PIN from your inbox in the same browser. Keep any one-time code private and never forward it.

**Sign out** ends the current desk session and, when the gateway provides a sign-out route (for example Cloudflare Access `/cdn-cgi/access/logout`, Authentik `/outpost.goauthentik.io/sign_out`, oauth2-proxy `/oauth2/sign_out`, Pomerium `/.pomerium/sign_out`, or Google IAP `/_gcp_iap/clear_login_cookie`), redirects you to end the upstream gateway session as well. Other desk tabs stop showing the previous account. To switch people on a shared computer, complete sign-out first and use separate browser profiles.

| What you see                     | What to do                                                                                                                                                                                                                                 |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| No sign-in email or SSO prompt   | Check the address, mail filters, or identity provider policy. An administrator can compare the address with the exact gateway allowlist. Passing the gateway alone cannot grant a desk role.                                               |
| Workspace access denied          | Check the active desk account and both the gateway policy and Panoptes allowlist (`PANOPTES_ACCESS_EMAILS`, `PANOPTES_TRUSTED_PROXY_*`, `PANOPTES_GATEWAY_JWT_*`, or `PANOPTES_OIDC_*`). After a role change or revocation, sign in again. |
| Your session has ended           | Select **Retry** to reload through the gateway. If your account changed, sign out of the gateway before selecting the new account.                                                                                                         |
| Too many sign-in attempts        | Wait a minute before retrying. Repeated requests can delay recovery.                                                                                                                                                                       |
| Unable to verify access          | Check connectivity, then select **Retry**. An operator can check the gateway, origin and signing-key or proxy-secret configuration, then [find why access was refused](#find-why-access-was-refused).                                      |
| You lost control of your mailbox | Tell an administrator through a verified private channel at once. They can suspend your account, remove the address from the gateway policy and origin allowlist, and revoke upstream sessions until control is restored.                  |

Opening two tabs at once should produce one sign-in. Allow the first tab to finish. If a tab closes during sign-in, wait up to 35 seconds, then select **Retry**. Browsers without Web Locks need writable site storage, including IndexedDB, to coordinate the tabs. If the browser blocks storage, use an up-to-date browser that supports Web Locks or allow storage for the desk only.

If **Checking your access** appears while you are working, leave the tab open and select **Retry** when the connection or gateway returns. If you see a rate limit, wait a minute first. The desk keeps the current form hidden in that tab and restores it after confirming the same account and role. A changed account, a confirmed denial, sign-out or a page reload discards unsaved text. Opening the desk in a second tab can trigger this check.

If the desk cannot check your identity on the first page, a small recovery page tailored to the active gateway appears without loading any case data. Select **Retry** to open the same address again, or sign out of the gateway to switch accounts. Ask the operator to confirm the exact allowlist, peer CIDR, shared secret, or signing-key service if the problem persists.

## Change access

[Team access](access.md) controls roles, sessions and job grants. Your external access gateway policy and Panoptes's origin allowlist (`PANOPTES_ACCESS_EMAILS`, `PANOPTES_TRUSTED_PROXY_EMAILS`/`DOMAINS`/`REQUIRED_GROUP`, `PANOPTES_GATEWAY_JWT_EMAILS`/`DOMAINS`, or `PANOPTES_OIDC_ALLOWED_*`) allow specific people to reach sign-in. All checks must agree.

- To add someone, confirm the address and authorized role. Create the account in **Team access**, update the protected origin allowlist if needed and restart the API. Add that exact address to the gateway policy last. Have the person verify their own sign-in. Account creation sends no invitation.
- To change roles, use **Make member** or **Make administrator** from another administrator account. Have the person sign in again through the gateway. Keep a second verified administrator available for recovery.
- To remove access, suspend the account immediately. Remove the exact address from the gateway policy and origin allowlist, apply the new settings and revoke that person's upstream gateway/IdP sessions. Verify that jobs no longer depend on that person's grants.
- To resume after **Revoke sessions and tokens**, return through the gateway after the change. Existing grants, unused links and paired AI draft runners stay revoked. Check the job owner and create replacements only as authorized.

A role change, suspension, restoration or revocation ends existing desk sessions. To return, the person needs an active account and a fresh gateway assertion (or fresh OIDC login) after the change. When a gateway can reissue assertions from an existing upstream session, revoke that person's upstream gateway or IdP sessions separately when removing access.

Each browser request on gateway-authenticated deployments requires a verified identity assertion (signed JWT for Cloudflare Access / Pomerium / Google Cloud IAP / AWS ALB / custom JWKS, or TCP-peer-pinned + `X-Panoptes-Proxy-Secret`-verified forward-auth headers for Tailscale / Authelia / Authentik / oauth2-proxy / custom proxies). The desk cookie is bound to the account and a digest of the assertion subject, expires at the earlier of 12 hours or the assertion's expiry, and reloading does not extend it. Personal runner credentials stay on the paired computer. Optional server-side [model provider](models.md) credentials live in `0400` secret files or the AES-256-GCM encrypted vault, start off by default, and belong to no person's session.

## Prepare a host

Use a reviewed checkout, Node.js 24 and Docker Compose 2.24.4 or newer with `!reset` and `!override` support. Keep the release, private settings and backups in owner-only directories. Keep database, API and service ports on loopback. Select a unique Compose project and ports through [setup](setup.md) or the [7-mode setup wizard](access-gateways.md). For a new installation, bootstrap the first approved administrator on loopback before connecting the hostname. Use the local session to add the other approved accounts and sign out. For a migration, restore the matching release to a new database and verify the accounts first.

### Generalized shared-host settings (all gateways)

These API settings work across **every** shared gateway and OIDC mode:

| Setting                       | Purpose                                                                                                                                                               |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PANOPTES_PUBLIC_URL`         | Canonical public HTTPS origin, such as `https://desk.example.test`. Omit the final slash.                                                                             |
| `PANOPTES_ALLOWED_HOSTS`      | Optional comma-separated additional allowed `Host` headers (`hostname` or `hostname:port`, no wildcards) for dual-hostname access (for example Tailnet + custom DNS). |
| `PANOPTES_ACCESS_CLIENT_PORT` | Dedicated loopback port separating bearer-authenticated REST, Streamable HTTP MCP (`/mcp`), OTLP (`/v1/logs`), and paired runners from the public browser listener.   |
| `PANOPTES_CLIENT_PORT`        | Host/container port mapped by Compose to `PANOPTES_ACCESS_CLIENT_PORT` (default `58081`).                                                                             |

For Tailscale Serve, reverse proxies (Caddy, Nginx, Traefik, Pangolin, HAProxy + Authelia/Authentik/oauth2-proxy/Custom), Gateway JWT (Pomerium, Google Cloud IAP, AWS ALB), OIDC SSO, or VPN/LAN configurations, follow the exact recipes in [Universal access gateways](access-gateways.md) and [OIDC single sign-on](oidc-sso.md).

### Cloudflare Access overlay walkthrough

If you deploy behind **Cloudflare Zero Trust + Cloudflare Tunnel**, create a dedicated [self-hosted application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) for the whole hostname. Use a dedicated reusable Allow policy with the exact approved addresses, the intended identity provider and a 12-hour session. Review the effective application policy, default denial, DNS conflicts and origin before publishing. Avoid wildcard domains, path exceptions and shared administrator identities.

The application follows the organization's Access MFA setting. If sign-in uses email one-time PINs without a second factor, anyone who controls an allow-listed mailbox can sign in as that person, so mailbox security and exact allowlists are the control. Keep both lists exact and remove an address as soon as its mailbox is in doubt. An organization that wants a second factor turns on [independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/) for the whole organization first, then requires it on this application.

The [Access overlay](../compose.access.yaml) reads the settings below. These examples are fictional. Replace them in the protected environment used for Compose. Keep the generated database and usage secrets separate from the Access settings. Never print a resolved Compose configuration.

| Setting                       | Purpose                                                                                                               |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `PANOPTES_ACCESS_ORIGIN`      | Canonical HTTPS origin, such as `https://desk.example.test`. Omit the final slash.                                    |
| `PANOPTES_ACCESS_ISSUER`      | Exact team issuer, such as `https://example-team.cloudflareaccess.com`.                                               |
| `PANOPTES_ACCESS_AUDIENCE`    | The Access application AUD tag, 64 lowercase hexadecimal characters.                                                  |
| `PANOPTES_ACCESS_EMAILS`      | Individual addresses separated by commas, such as `first@example.test,second@example.test`. Keep each address unique. |
| `PANOPTES_CLIENT_PORT`        | Private service port on the host and inside the container. The documented default is `58081`.                         |
| `PANOPTES_ACCESS_CLIENT_PORT` | Direct server deployment only. Leave unset to omit the service listener. Compose sets it from the preceding port.     |

The overlay sets the public origin for the API and worker and removes the managed ChatGPT volume. Leave additional allowed origins empty. The trusted proxy supplies a client IP for a short-lived rate limit and an opaque audit tag. The API checks signing keys at the team's certificates endpoint, with a three-second timeout, a ten-minute cache and a thirty-second cooldown for an unknown key. Failed verification denies access. No email header, query parameter or local link can replace the assertion.

From the release directory, keep the same file selection for every command. Include any separately approved worker environment and reader overlay after the base files. If the deployment uses a wrapper, keep using it throughout recovery.

```sh
export COMPOSE_FILE=compose.yaml:compose.access.yaml
export COMPOSE_ENV_FILES=.env,access.env
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
docker compose port api 58080
docker compose port api 58081
```

The example uses default ports. For a custom browser or client port, pass that exact port to `docker compose port api`. The overlay uses the same browser port on the host and inside the API container.

On the host, check `/healthz` through loopback using the published API port. The public host should never return database health. Use a dedicated outbound [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) with the exact hostname pointing to the browser port only. Have the connector validate the same Access team and audience. Preserve the public Host header. End the ingress list with a 404. Keep the tunnel credential in an owner-only file and use a process supervisor. The host needs no public ingress for either listener. Never route a general reverse proxy or another hostname to the private client port.

Before a handoff (on any gateway mode), test the root, a deep link and the API without a session. They must reach your gateway login before any desk content. Verify sign-in with each intended user in their own browser. Where the organization requires MFA, verify that too. Confirm the account menu, roles, reload, sign-out, a revoked session and restored access. Review **Audit log** for the corresponding operations. A healthy connector and a login page cover only the first part of this check.

## Find why access was refused

A person can pass an external access gateway and still see **Unable to verify access**. The API then refused the gateway assertion or forward-auth headers on that request. The browser receives the same answer for every cause. Only an operator can read the cause, as one fixed code.

- An administrator opens **Audit log**, chooses the capability `auth.failed` and reads `reason` under **Arguments**.
- On the host, the [API request log](operations-runbook.md#inspect-a-failure-privately) has the same code as `reason` on the line for that request.

After ten refusals from one client in a minute the desk answers with status 429 and adds no `auth.failed` entry. The request log line still has the code. An `auth.failed` entry with the credential `session` and no `reason` means the gateway assertion passed and the desk refused the session afterwards (for example after a role change or revocation).

A code never holds an address, a claim value, any part of the assertion or an error message. Keep gateway assertions and proxy secrets private. Never copy them from a browser to inspect them.

For Trusted Forward-Auth Proxy (`untrusted_peer`, `missing_secret`, `invalid_secret`, `missing_header`, `duplicate_header`, `invalid_header`, `invalid_email`, `not_allowed`, `missing_group`) and Pomerium / Google Cloud IAP / AWS ALB Gateway JWT (`signer`, `alg`, `typ`, `kid`, etc.), see [Troubleshooting gateway refusals](access-gateways.md#troubleshooting-gateway-refusals). For Cloudflare Access JWT assertions, the fixed codes are:

| Code                   | What it means                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `missing`              | The request reached the API with no `Cf-Access-Jwt-Assertion` header. Check that the tunnel forwards it and that the Access application covers the whole hostname.                                                                                                                                                                                                                                                                                    |
| `malformed`            | The header is not one compact token in three parts, or it is longer than 16,384 characters. A proxy that joins two header values causes this.                                                                                                                                                                                                                                                                                                         |
| `jws_invalid`          | The value could not be read as a signed token. For example, its header is not JSON or names no algorithm.                                                                                                                                                                                                                                                                                                                                             |
| `jwt_invalid`          | The signed payload is not a JSON object.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `alg`                  | The token is not signed with RS256.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `no_key`               | No signing key published by the team matches the token's key ID. Check the team name in `PANOPTES_ACCESS_ISSUER`. The desk rereads the published keys for an unknown key ID at most once every 30 seconds.                                                                                                                                                                                                                                            |
| `many_keys`            | More than one published key could match, normally because the token names no key ID.                                                                                                                                                                                                                                                                                                                                                                  |
| `kid`                  | The token's header names no key ID.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `signature`            | The signature does not match the published key with that key ID.                                                                                                                                                                                                                                                                                                                                                                                      |
| `claim_<claim>_<kind>` | A standard check failed. The claim is `typ` (the optional token type in the header, which when present must be `JWT` or `application/jwt`), `iss` (issuer), `aud` (audience), `exp` (expiry), `nbf` (start) or `iat` (issue time). The kind is `missing`, `invalid` (not a number) or `check_failed` (the value was refused). A refused `iss` or `aud` points to the issuer and audience settings. A refused `nbf` or `exp` points to the host clock. |
| `claim_other`          | A standard check failed outside those claims and kinds.                                                                                                                                                                                                                                                                                                                                                                                               |
| `shape_<field>`        | The identity failed the desk's own check on one field: `type`, `email`, `sub`, `aud`, `exp`, `iat`, `nbf`, `common_name`, `service_token_id` or `service_token_status`. The desk accepts an application token for one person, with an email address, a subject and whole-number times. The last three fields mark a service token. When several fields fail, the code names the first one in this order.                                              |
| `shape_other`          | The identity failed the desk's own check on another field.                                                                                                                                                                                                                                                                                                                                                                                            |
| `not_listed`           | The address in the token is not in `PANOPTES_ACCESS_EMAILS`.                                                                                                                                                                                                                                                                                                                                                                                          |
| `issued_ahead`         | The token's issue time is later than the host clock. Check time synchronization on the host.                                                                                                                                                                                                                                                                                                                                                          |
| `expired`              | The assertion expired while the request was being checked. An expiry found during verification is `claim_exp_check_failed`.                                                                                                                                                                                                                                                                                                                           |
| `other`                | The verifier gave no more specific cause.                                                                                                                                                                                                                                                                                                                                                                                                             |

An omitted `typ` header is allowed because Cloudflare Access application assertions omit it. An explicit non-JWT `typ` header fails with `claim_typ_check_failed`.

## Connect a computer

Use a separately authorized private connection (`PANOPTES_ACCESS_CLIENT_PORT`, default `58081`) for REST, Streamable HTTP MCP (`/mcp`), OpenTelemetry logs, and an optional local AI draft runner (`openrouter`, `anthropic`, `openai`, `gemini`, `ollama`, or `codex`). Normal desk users only need a browser. Signed-in administrators can view the exact live `private_client_port`, `panoptes` server identity, `Origin` check rule, and copyable read-only smoke test on **API tokens** (`/tokens`, backed by `GET /api/v1/mcp/onboarding`) instead of assuming port `58081`.

Choose the private connection path that matches your deployment:

- **Local / loopback direct (same host):** Connect directly to `http://127.0.0.1:<port>/mcp` on the host running Panoptes.
- **Non-SSH private network / Tailscale / VPN:** Route over your private Tailnet or WireGuard/VPN (`http://<tailscale-ip>:<port>/mcp`) without an SSH tunnel. Because separated `clientsOnly` listeners require a loopback `Host` and a loopback or container-local TCP peer, terminate on a host-local or pod-network forwarder rather than exposing the private listener directly to CGNAT (`100.64.0.0/10`) or public peers.
- **Non-SSH Kubernetes in-cluster Service:** Reach the cluster-internal Service at `http://panoptes-api.<namespace>.svc.cluster.local:<port>/mcp` (or `<fullname>-mcp` when `service.mcp.enabled` and `api.mcpPort.enabled` are enabled in the Helm chart) with no SSH required.
- **SSH local port-forward (optional fallback):** When direct private network or in-cluster routing is unavailable, a trusted operator with SSH forwarding rights can open a dedicated loopback forward (replace the example alias and port `58081` with your verified host and actual `PANOPTES_ACCESS_CLIENT_PORT`):

```sh
ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no -L 127.0.0.1:58081:127.0.0.1:58081 desk-host
```

Keep the connection open. Use the same port on the workstation, host and client commands. Replace every instance of `58081` when the host uses a custom port. Port 80 is unsupported. If the installation has no private listener, pairing and service connections are unavailable. The private listener accepts only scoped bearer requests for [capabilities and MCP](api.md) or [logs](telemetry.md). No public sign-in, browser cookie or dashboard is available on that port.

When connecting an MCP client over the private listener:

- **Server identity and `Origin` check:** `initialize` returns `serverInfo.name: "panoptes"` with the live release version. Non-browser CLI and MCP clients should omit the `Origin` header or send `http://127.0.0.1:<port>`; sending the public browser origin (for example `https://desk.example.test`) or any other origin returns `403 Unexpected request origin.`.
- **Secret store and rotation:** Store bearer tokens in macOS Keychain, Linux `secret-tool`, 1Password CLI (`op`), or a mode-`0600` env file -- never paste plaintext tokens into `.mcp.json` or agent config JSON. Use separate expiring grants (1 to 365 days) for each job; **API tokens** flags tokens expiring within 14 days and expired tokens so you can rotate via your secret store and revoke superseded grants. Recheck the receiving account after a restore.
- **Read-only MCP verification:** Confirm the private port and token with strictly read-only `initialize` and `tools/list` probes using a `read`-scoped token from `$PANOPTES_MCP_TOKEN`:

```sh
MCP_URL="http://127.0.0.1:58081/mcp" # Match your actual PANOPTES_ACCESS_CLIENT_PORT

curl -fsS -X POST "$MCP_URL" \
  -H "Authorization: Bearer $PANOPTES_MCP_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2025-11-25" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"panoptes-smoke","version":"1.0.0"}}}'

curl -fsS -X POST "$MCP_URL" \
  -H "Authorization: Bearer $PANOPTES_MCP_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2025-11-25" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

To pair a personal workstation runner, sign in to the shared desk in your default browser. In another terminal in the reviewed checkout, use the matching origin pair and your chosen AI provider (`openrouter`, `anthropic`, `openai`, `gemini`, `ollama`, or `codex`):

```sh
export PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58081
export PANOPTES_INVESTIGATOR_BROWSER_ORIGIN=https://desk.example.test
pnpm investigator --connect --provider openrouter
```

Before opening the browser, the client checks the private listener and compares its `client_for` origin with the expected browser address. A healthy local desk or the browser port cannot pass that check. Verify the SSH destination separately. Confirm the matching code on **My draft usage**, then complete provider verification (or local ChatGPT login when using `--provider codex`). Keep the terminal open to run the client. After stopping it, use the same two variables with `pnpm investigator --watch --provider <provider>` to resume. Changing either address selects a separate pairing. If the connection drops after confirmation, keep the client open while it retries. If it stops without saving the pairing, the desk may already have replaced your previous grant. Verify both addresses, restore the forward and run `pnpm investigator --connect --provider <provider>` again. Check [the case data and personal limits](investigations.md) before enabling drafts. A restored database has no active personal pairing. An unpaired user can continue ordinary case work.

## Forward Mac reads

The [Mac reader](provider-sync.md) uses the signed-in GitHub and Netlify clients. Leave their credentials on the Mac. A direct VPS worker can keep using dedicated provider read grants while the Mac sleeps. The four projected reads depend on the Mac, its login session and the private connection.

1. On a reviewed build machine run `pnpm run providers:build` and `pnpm run providers:relay:build`. Install the matching reader as documented. Keep the transport bundle and its destination under operator control.
2. On the server prepare `~/.local/share/panoptes-shared-desk/reader` with mode `0700`. Put the exact approved `targets.private` there with mode `0600`. Create its `inbox` directory with mode `0755`. The private parent limits host access. Mount just the inbox read-only at `/run/panoptes/providers` on the worker. Set both local provider selections to the approved labels and resources.
3. Install an owner-only executable named `receive` in the reader directory. Have it exec the absolute Node 24 path and the reviewed `provider-relay.mjs` bundle with the single argument `receive`. Use an existing trusted SSH alias and verify the host key. The receiver reads only bounded, validated projections from standard input.
4. Verify the receiver and approved selection with `node dist/provider-relay.mjs send desk-host` from the Mac after a successful read. Substitute the trusted SSH alias throughout this procedure. Both ends must run the same release. A complete transfer checks the selection and declared record count before writing. Repeated observations never advance freshness.
5. Replace the Mac's collection-only launch service with the combined cycle below. Confirm that the current service belongs to this installation and matches its prepared definition. Keep that original definition for rollback. Stop between reads. Preserve any customizations separately and reconcile them before switching.

```sh
set -eu
umask 077
base="$HOME/Library/Application Support/Panoptes/Provider sync"
label=io.panoptes.provider-sync
service="$HOME/Library/LaunchAgents/$label.plist"
domain="gui/$(id -u)"
cmp "$service" "$base/$label.plist"
node dist/provider-relay.mjs launch-file desk-host > "$base/relay.plist"
plutil -lint "$base/relay.plist"
install -m 600 dist/provider-relay.mjs "$base/provider-relay.mjs"
launchctl bootout "$domain/$label"
install -m 600 "$base/relay.plist" "$service"
launchctl bootstrap "$domain" "$service"
```

The one service runs at login and every five minutes. A lock prevents overlapping reads. Each cycle attempts to forward the results even if one provider fails. Exit 0 means the cycle completed. Exit 1 means a source failed or a result is missing. Exit 2 means the installation or connection needs attention. The Mac has to be awake and signed in, with host trust and noninteractive SSH access available in that login. No SSH agent is forwarded.

Run `node dist/provider-sync.mjs status` on the Mac. In **Integrations** on the shared desk, check a successful observation for each selected target and a second, newer observation after the next scheduled cycle. Check freshness again after a restart. An observation older than 15 minutes cannot establish current service health.

If delivery stops, check the login session, provider CLIs, matching target selections, host trust and folder permissions. Never resubmit raw replies. If a stored projection is malformed, pause the sender, preserve the file in an owner-only quarantine folder outside the inbox and verify the worker's latest checkpoint. Restart the sender and check a fresh observation against that checkpoint. Other healthy records can continue after a partial failure.

To restore the collection-only reader, stop the combined service using the same `launchctl bootout` command. Install `"$base/$label.plist"` at `"$service"` with mode `0600` and run the same bootstrap command. Verify the first two cycles. The shared desk will stop receiving these observations. To restore shared forwarding, use the matching receiver and reapply the procedure above. To retire the reader entirely, follow [Storage and recovery](provider-sync.md#storage-and-recovery).

## Recover the desk

Keep a matching source archive, data backup and protected host settings (including gateway allowlists and any `0400` proxy or OIDC secret files). Check [what recovery omits](recovery.md). For incompatible releases, preserve each original and rehearse a data-only transfer into a separate database. Reject imports with absent related events, unknown identity mappings, unexpected jobs or failed counts. Label reconstructed history and avoid replaying notifications or enabling prior automation.

To roll back, remove the public route first, pause the new readers and stop the new application services. Keep their database and a fresh backup of any new work. Restore the previous service configuration and verify its loopback health and data. Reconcile changes made after the switch before reopening writes. Do not point the shared hostname at an installation that accepts local sign-in links unless intended. Keep the external access gateway policy in place until the DNS route is gone.

For a normal recovery, restore to a new database, apply reviewed forward migrations, reinstall the overlays and verify the effective roles, protected origin, gateway policy and provider checkpoints. Resume only the intended writer. Re-establish service grants and personal pairings separately. Inspect **Integrations**, **Audit log** and **Cases** after restart.
