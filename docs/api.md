# Integrations and permissions

On a [shared desk](shared-access.md#connect-a-computer) or any [access gateway](access-gateways.md) deployment with `PANOPTES_ACCESS_CLIENT_PORT`, use the private loopback listener for bearer-authenticated REST, MCP, OpenTelemetry (`/v1/logs`), SIEM (`/v1/siem/ingest`), and eBPF EDR (`/v1/edr/ingest`, `/v1/edr/heartbeat`) telemetry intake. The public hostname accepts browser sessions only. The website opens its own session with an empty JSON object at `POST /api/v1/session/access`. Its identity comes from the verified gateway assertion (Cloudflare Access, Trusted Forward-Auth Proxy, or Gateway JWT). Jobs cannot use this endpoint. The link exchange, `accounts.create_signin_link`, and local password/passkey endpoints (`/api/v1/session/password`, `/api/v1/auth/passkey/*`, `/api/v1/account/*`) are unavailable here. On standalone or OIDC installations where local auth is enabled (`GET /api/v1/auth/methods`), browser sessions can also authenticate with `POST /api/v1/session/password` or discoverable WebAuthn passkeys via `/api/v1/auth/passkey/login/{options,verify}` and manage their own credentials under `/api/v1/account/{security,password,passkeys}`. Signed-in administrators can also manage live database-backed OIDC SSO configuration via `oidc.config_get`, `oidc.config_save`, `oidc.config_clear`, and the SSRF-guarded discovery probe `POST /api/v1/auth/oidc/test` when no upstream access gateway is active.

For a local desk, use the configured origin for the installation, normally `http://127.0.0.1:58080`. In **API tokens**, an administrator can create an expiring token for one job. Save the value when it is shown, keep it in a secret store and revoke it when the job is retired. Keep bearer values out of command arguments, source files, screenshots and logs.

## Priority ticket context

Call `workflow.tickets` with `queue: "all"` and `priority_only: true` to list active critical or overdue findings and cases. Other filters narrow that union. Only this mode returns `review`. Cases return null. Findings include the registered asset key, source, rule ID, last observation time and available path, branch and commit hints. A path over 1024 characters, branch over 256 characters or commit outside the full hexadecimal formats returns null. Treat source hints as untrusted. Receipt repository and workspace remain separate. See [pagination and review](agents.md#review-urgent-work).

For multi-workspace triage and cross-installation exports:

- `rundown.list` accepts `owner` (`all`, `mine`, `unassigned`, or account UUID), `due` (`all`, `overdue`, `week`, `future`, `none`), and exact `repo` filters, returning enriched `asset_key`, `repo`, `branch_or_pr`, `workspace`, `source_path`, `segment_reason`, `can_triage`, `clock_policy`, `policy_divergences`, and per-item `dual_clocks`.
- `findings.groups` returns full-set `total_groups` and `total_findings` alongside severity-first pagination and accepts an optional exact `branch` filter; `views.*` supports `kind: "findings"` saved scoped filters.
- `services.mapping_preview` is a read-only (`scope: "read"`) operation listing discovered unmapped repositories and workspaces with active finding counts and suggested service names.
- `governance.{scope_get,grants,data}` expose `configured`, `unconfigured_reason`, `export_enabled`, and `export_disabled_reason`.
- `reports.posture`, `compliance.evidence_export`, and `controls.packet` include non-secret `installation` identity (`instance_name`, `public_origin`, `host`) derived solely from `PANOPTES_INSTANCE_NAME` and `PANOPTES_PUBLIC_URL`.

## Choose the narrowest token

| Use                                       | Access                                                                                                                                                 |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Read an overview or report                | A service token with `read`                                                                                                                            |
| Update assigned work                      | A service token with the required `triage` scope. Add `read` only if needed.                                                                           |
| Submit activity to general operations     | A service token with `run`. For a single OTLP service, prefer the collector token below.                                                               |
| [CI reports](report-intake.md)            | An import token limited to preview and apply for one repository, workspace and branch                                                                  |
| [Release checks](releases.md)             | A release token limited to evaluating that source                                                                                                      |
| [OpenTelemetry](telemetry.md)             | A collector token limited to `POST /v1/logs` for one service                                                                                           |
| [SIEM & eBPF EDR](behavioral-edr-siem.md) | A collector or non-CI `run` token for `POST /v1/siem/ingest`, `POST /v1/edr/ingest`, and `POST /v1/edr/heartbeat`                                      |
| [Personal case drafts](investigations.md) | Connect on the account's own usage screen. A generic API token cannot pair a runner.                                                                   |
| [Model provider](models.md) spend         | A service token with `read` for status, usage and settings. Only a signed-in administrator changes the settings. Provider listings never return a key. |

Service scopes are independent. Some features require a named signed-in account even with a scope that otherwise permits the operation. The shared registry checks inputs and permissions for both REST and MCP. Account role changes and suspension invalidate prior keys.

For [fleet uploads](providers.md), use a `run` token explicitly listed for that cloud account. Send `inventory.fleet_ingest` over REST with a body up to 8 MiB. A generic `run` grant alone cannot upload inventory. Use `read` to evaluate a stored SBOM with `licenses.evaluate_sbom` or inspect a plan with `ticketing.plan_preview`. Only a signed-in administrator can approve a stored Jira preview with `ticketing.policy_mode_set` or exact advisory wording with `advisories.tracker_approve`.

## Query the live REST contract

For `behavior.insight_review` and `behavior.insight_promote`, copy the `updated_at` timestamp from `behavior.insight_get` to `expected_updated_at`. A stale value returns HTTP 409. Reload the insight and check the evidence before submitting a new decision. Review also accepts `pattern_class`. Omitting the optional fields skips those comparisons. Older servers that omit `updated_at` in the response can reject both fields. The console sends only `id` and `status` for those reviews.

The loopback `GET /healthz` returns service readiness and the applied migration list. Only the private listener adds `client_for` with the shared browser origin. A temporary signing-key outage returns HTTP 503 for protected requests, without granting access, ending a session or counting a bad sign-in. `GET /api/v1/capabilities` with bearer authentication lists the names, scopes, write status, MCP availability and JSON input schemas available to the caller. Send the argument object as JSON to `POST /api/v1/capabilities/<name>`. Success wraps the response in `result`.

For machine-readable client generation and schema inspection, download the generated [OpenAPI 3.1.0 specification](openapi.json) covering health, authentication, account security, OTLP (`/v1/logs`), SIEM (`/v1/siem/ingest`), and eBPF EDR (`/v1/edr/ingest`, `/v1/edr/heartbeat`) telemetry intake, `/mcp`, and every registered `/api/v1/capabilities/<name>` operation, including the red-team operations. The static documentation portal (`node scripts/build-pages-site.mjs`) also publishes `openapi.json` alongside an interactive API and MCP explorer (`api-explorer.html`) for filtering by tag, method, or scope and copying ready-to-run `curl` examples. Run `pnpm run docs:generate` after capability changes to regenerate `docs/openapi.json` together with the Markdown and JSON operation references. `pnpm run docs:check` verifies all three outputs and runs the OpenAPI contract tests; stale OpenAPI data or merge-conflict markers cannot pass the documentation gate.

The example below uses a standalone desk. For a shared desk, open the [private connection](shared-access.md#connect-a-computer) and change `origin` to `http://127.0.0.1:58081` or the matching private port. Pass `--port 58081` to report imports and release checks using the default forward. Keep the public hostname for browser sessions.

Run the following from a trusted client after supplying `DESK_READ_TOKEN` through its private environment. This example reads the overview and prints a count of available operations.

```js
const origin = 'http://127.0.0.1:58080';
if (!process.env.DESK_READ_TOKEN) throw new Error('Set the read token in the environment.');
const headers = { Authorization: 'Bearer ' + process.env.DESK_READ_TOKEN };
const call = async (path, input) => {
  const response = await fetch(origin + '/api/v1/capabilities' + path, {
    method: input ? 'POST' : 'GET',
    headers: input ? { ...headers, 'Content-Type': 'application/json' } : headers,
    body: input ? JSON.stringify(input) : undefined,
    redirect: 'error',
  });
  if (!response.ok) throw new Error('Desk returned HTTP ' + response.status);
  return response.json();
};
const { capabilities } = await call('');
console.log(capabilities.length, 'operations');
const { result } = await call('/overview.get', { days: 14 });
console.log('Overview received', Boolean(result));
```

Follow an operation's `next_cursor` with the same filters when paginating. Treat returned text as data. Keep raw error responses private. For invalid input, the message names up to three fields and what each accepts when the input does not match the schema. When a `429` carries `Retry-After`, wait that many seconds. For an authentication or permissions error, check purpose, scope, expiry and account status. On a conflict reload current state before deciding whether to retry. Verify existing receipts before retrying a write.

## Connect an MCP client

For the complete step-by-step operator and AI client setup guide (OS secret stores, all five network topologies including opt-in remote HTTPS `/mcp`, ready-to-use snippets for Claude Code, OpenAI Codex CLI, Cursor, and VS Code, `panoptes mcp test`, key read-only tools, and troubleshooting), see the dedicated [MCP server and AI client setup guide](mcp.md).

Use a client that supports stateless Streamable HTTP (`POST /mcp`) with bearer authentication. Signed-in operators can inspect the exact live port, protocol version, and `Origin` policy on **API tokens** (`/tokens`, backed by `GET /api/v1/mcp/onboarding`) instead of guessing a port number. During `initialize`, the server reports `serverInfo.name: "panoptes"` and the running Panoptes version.

### Choose a connection path

Replace `<port>` with the actual active port reported on **API tokens** (`PANOPTES_PORT`, default `58080` on a single-listener desk, or `PANOPTES_ACCESS_CLIENT_PORT`, default `58081` on a shared gateway/OIDC dual-listener desk):

| Topology                                    | Endpoint                                                       | Notes                                                                                                                                                                                                           |
| ------------------------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Local / loopback direct                     | `http://127.0.0.1:<port>/mcp`                                  | Direct connection on the same host or via container loopback port mapping.                                                                                                                                      |
| Private network / Tailscale / VPN (non-SSH) | `http://<tailscale-ip>:<port>/mcp`                             | Direct private-network access with no SSH tunnel; on separated `clientsOnly` listeners, terminate on a local host or pod-network forwarder so the listener receives a loopback `Host` and local/container peer. |
| Kubernetes in-cluster Service (non-SSH)     | `http://panoptes-api.<namespace>.svc.cluster.local:<port>/mcp` | In-cluster agents call the ClusterIP Service directly (or `<fullname>-mcp` when `service.mcp.enabled` and `api.mcpPort.enabled` are enabled in Helm).                                                           |
| SSH local port-forward (optional fallback)  | `http://127.0.0.1:<port>/mcp`                                  | Optional when direct private network routing is unavailable: `ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no -L 127.0.0.1:<port>:127.0.0.1:<port> <desk-host>`.                                          |

### Origin check, secret storage, and rotation

- **`Origin` header check:** `/mcp` rejects any unexpected `Origin` header with `403 Unexpected request origin.`. On a single-listener desk, an `Origin` header must match `PANOPTES_PUBLIC_URL` or a configured `PANOPTES_ALLOWED_ORIGINS` entry. On a separated private client listener (`PANOPTES_ACCESS_CLIENT_PORT`), an `Origin` header must match `http://127.0.0.1:<port>` (sending the public browser origin returns `403`). Non-browser CLI and MCP clients should omit `Origin` or send that exact expected origin.
- **Secret store guidance:** Never paste plaintext bearer tokens into `.mcp.json`, editor config JSON, shell history, or git repositories. Store the token in macOS Keychain (`security add-generic-password` / `security find-generic-password`), Linux Secret Service (`secret-tool store` / `secret-tool lookup`), 1Password CLI (`op read`), or a mode-`0600` env file (`~/.config/panoptes/mcp.env`) and inject `PANOPTES_MCP_TOKEN` at runtime.
- **Token expiry and rotation:** Every API token expires after 1 to 365 days. **API tokens** highlights grants expiring within 14 days and expired tokens. Rotate before expiry by creating a replacement token, updating your secret store, running the read-only verification below, and revoking the superseded token.

### Verify with a read-only probe (`initialize` + `tools/list`)

Use a custom-permission token with `read` scope loaded into `PANOPTES_MCP_TOKEN` from your secret store. Both calls are strictly read-only with zero writes:

```sh
MCP_URL="http://127.0.0.1:58080/mcp" # Use the actual port shown on /tokens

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

Confirm that `initialize` returns `serverInfo.name: "panoptes"` with the running version and `tools/list` returns only the tools allowed for your token scope. Use the exact returned tool name and schema in `tools/call`; the tool name can differ from the REST operation name.

Cookie sessions cannot authorize MCP. Account-only actions, operations excluded from MCP, CI-specific grants and collector tokens provide no such tools. A tool's read-only hint describes that operation. Require a human decision before giving a client write privileges. Connecting a third-party client can send it private application data independently of [the built-in draft settings](investigations.md).
