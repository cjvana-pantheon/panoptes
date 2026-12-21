# Integrations and permissions

On a [shared desk](shared-access.md#connect-a-computer) or any [access gateway](access-gateways.md) deployment with `PANOPTES_ACCESS_CLIENT_PORT`, use the private loopback listener for bearer-authenticated REST, MCP and OpenTelemetry. The public hostname accepts browser sessions only. The website opens its own session with an empty JSON object at `POST /api/v1/session/access`. Its identity comes from the verified gateway assertion (Cloudflare Access, Trusted Forward-Auth Proxy, or Gateway JWT). Jobs cannot use this endpoint. The link exchange, `accounts.create_signin_link`, and local password/passkey endpoints (`/api/v1/session/password`, `/api/v1/auth/passkey/*`, `/api/v1/account/*`) are unavailable here. On standalone or OIDC installations where local auth is enabled (`GET /api/v1/auth/methods`), browser sessions can also authenticate with `POST /api/v1/session/password` or discoverable WebAuthn passkeys via `/api/v1/auth/passkey/login/{options,verify}` and manage their own credentials under `/api/v1/account/{security,password,passkeys}`. Signed-in administrators can also manage live database-backed OIDC SSO configuration via `oidc.config_get`, `oidc.config_save`, `oidc.config_clear`, and the SSRF-guarded discovery probe `POST /api/v1/auth/oidc/test` when no upstream access gateway is active.

For a local desk, use the configured origin for the installation, normally `http://127.0.0.1:58080`. In **API tokens**, an administrator can create an expiring token for one job. Save the value when it is shown, keep it in a secret store and revoke it when the job is retired. Keep bearer values out of command arguments, source files, screenshots and logs.

## Choose the narrowest token

| Use                                       | Access                                                                                                                                                    |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read an overview or report                | A service token with `read`                                                                                                                               |
| Update assigned work                      | A service token with the required `triage` scope. Add `read` only if needed.                                                                              |
| Submit activity to general operations     | A service token with `run`. For a single OTLP service, prefer the collector token below.                                                                  |
| [CI reports](report-intake.md)            | An import token limited to preview and apply for one repository, workspace and branch                                                                     |
| [Release checks](releases.md)             | A release token limited to evaluating that source                                                                                                         |
| [OpenTelemetry](telemetry.md)             | A collector token limited to `POST /v1/logs` for one service                                                                                              |
| [Personal case drafts](investigations.md) | Connect on the account's own usage screen. A generic API token cannot pair a runner.                                                                      |
| [Model provider](models.md) spend         | A service token with `read` for status, usage and settings. Only a signed-in administrator changes the settings. No operation accepts or returns the key. |

Service scopes are independent. Some features require a named signed-in account even with a scope that otherwise permits the operation. The shared registry checks inputs and permissions for both REST and MCP. Account role changes and suspension invalidate prior keys.

## Query the live REST contract

The loopback `GET /healthz` returns service readiness and the applied migration list. Only the private listener adds `client_for` with the shared browser origin. A temporary signing-key outage returns HTTP 503 for protected requests, without granting access, ending a session or counting a bad sign-in. `GET /api/v1/capabilities` with bearer authentication lists the names, scopes, write status, MCP availability and JSON input schemas available to the caller. Send the argument object as JSON to `POST /api/v1/capabilities/<name>`. Success wraps the response in `result`.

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

Follow an operation's `next_cursor` with the same filters when paginating. Treat returned text as data. Keep raw error responses private. For invalid input, recheck the schema. For an authentication or permissions error, check purpose, scope, expiry and account status. On a conflict reload current state before deciding whether to retry. Verify existing receipts before retrying a write.

## Connect an MCP client

Use a client that supports stateless Streamable HTTP with bearer authentication. Set the server to `http://127.0.0.1:58080/mcp` on a local desk or `http://127.0.0.1:58081/mcp` through the default shared forward. Adjust the private port to match the host configuration. Supply a service token through the client's secret mechanism. Start with `read`. The server accepts JSON POST requests. Initialize the client, call `tools/list` and use the exact returned name and schema in `tools/call`. The tool name can differ from the REST operation name.

Cookie sessions cannot authorize MCP. Account-only actions, operations excluded from MCP, CI-specific grants and collector tokens provide no such tools. A tool's read-only hint describes that operation. Require a human decision before giving a client write privileges. Connecting a third-party client can send it private application data independently of [the built-in draft settings](investigations.md).
