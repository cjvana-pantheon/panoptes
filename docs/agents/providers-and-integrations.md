# Providers, collectors, and alert integrations

[Agent handbook](README.md) / [Architecture](architecture.md) / [Operator providers guide](../providers.md)

Panoptes connects to external cloud, SCM, identity, observability, and alerting platforms strictly through read-only collectors and explicit outbound notification sinks running inside `apps/worker` (with optional host-local snapshots where operators prefer zero worker credentials). Every integration starts **off** by default.

## Supported read-only collectors

All collectors normalize external signals into Panoptes activity events, deployment records, alerts, or identity/posture inventories while discarding raw upstream secrets and unnecessary payloads.

### Source control and CI/CD

| Provider   | Telemetry collected                                                                                     | Minimum read-only scope                                                                                                              |
| ---------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| **GitHub** | Deployments and statuses, Dependabot alerts, repo settings posture, audit/org events.                   | Fine-grained token scoped to selected `owner/repo` pairs: Deployments read, Dependabot alerts read, Metadata read (no write scopes). |
| **GitLab** | Project deployments, pipeline security artifacts, protected branch posture, group/project audit events. | Project or Group Access Token with `read_api` only on selected projects/groups.                                                      |

### Cloud infrastructure, Kubernetes, and hosting (CSPM / CWPP / KSPM)

| Provider              | Telemetry and posture collected                                                                                                                                                | Minimum read-only scope                                                                                                                                                   |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **AWS**               | CloudTrail security events, EC2/VM instance and security-group exposure, S3/RDS encryption and public access, IAM posture, GuardDuty/Security Hub alerts, EKS cluster posture. | Dedicated read-only IAM role/policy (`SecurityAudit` subset scoped to required read APIs; prefer OIDC or short-lived STS credentials over static keys).                   |
| **GCP**               | Cloud Audit Logs (Admin Activity / Policy Denied), Compute Engine/GCS/IAM posture, GKE cluster configuration, Security Command Center findings.                                | Least-privilege service account with `roles/logging.viewer`, `roles/iam.securityReviewer`, and `roles/securitycenter.findingsViewer` (or narrower custom role).           |
| **Azure / Entra ID**  | Entra ID sign-in and directory audit logs, role assignments, conditional access posture, VM/storage/AKS exposure, Defender alerts.                                             | App registration with read-only Microsoft Graph (`AuditLog.Read.All`, `Directory.Read.All`, `SecurityEvents.Read.All`) and Azure `Reader` role on approved subscriptions. |
| **Kubernetes (KSPM)** | Read-only cluster workload specs, RBAC bindings, PodSecurity admission posture, network policies, and image digests (manifest scan or read-only kubeconfig).                   | Read-only `ClusterRole` (`get`, `list` on workloads, RBAC, namespaces, networkpolicies -- never `secrets` values or write verbs).                                         |
| **Cloudflare**        | Account v2 audit logs (skipping noisy read ops), Access policy posture, DNS/TLS drift metadata.                                                                                | Scoped API token with `Account: Audit Logs: Read` (and optional `Zone: Read` for posture).                                                                                |
| **Vercel**            | Deployment events, project domain/header posture, team audit logs.                                                                                                             | Scoped read-only token limited to approved team/project IDs.                                                                                                              |
| **Netlify**           | Published site deployments, environment/commit snapshots, header/CSP drift checks.                                                                                             | Principal or local CLI snapshot restricted to approved site UUIDs (`getSite` read only).                                                                                  |
| **Supabase**          | Management API Auth invalid-login logs (`analytics_logs_read`), project auth/config posture, plus optional `security_monitor` Postgres views.                                  | Fine-grained Management API token with `analytics_logs_read` only on listed 20-char project refs.                                                                         |

### Identity, payments, and observability

| Provider             | Telemetry collected                                                                                                       | Minimum read-only scope                                                                                              |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Okta**             | System Log authentication, MFA, privilege grant, and API token events.                                                    | Read-only API token or OAuth service app (`okta.logs.read`, `okta.users.read`).                                      |
| **Auth0**            | Tenant log stream events (failed logins, role changes, token exchanges, tenant config changes).                           | Machine-to-machine token with `read:logs` (and optional `read:users`).                                               |
| **Google Workspace** | Admin SDK Reports API login, admin, token, and Drive-sharing audit events.                                                | Service account with read-only `admin.reports.audit.readonly` scope.                                                 |
| **Stripe**           | Selected billing/security events (refunds, disputes, OAuth app links, failed invoices, webhook posture).                  | Restricted API key with `Events: Read` only; keep test and live modes under distinct stable labels.                  |
| **Sentry**           | High-severity security/auth exceptions, project release markers, org audit events.                                        | Internal integration or auth token with `event:read`, `project:read`, `org:read`.                                    |
| **Datadog**          | Security Signals and selected audit/monitor triggers matching configured queries.                                         | Scoped application + API key pair with `security_monitoring_signals_read` only.                                      |
| **PostHog**          | Optional private product analytics audit events or read-only dashboard verification (distinct from opt-in usage emitter). | Personal/project read-only key limited to approved project ID; never hardcode private project IDs in source or docs. |

## Alert and ticketing sinks

Outbound notifications and ticket creation live in `apps/worker/src/inbox*` and `apps/worker/src/notifications/` (managed via `sinks.list`, `sinks.upsert`, `sinks.delete`, `sinks.test`, and `sinks.deliveries`, with credentials encrypted at rest in `alert_sink_secrets`) and require explicit administrator enablement per topic. Sinks deliver concise event summaries and deep links back to Panoptes -- never raw credentials, full raw log dumps, or unredacted sensitive evidence.

| Sink                | Delivery contract                                                                 | Security and failure handling                                                                                                                                                                                 |
| ------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Discord**         | HTTPS webhook (`PANOPTES_DISCORD_WEBHOOK_URL`) to an approved channel.            | Strict origin allowlist (`https://discord.com/api/webhooks/`), grouped 429 backoff honoring `Retry-After`, mute/resolve re-check before retry.                                                                |
| **Slack**           | Incoming webhook or scoped Bot token (`chat:write` on approved channel IDs only). | Strict `https://hooks.slack.com/` or `https://slack.com/api/` host allowlist, zero interactive secret echoes.                                                                                                 |
| **PagerDuty**       | Events API v2 (`https://events.pagerduty.com/v2/enqueue`) with routing key.       | Deterministic `dedup_key` per case/alert so retries never page twice; supports `trigger`, `acknowledge`, and `resolve`.                                                                                       |
| **Linear**          | GraphQL issue creation/sync scoped to one approved team/project.                  | Scoped API key stored worker-side only; idempotent external-ID mapping prevents duplicate issues on retry.                                                                                                    |
| **Jira**            | REST v3 issue creation/sync scoped to one approved project key.                   | HTTPS-only configured Jira site URL (SSRF-checked), idempotent issue-key tracking, bounded retries on `429`/`5xx`.                                                                                            |
| **Generic Webhook** | HTTPS `POST` JSON envelope to administrator-allowlisted URLs.                     | Mandatory **HMAC-SHA256** signature header (`X-Panoptes-Signature-256: sha256=<hex>`) over timestamp + raw body (`X-Panoptes-Timestamp`), strict SSRF/DNS/redirect blocking, `10 s` timeout, bounded retries. |

## Credential hygiene and runtime boundaries

1. **Worker-only secrets:** Collector tokens, webhook URLs, and signing secrets belong strictly in the worker environment or mounted secret files. Never pass them into `apps/site` builds, browser responses, `apps/api` public handlers, `apps/scanner`, or backups.
2. **Replica consistency:** Supply identical provider configuration to every worker replica; mismatched lists across replicas will retire each other's active feeds.
3. **Stable display labels:** Prefix targets with human-readable display labels (`Portal=demo/web-app`). Labels are visible to all console readers, so never put secrets or internal URLs inside labels. Keep Stripe/account scope labels unchanged across key rotations so checkpoints resume seamlessly.
4. **Data minimization:** Hash upstream operator identifiers per feed where possible, exclude raw upstream error/response bodies from stored events, and let the daily retention worker truncate stored IP addresses older than `30` days to `/24` or `/48`.
5. **Local reader option:** For environments where operators refuse to place CLI/SaaS credentials on the worker host, support the read-only host snapshot inbox (`compose.override.yaml` mounting strictly the JSON snapshot directory, never CLI login directories).

## Rate limits, pagination, and checkpoint semantics

Every collector in `apps/worker/src/providers/` MUST uphold these exact invariants:

- **Fixed HTTPS origin, GET-only, no redirects:** Set `redirect: 'error'`, enforce per-request timeout (`8 s`), max requests per cycle (`12`), and max response size (`4 MiB`).
- **Atomic checkpoint advancement:** NEVER advance a feed's `collected_through` checkpoint on a partial, malformed, truncated, or denied page set. Persist newly normalized rows and the new checkpoint together inside one transaction.
- **Overlap replay and idempotency:** Start new feeds with a `1 h` window ending `2 min` before poll time; replay `10 min` of overlap on normal cycles using stable deterministic event IDs (`(source, external_id)`) so duplicate arrivals are no-ops.
- **Backlog catch-up and adaptive windowing:** Advance at most `6 h` per cycle. If a busy feed hits the page cap (e.g., 4 pages), halve/shrink the window down to `1 min` (dropping optional overlap) rather than skipping events. If a `1 min` window still overflows, keep the checkpoint unchanged and record a capacity error (`Needs attention`).
- **Rate-limit compliance:** On `429`, honor the provider's `Retry-After` clamped between `5 min` and `24 h` (default `15 min`).
- **Feed states:** Report exact states cleanly -- `Off`, `Waiting`, `Current` (successful read AND checkpoint within `15 min`), `Catching up` (recent read, older checkpoint), `Stale` (no success in `15 min`), and `Needs attention` (last attempt failed or config invalid; retain last successful data).

## Pentest and audit findings intake (PTaaS)

Alongside continuous providers, Panoptes ingests external pentest, red-team, and audit findings through `intake.preview` / `intake.apply` and pentest engagement workflows:

- **Supported intake formats:** SARIF 2.1.0, Burp Suite / OWASP ZAP / Nuclei JSON exports, Trivy JSON, CycloneDX 1.7 SBOMs, OpenGrep JSON, normalized CSV, and structured Markdown audit tables.
- **Remediation SLAs and proof-of-fix retests:** Track severity-driven SLA deadlines per finding, assign owners, and execute **proof-of-fix retests** strictly through safe passive/static checks (or signed human retest sign-off) before closing an engagement finding. Never trigger destructive or unauthenticated active exploitation during retests.
- **Audit-ready exports:** Export engagement status, retest proofs, and mapped compliance controls in Markdown, JSON, and warm-paper PDF print layouts with UTC timestamps and scope boundaries.

## Adding a new collector or sink

Before opening a PR for a new provider collector or alert sink:

1. Define validated configuration schemas and reserved source identifiers in `packages/core/src/providers.ts` (or `inbox.ts`).
2. Implement the HTTP client with fixed origin allowlist, `redirect: 'error'`, SSRF DNS validation (for customer-configured URLs like Jira/GitLab/Generic Webhook), response byte caps, and `AbortSignal` timeouts.
3. Prove behavior against a synthetic local HTTP receiver covering: clean multi-page pagination, both ascending/descending page orders, mid-page `500`/disconnect leaving checkpoint unchanged, `429 Retry-After` backoff, grouped delivery partial mute/resolve, HMAC signature verification (for webhooks), and retirement/resumption of a target.
4. Update this guide (`docs/agents/providers-and-integrations.md`), [docs/providers.md](../providers.md), [docs/configuration.md](../configuration.md), [docs/agents.md](../agents.md), and `.env.example` in the same PR, then run `pnpm check` and `pnpm run docs:check`.
