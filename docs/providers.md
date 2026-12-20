# Activity feeds and background jobs

[Documentation](./README.md) / [Configuration](./configuration.md) / [Operations runbook](./operations-runbook.md)

Open **Integrations** (`/providers`) to see application events, managed feeds and recent imports.
An installation can run with every provider off. On the first cycle the worker records a disabled entry for each unconfigured direct provider. The optional Dependabot feed appears only when selected. An empty list means the worker has yet to report its settings.

The [Mac reader](provider-sync.md) can supply Netlify publications and existing GitHub Dependabot alerts without passing either CLI login to the worker. Use **View alerts** for the saved records and their finding links. A repository's active and historical alert counts are independent of its deployment feed and commit-specific reports.

An [OpenTelemetry Collector](telemetry.md) can send structured activity directly to the desk. Each service uses a dedicated token and appears separately from provider feeds.

## Choose what to import

Choose only the accounts and projects approved for this installation. Leave all other values empty.
For direct connections, keep credentials in the worker's secret store, separate from the browser, API, report upload
and investigation tools. Supply the same settings to every worker replica. Different settings
across replicas can retire each other's feeds. After editing the settings, [recreate the worker](./configuration.md#apply-a-change) so it receives the new environment.

Panoptes supports **16 read-only worker providers** (15 direct HTTPS collectors plus local Dependabot snapshots via the Mac reader), all off by default:

| Provider         | Worker settings                                                                                                                                         | Minimum access and coverage                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GitHub           | `PANOPTES_PROVIDER_GITHUB_REPOS` and `PANOPTES_PROVIDER_GITHUB_TOKEN`                                                                                   | A comma-separated list of `owner/repository` pairs and a fine-grained token restricted to those repositories with **Deployments** read. Each snapshot includes up to five [deployment requests](https://docs.github.com/en/rest/deployments/deployments) and their latest [statuses](https://docs.github.com/en/rest/deployments/statuses).                                                   |
| Dependabot       | `PANOPTES_PROVIDER_DEPENDABOT_REPOS` (local snapshot inbox)                                                                                             | Comma-separated `Label=owner/repository` pairs supplied through the optional [Mac reader](provider-sync.md) without storing GitHub CLI credentials on the worker.                                                                                                                                                                                                                             |
| Netlify          | `PANOPTES_PROVIDER_NETLIFY_SITES` and `PANOPTES_PROVIDER_NETLIFY_TOKEN` (or `PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES`)                                    | A comma-separated list of site UUIDs and a principal allowed to read [site details](https://open-api.netlify.com/#tag/site/operation/getSite). Restrict the principal to the selected sites where [team permissions](https://docs.netlify.com/manage/workspaces-and-account/members/roles-and-permissions/) allow. Leave this feed off if that would require broader access than you approve. |
| Supabase         | `PANOPTES_PROVIDER_SUPABASE_REFS` and `PANOPTES_PROVIDER_SUPABASE_TOKEN`                                                                                | A comma-separated list of 20-character project references and a fine-grained Management API token with [`analytics_logs_read`](https://supabase.com/docs/reference/api/v1-get-project-logs). The fixed query selects explicit invalid-login errors in [Auth logs](https://supabase.com/docs/guides/observability/log-field-reference).                                                        |
| Cloudflare       | `PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT` and `PANOPTES_PROVIDER_CLOUDFLARE_TOKEN`                                                                         | One 32-character hexadecimal account ID and **Audit Logs Read** on that account. Reads [v2 account audit events](https://developers.cloudflare.com/api/accounts/logs/audit/methods/list/) and skips read operations.                                                                                                                                                                          |
| Stripe           | `PANOPTES_PROVIDER_STRIPE_KEY` and optional `PANOPTES_PROVIDER_STRIPE_SCOPE`                                                                            | A [restricted key](https://docs.stripe.com/keys/restricted-api-keys) with **Events** read. Only selected [events](https://docs.stripe.com/api/events/list) for refunds, disputes, app connections, subscriptions and failed invoices are retained. Test and live modes have separate histories.                                                                                               |
| AWS              | `PANOPTES_PROVIDER_AWS_ACCOUNTS` + `PANOPTES_PROVIDER_AWS_CREDS_FILE` (or `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, optional `SESSION_TOKEN`, `S3_BUCKETS`) | Read-only IAM credentials scoped to CloudTrail security events and approved account audit reads (`0400` credentials file preferred).                                                                                                                                                                                                                                                          |
| GCP              | `PANOPTES_PROVIDER_GCP_PROJECTS` + `PANOPTES_PROVIDER_GCP_SA_FILE` (or `PANOPTES_PROVIDER_GCP_TOKEN`)                                                   | Least-privilege Service Account JSON (`0400`, `roles/logging.viewer` / `roles/iam.securityReviewer`) reading Cloud Audit Logs on approved projects.                                                                                                                                                                                                                                           |
| Azure / Entra ID | `PANOPTES_PROVIDER_AZURE_TENANTS` + `PANOPTES_PROVIDER_AZURE_CREDS_FILE` (or `CLIENT_ID`, `CLIENT_SECRET`, or `TOKEN`)                                  | Read-only Microsoft Graph app registration (`AuditLog.Read.All`, `Directory.Read.All`) reading Entra ID sign-in and directory audit logs.                                                                                                                                                                                                                                                     |
| GitLab           | `PANOPTES_PROVIDER_GITLAB_PROJECTS` + `PANOPTES_PROVIDER_GITLAB_TOKEN` (optional `GITLAB_ORIGIN`, `GITLAB_GROUP`)                                       | Project or Group Access Token with `read_api` only on selected projects/groups (defaults to `https://gitlab.com`).                                                                                                                                                                                                                                                                            |
| Vercel           | `PANOPTES_PROVIDER_VERCEL_PROJECTS` + `PANOPTES_PROVIDER_VERCEL_TOKEN` (optional `PANOPTES_PROVIDER_VERCEL_TEAM_ID`)                                    | Scoped read-only token collecting deployment events and team audit logs for selected projects.                                                                                                                                                                                                                                                                                                |
| Okta             | `PANOPTES_PROVIDER_OKTA_ORG` + `PANOPTES_PROVIDER_OKTA_TOKEN`                                                                                           | Read-only System Log token (`okta.logs.read`) for authentication, MFA, privilege grant, and API token events.                                                                                                                                                                                                                                                                                 |
| Auth0            | `PANOPTES_PROVIDER_AUTH0_DOMAIN` + `PANOPTES_PROVIDER_AUTH0_TOKEN`                                                                                      | Machine-to-machine token with `read:logs` reading tenant auth and role-change log streams.                                                                                                                                                                                                                                                                                                    |
| Google Workspace | `PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER` + `GOOGLE_WORKSPACE_SA_FILE` (or `TOKEN`, optional `SUBJECT`)                                             | Service Account JSON (`0400`) with `admin.reports.audit.readonly` collecting login, admin, and token audit events.                                                                                                                                                                                                                                                                            |
| Sentry           | `PANOPTES_PROVIDER_SENTRY_ORG` + `PANOPTES_PROVIDER_SENTRY_TOKEN` (optional `PANOPTES_PROVIDER_SENTRY_ORIGIN`)                                          | Internal integration or auth token (`event:read`, `project:read`, `org:read`) for security/auth exceptions and org audit events.                                                                                                                                                                                                                                                              |
| Datadog          | `PANOPTES_PROVIDER_DATADOG_SITE` + `PANOPTES_PROVIDER_DATADOG_API_KEY` + `PANOPTES_PROVIDER_DATADOG_APP_KEY`                                            | Scoped read-only API + App keys (`security_monitoring_signals_read`) collecting Security Signals from the configured Datadog site.                                                                                                                                                                                                                                                            |

For GitHub, Netlify, Supabase and Cloudflare you can prefix a target with a short display
label, for example `Portal=sample/web` in the GitHub list. Labels are visible to every reader.
Start with a letter, then use letters, digits, dashes, periods or underscores up to 48 characters.
Leave labels out to display a short digest. Renaming a label keeps the source and its history.
Each target and label must be unique within a provider. The worker supports ten targets per list,
one Cloudflare account and one Stripe scope, with twenty enabled targets in total. An incomplete
or invalid list disables that provider. Exceeding the overall limit disables all configured feeds.

For Stripe use a stable display label as the optional scope. Keep it unchanged across key rotations.
Choose a different label when moving to another account in the same mode, otherwise the worker
will resume the earlier account's checkpoint. A key's format can identify the mode but cannot
confirm its effective permissions.

To stop a direct connection remove **both** settings for that provider, or remove a single target from
its list, and recreate the workers. The next cycle retires that source, discards any outstanding
response and leaves past events and audit summaries available under the normal retention rules.
Restoring the same target resumes from its last successful checkpoint.

## Interpret the results

**Refresh** reads stored results. **View events** opens an event search limited to one managed
source. **Clear** removes that filter. The source travels in browser history, outside the URL.
The `providers.list`, `providers.history`, `dependabot.list`, `sources.list` and `jobs.list` capabilities require read
access. They cannot change settings, run a provider query or start a job.

| State           | Meaning                                                                                                 |
| --------------- | ------------------------------------------------------------------------------------------------------- |
| Off             | No settings were supplied.                                                                              |
| Waiting         | Configured but still waiting for the first successful read.                                             |
| Current         | The last successful read and its checkpoint are both within 15 minutes.                                 |
| Catching up     | A recent read succeeded, but the checkpoint is over 15 minutes behind.                                  |
| Stale           | No successful read within 15 minutes. Check that the worker is running.                                 |
| Needs attention | The most recent attempt failed or the settings are invalid. The last successful result remains visible. |

On **Trends**, **Feeds updated in 15 min** counts configured feeds in the **Current** state.
A successful read with an older checkpoint still shows **Catching up** in **Integrations**.

A worker normally polls each enabled feed every five minutes. Each minute it can claim five
due targets. Each direct connection has a fixed HTTPS origin, GET requests only, no redirects, an
eight-second budget, at most twelve requests and a four MiB limit per response. Partial
or malformed results leave the checkpoint unchanged. For a rate limit, the worker honors the
reported retry time between five minutes and one day, defaulting to fifteen minutes. A full
window can be retried over a shorter interval. Repeated capacity errors need operator review.

The [local reader](provider-sync.md#storage-and-recovery) has separate limits. The worker checks the host observation time, even on replay. A missing or failed file leaves the last success intact. Dependabot counts describe incoming records and new or changed entries. A decrease can leave earlier records marked missing. They remain available for review.

- Activity starts with one hour ending two minutes before the first poll. Successful cycles
  replay ten minutes of overlap when capacity permits and advance up to six hours at a time.
  Recent activity can arrive late. Provider retention and availability constrain backfill.
- When Stripe or Cloudflare fills four pages, the worker uses the time covered by those pages
  to size a shorter read from the last checkpoint. If necessary it tries one minute. It drops
  the optional overlap on these retries. No partial page set moves the checkpoint.
- While the checkpoint is more than ten minutes behind, a successful feed is eligible again
  in one minute. Compare the checkpoint with the current time across polls. If the gap stays
  level or grows, check the feed volume, retention and provider limits. A full one-minute
  window leaves the checkpoint in place and records a capacity error.
- A GitHub status is the provider's report about a request. Netlify supplies a snapshot of the
  current published deployment. A rollback can restore an earlier commit. The observed owner
  of the deployment may differ from the person selecting the rollback. Changes between snapshots
  can be missed.
- The report count matches a complete commit digest across submitted reports. It can include
  multiple uploads for a single workspace. It cannot establish repository coverage or release
  approval. See [report intake](report-intake.md).
- Stored events use normalized fields. Raw upstream messages, response bodies, account
  settings, addresses of provider resources and credentials are excluded. The source identifier
  contains a stable digest of the selected scope. Cloudflare user and Netlify owner identifiers
  are hashed per feed. Supabase may record a target user UUID and an IP address when available.
  Treat these as sensitive activity data. The worker minimizes addresses older than 30 days.
- Recent collection changes show first success, newly inserted events, deployment changes and
  transitions into or out of errors. An unchanged replay adds no entry.

## Direct application events

Send normalized application activity through `events.ingest`. Give each app a stable source
name and each event a stable ID so retries are idempotent. The [event contract](../packages/capabilities/src/events.ts) reserves the managed provider names, their 16-digit hexadecimal source variants, the `review` source and the `risk_score_crossed` action. The `otlp.` prefix belongs to the [OpenTelemetry receiver](./telemetry.md).

**Integrations** counts direct activity by action and distinct source over 24 hours, including
activity received through OpenTelemetry. The service list shows up to 25 most recently active
OpenTelemetry services. A recent label requires an event in the last 15 minutes.
Detector coverage also considers required fields, such as an identity or region. The role and
export sequence needs both actions on the same source. Coverage indicates available input.
An individual alert still requires the complete rule to match.

## Jobs and recovery

**Jobs** (`/jobs`) shows queued, claimed, completed and failed activity work. Filter by state
and page through older runs. Keyboard focus moves to the first job on a new page. If the page fails to load, **Refresh** retries that page. **Oldest due jobs** tracks waits since tasks became eligible,
excluding tasks scheduled for later. The list omits task arguments and lease identifiers.

The worker schedules evaluation when enabled rules have new stored events. It refreshes
identity baselines daily when data is present. Authorized users can also request a bounded
detection replay or a saved activity query. Replays can open cases. A saved query records
matches for review. The worker rejects unsupported work, renews active claims and retries
eligible failures after a delay. An abandoned claim can be reclaimed after expiry.

Other services run independently of the queue, including inbox delivery, case deadlines,
playbooks, provider reads, reporting, address minimization and expiry of manual handoffs.
No live response action is executed by this worker.
