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

| Provider         | Worker settings                                                                                                                                           | Minimum access and coverage                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GitHub           | `PANOPTES_PROVIDER_GITHUB_REPOS` and `PANOPTES_PROVIDER_GITHUB_TOKEN`                                                                                     | A comma-separated list of `owner/repository` pairs and a fine-grained token restricted to those repositories with **Deployments** read. Each snapshot includes up to five [deployment requests](https://docs.github.com/en/rest/deployments/deployments) and their latest [statuses](https://docs.github.com/en/rest/deployments/statuses).                                                                     |
| Dependabot       | `PANOPTES_PROVIDER_DEPENDABOT_REPOS` (local snapshot inbox)                                                                                               | Comma-separated `Label=owner/repository` pairs supplied through the optional [Mac reader](provider-sync.md) without storing GitHub CLI credentials on the worker.                                                                                                                                                                                                                                               |
| Netlify          | `PANOPTES_PROVIDER_NETLIFY_SITES` and `PANOPTES_PROVIDER_NETLIFY_TOKEN` (or `PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES`)                                      | A comma-separated list of site UUIDs and a principal allowed to read [site details](https://open-api.netlify.com/#tag/site/operation/getSite). Restrict the principal to the selected sites where [team permissions](https://docs.netlify.com/manage/workspaces-and-account/members/roles-and-permissions/) allow. Leave this feed off if that would require broader access than you approve.                   |
| Supabase         | `PANOPTES_PROVIDER_SUPABASE_REFS` and `PANOPTES_PROVIDER_SUPABASE_TOKEN`                                                                                  | A comma-separated list of 20-character project references and a fine-grained Management API token with [`analytics_logs_read`](https://supabase.com/docs/reference/api/v1-get-project-logs). The fixed query selects explicit invalid-login errors in [Auth logs](https://supabase.com/docs/guides/observability/log-field-reference).                                                                          |
| Cloudflare       | `PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT` and `PANOPTES_PROVIDER_CLOUDFLARE_TOKEN`                                                                           | One 32-character hexadecimal account ID and **Audit Logs Read** on that account. Reads [v2 account audit events](https://developers.cloudflare.com/api/accounts/logs/audit/methods/list/) and skips read operations.                                                                                                                                                                                            |
| Stripe           | `PANOPTES_PROVIDER_STRIPE_KEY` and optional `PANOPTES_PROVIDER_STRIPE_SCOPE`                                                                              | A [restricted key](https://docs.stripe.com/keys/restricted-api-keys) with **Events** read. Only selected [events](https://docs.stripe.com/api/events/list) for refunds, disputes, app connections, subscriptions and failed invoices are retained. Test and live modes have separate histories.                                                                                                                 |
| AWS              | `PANOPTES_PROVIDER_AWS_ACCOUNTS` + `PANOPTES_PROVIDER_AWS_CREDS_FILE` (or `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, optional `SESSION_TOKEN`, `S3_BUCKETS`)   | Read-only IAM credentials scoped to CloudTrail security events and approved account audit reads (`0400` credentials file preferred).                                                                                                                                                                                                                                                                            |
| GCP              | `PANOPTES_PROVIDER_GCP_PROJECTS` + `PANOPTES_PROVIDER_GCP_SA_FILE` (or `PANOPTES_PROVIDER_GCP_TOKEN`), optional `PANOPTES_PROVIDER_GCP_INVENTORY_MINUTES` | Up to 500 project IDs and a read-only service account key (`0400`). Reads the audit log every five minutes and [what runs in the project](#gcp-inventory) every hour.                                                                                                                                                                                                                                           |
| Azure / Entra ID | `PANOPTES_PROVIDER_AZURE_TENANTS` + `PANOPTES_PROVIDER_AZURE_CREDS_FILE` (or `CLIENT_ID`, `CLIENT_SECRET`, or `TOKEN`)                                    | Read-only Microsoft Graph app registration (`AuditLog.Read.All`, `Directory.Read.All`) reading Entra ID sign-in and directory audit logs.                                                                                                                                                                                                                                                                       |
| GitLab           | `PANOPTES_PROVIDER_GITLAB_PROJECTS` + `PANOPTES_PROVIDER_GITLAB_TOKEN` (optional `GITLAB_ORIGIN`, `GITLAB_GROUP`)                                         | Project or Group Access Token with `read_api` only on selected projects/groups (defaults to `https://gitlab.com`).                                                                                                                                                                                                                                                                                              |
| Vercel           | `PANOPTES_PROVIDER_VERCEL_PROJECTS` + `PANOPTES_PROVIDER_VERCEL_TOKEN` (optional `PANOPTES_PROVIDER_VERCEL_TEAM_ID`)                                      | Scoped read-only token collecting deployment events and team audit logs for selected projects.                                                                                                                                                                                                                                                                                                                  |
| Okta             | `PANOPTES_PROVIDER_OKTA_ORG` + `PANOPTES_PROVIDER_OKTA_TOKEN`                                                                                             | Read-only System Log token (`okta.logs.read`) for authentication, MFA, privilege grant, and API token events.                                                                                                                                                                                                                                                                                                   |
| Auth0            | `PANOPTES_PROVIDER_AUTH0_DOMAIN` + `PANOPTES_PROVIDER_AUTH0_TOKEN`                                                                                        | Machine-to-machine token with `read:logs` reading paginated tenant auth, signup, password-reset (`scpr`/`fcpr`), token-revocation (`srrt`/`frrt`), leaked-password, and role-change logs with sanitized `user_agent` values, Guardian MFA status, and database connection settings. Advances partially across high-volume bursts and fails closed (`window_full`) on unadvanceable single-millisecond overflow. |
| Google Workspace | `PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER` + `GOOGLE_WORKSPACE_SA_FILE` (or `TOKEN`, optional `SUBJECT`)                                               | Service Account JSON (`0400`) with `admin.reports.audit.readonly` collecting login, admin, app grant and Drive sharing audit events.                                                                                                                                                                                                                                                                            |
| Sentry           | `PANOPTES_PROVIDER_SENTRY_ORG` + `PANOPTES_PROVIDER_SENTRY_TOKEN` (optional `PANOPTES_PROVIDER_SENTRY_ORIGIN`)                                            | Internal integration or auth token (`event:read`, `project:read`, `org:read`) for security/auth exceptions and org audit events.                                                                                                                                                                                                                                                                                |
| Datadog          | `PANOPTES_PROVIDER_DATADOG_SITE` + `PANOPTES_PROVIDER_DATADOG_API_KEY` + `PANOPTES_PROVIDER_DATADOG_APP_KEY`                                              | Scoped read-only API + App keys (`security_monitoring_signals_read`) collecting Security Signals from the configured Datadog site.                                                                                                                                                                                                                                                                              |

For GitHub, Netlify, Supabase and Cloudflare you can prefix a target with a short display
label, for example `Portal=sample/web` in the GitHub list. Labels are visible to every reader.
Start with a letter, then use letters, digits, dashes, periods or underscores up to 48 characters.
Leave labels out to display a short digest. Renaming a label keeps the source and its history.
Each target and label must be unique within a provider. The worker supports ten targets per list,
500 GCP projects, one Cloudflare account and one Stripe scope, with 60 enabled targets in total. A
GCP list of any length counts as at most ten of those. An incomplete or invalid list disables that
provider. Exceeding the overall limit disables all configured feeds.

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
due targets, plus 50 GCP projects. Each direct connection has a fixed HTTPS origin, GET requests only, no redirects, an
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
- Auth0 has 20 seconds and up to 22 requests, and starts at most two requests a second. Each poll
  reads up to 1,000 entries after the checkpoint, then up to 1,000 from the ten minutes before it,
  then the MFA and connection settings. About once an hour it reads the settings first, so that a
  slow or limited tenant gets them checked too. It skips that turn while the checkpoint is more
  than 65 minutes old.
  - If a tenant has more new entries, or stops answering partway, the worker stores what it read,
    moves the checkpoint to just before the last entry and continues on the next poll.
  - If a tenant refuses a request with a 429, the worker also keeps what it read before that. The
    feed shows **Needs attention** until a poll is not refused.
  - The ten minutes before the checkpoint are for entries that arrived late. If all new entries
    were read but the tenant stops answering before these are, the checkpoint stays where it is and
    the next poll tries again, until the checkpoint is 30 minutes old. A poll with more than 1,000
    new entries, or more than 1,000 in those ten minutes, is not tried again. Slow, limited or very
    busy tenants can therefore still miss some late entries. Entries that arrive on time are not
    affected.
  - An entry whose `user_name` or `user_agent` is not text is stored without that value.
- Okta has 20 seconds and up to 23 requests for its log, then the usual eight seconds and five
  requests for the MFA and role settings. Each poll reads up to 2,000 entries after the checkpoint,
  then up to 1,000 from the ten minutes before it. When more remain, or Okta stops answering, it
  follows the Auth0 rules above, except that a burst does not stop it (see below).
  - One sign-in writes several entries. Policy checks and token grants that Okta allowed are not
    stored. Refused ones are. A refused policy check has the action `session_refreshed` and the
    outcome `denied`, so it does not count as a failed sign-in.
  - Two kinds of allowed grant are stored, with the action `key_used`: a grant that gives an app a
    vaulted secret or a service account.
  - Earlier versions stored these steps as policy, MFA and key changes. Panoptes does not relabel
    records it already has.
- Google Workspace has 20 seconds and up to 600 requests. A normal poll makes nine: the login log, the
  admin log, four kinds of app grant and three kinds of Drive sharing change. Google filters the last
  two groups, so document views and app API calls (`activity`) are neither read nor stored.
  - All of them share one checkpoint. When one holds more than 2,000 records, or all of them more
    than 3,000 events, the worker drops the overlap where needed and reads a shorter range from the
    checkpoint, down to one second.
  - Google can publish a token event a couple of hours late, so app grants are read again for three
    hours before the checkpoint.
  - Earlier versions stored sign-outs, disabled accounts and blocked actions as successful sign-ins,
    and refused app grants as successful ones. A refused app grant still has the action `key_created`,
    but its outcome is now `denied`. Panoptes does not relabel records it already has. A Drive change
    from the ten minutes before the upgrade can appear twice.
- Datadog has 20 seconds and up to 28 requests. Each poll reads up to 1,000 new rows from each of its
  two lists, then up to 500 from the ten minutes before the checkpoint. When more remain, the
  checkpoint stops just before the last row read. Signals are kept when the audit list does not
  answer:
  - When a rate limit stops the new audit rows, the checkpoint stays where it is until Datadog
    answers, and the feed shows `rate_limited`. The feed does not count as updated in that time, so
    the [stale feed notice](inbox.md) is sent after 30 minutes.
  - After another temporary error it waits until it is 30 minutes old. Then it moves on by up to 30
    minutes per poll and stores a log gap for the audit time that was not read (see below).
  - When an error cuts short the ten minutes of either list, the checkpoint waits until it is 30
    minutes old. Then it moves on and stores a log gap for those ten minutes. It does not wait while
    more new rows are left to read, so that a busy feed does not fall behind.
  - When Datadog answers an audit request with rows that Panoptes cannot read, the rows from the pages
    before it are kept. The next poll moves on and stores a log gap for the rest of its time range.
- CloudTrail has 20 seconds and up to 20 requests, and starts at most two a second, the most AWS
  allows for an account and Region. The other AWS reads share eight seconds and twelve requests.
  - The worker asks for write events only. When there are more than it can page through, it reads a
    shorter window from the checkpoint, down to one minute.
  - If one minute holds more than the requests or the time can read, the worker keeps the newest
    events it read, moves on and stores a high severity **log_gap** event with the start and end of the part it did
    not read. The worker does not read that part again, and no built-in rule raises an alert for the
    event. A flood of calls can hide others in the same minute, so look that part up in CloudTrail.
  - The checkpoint stays at least seven minutes behind, because events reach CloudTrail late.
  - If CloudTrail does not answer or limits requests, the checkpoint stays, the events that were
    read are kept and the other checks still run. The feed shows **Needs attention** with the rate
    limit message for every such failure. A **log_unread** event gives the reason when it was not a
    rate limit. A key without permission for CloudTrail stops the whole read.
  - While CloudTrail fails and the checkpoint does not move, the feed does not count as updated, so
    the [stale feed notice](inbox.md) is sent after 30 minutes. A log that needs more than about nine
    seconds for one page is treated the same way.
  - A call AWS refused is stored as denied, and one that failed as a failure, with the caller's IP
    address. If the CloudTrail record cannot be read, the event is stored as a failure and marked
    `record_unreadable`.
  - AWS hides the user name of a failed console sign-in when no such user exists. The worker stores
    that sign-in as anonymous with its IP address, so attempts on unknown names are not counted for
    any account.
  - Each feed reads one Region. AWS can record console sign-ins in other Regions, depending on the
    user type and the sign-in address, so add a target for each Region you use.
- Entra directory audits and sign-ins have 25 seconds and up to five requests each, at most five in
  ten seconds. The audits can use the first half of that time and the sign-ins the rest. Shorter
  windows, **log_gap** and **log_unread** events, the seven minutes and the stale feed notice work as
  they do for CloudTrail, but a log is treated as down when a page takes more than about six seconds.
  - Both logs share one checkpoint, which stays at the log that was read less far. If one fails, the
    rows of the other are kept and the network checks still run. The feed shows **Needs attention**.
  - A sign-in log that keeps failing holds the audits back too, once the checkpoint is six hours old.
  - If the tenant has no licence or permission for the sign-in log, the audits still move the
    checkpoint. The check **Entra ID sign-in log can be read** shows as skipped.
- AWS security groups and Azure network security groups fail their check when any inbound rule lets
  every address reach SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch or SQL Server. A
  port range or a rule for all traffic counts.
  - AWS prefix lists are not read. A group that opens one of these ports to a prefix list shows a
    warning, not a pass, and its exposure is unknown. A rule that names another security group does
    not count as open.
  - An Azure deny rule with a higher priority is not weighed, so the result means that a rule allows
    the traffic, not that it gets through.
  - If the worker cannot read every group, or may not list them, the account shows **Collected in
    part**.
- An S3 bucket with no public access block of its own fails its check. The account's own block can
  still protect the bucket and is not read, so its exposure shows as unknown.
- While the checkpoint is more than ten minutes behind, a successful feed is eligible again
  in one minute, unless the provider refused a request. Compare the checkpoint with the current
  time across polls. If the gap stays level or grows, check the feed volume, retention and provider
  limits. A full one-minute window leaves the checkpoint in place and records a capacity error,
  except for Okta, Google Workspace, Datadog, CloudTrail and Entra, which move on and store a log gap
  instead (see below).
- A GitHub status is the provider's report about a request. Netlify supplies a snapshot of the
  current published deployment. A rollback can restore an earlier commit. The observed owner
  of the deployment may differ from the person selecting the rollback. Changes between snapshots
  can be missed.
- A burst does not stop the Okta, Google Workspace or Datadog feed. When one second of a Google
  Workspace log, or one millisecond of the other two, holds more than a poll can read, the worker
  keeps the records it read, continues after that time and stores a log gap: an event with the
  action `provider_change`, the outcome `failure` and the target kind `audit_log`. Its detail names
  the log and the time that was not read in full. Check that time in the provider's own console. No
  built-in detection opens an alert for a log gap. When Google needs about two seconds or more for
  each page, a poll that meets such a burst can fail with `unreachable`. A later poll reads only one
  second of the log, keeps what fits in its time and stores the log gap. From about 3.3 seconds a
  page, every poll with more than 2,000 unread records in one log reads only one second of it, so the
  feed falls behind.
- Vercel and GitLab show the newest live production or staging deployment, even when previews or
  review apps are newer. A production deployment that failed, is still building or waits for
  promotion does not replace it. A rolling release on Vercel counts as live from its first production
  traffic. Without a release the feed shows the newest preview. Panoptes looks through the last 100
  deployments of any kind, and on Vercel also through the last 10 production deployments.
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

## GCP inventory

Once an hour the worker also lists what runs in each configured GCP project. Set
`PANOPTES_PROVIDER_GCP_INVENTORY_MINUTES` (15 to 1440) to change that. Up to ten projects are listed
each minute. The listing has its own schedule, so a slow or refused API never delays the audit log.
A project gets 45 seconds and 1,000 requests, instead of the limits above.

| Section        | What is listed                                                  | Role that covers it               |
| -------------- | --------------------------------------------------------------- | --------------------------------- |
| `project`      | Project number and labels                                       | `roles/browser`                   |
| `project_tags` | Tags bound to the project or inherited                          | `roles/resourcemanager.tagViewer` |
| `iam_policy`   | Project IAM bindings                                            | `roles/iam.securityReviewer`      |
| `buckets`      | Cloud Storage buckets and their public access settings          | `roles/iam.securityReviewer`      |
| `firewalls`    | VPC firewall rules                                              | `roles/compute.viewer`            |
| `instances`    | VMs, with labels, external addresses and startup-script markers | `roles/compute.viewer`            |
| `disks`        | The image each boot disk was made from                          | `roles/compute.viewer`            |
| `clusters`     | GKE clusters and node pools                                     | `roles/container.viewer`          |
| `repositories` | Artifact Registry repositories, not the images in them          | `roles/artifactregistry.reader`   |
| `cloud_run`    | Cloud Run services in every region                              | `roles/run.viewer`                |
| `cloud_sql`    | Cloud SQL instances                                             | `roles/cloudsql.viewer`           |

The audit log needs `roles/logging.viewer` or, for data access logs, `roles/logging.privateLogViewer`.
With a service account key, the worker asks for read-only token scopes. Cloud SQL has no read-only
scope, so its token carries `sqlservice.admin`, goes only to the Cloud SQL API, and can do no more
than the account's role allows. Metadata values such as startup scripts are never requested.

**Know what was read.** Every listing is followed to its last page. Each section succeeds or fails
alone, and `cloudposture.accounts_list` returns the outcome of every one in `collection_sections`:

- `ok`: read in full.
- `partial`: some of it was read, and `error` says what stopped the rest.
- `error`: nothing was read. `not_permitted` usually means a missing role.
- `disabled`: the project has that API turned off, so there is nothing to list.

The account's `last_status` is `partial` when a section that lists resources is `partial` or
`error`, or is `disabled` after it listed something before. It is `error` when none could be read. A failed `project`, `project_tags` or `disks` section only leaves
details out, so it doesn't change the status. A change is recorded in the audit log as
`providers.inventory`. A rate limit, timeout or server error is tried again after 15 minutes, or
later if Google asks for it.

**Deleted resources.** A resource that a complete listing no longer returns is marked retired and
leaves every fleet lookup. A partial listing never retires anything. A retired resource comes back
if it is listed or reports again. A host the collector never listed is retired only by a complete
`resources_snapshot`, described below. A VM created again under an old name starts without the packages
and OS build its predecessor reported.

**Exposure and checks.** Exposure is `private` only when the answer shows it, and `unknown` when it
doesn't: a stopped VM that keeps an external access setting, or a Cloud Run service behind a load
balancer. A firewall check looks at every port a rule opens, so a range, a rule with no ports and
`all` protocols count. A posture check whose input was not collected is `skipped`. It never passes,
and it doesn't close a finding.

**OS builds.** The build comes from a `cos-build-id` or `os-build-id` label (`125-19216-104-126`),
else from the boot disk's image name. Both describe the VM when it was made, so they can show that a
host is behind but never that it is patched. A build the running host reports through
`inventory.fleet_ingest` replaces them and is kept.

### Use the Fleet inventory page

Open **Fleet inventory** (`/fleet`). Everyone signed in can read it, and only administrators can
change rules, accounts and settings.

- **Coverage** lists what is missing before a lookup can be trusted, and counts patch status.
- **Find affected** looks up a CVE or GHSA, a package, or hosts older than a fixed OS build. It says
  when an empty result is not a clean one.
- **Classification rules** shows the stored resources a rule would decide before you save it. A rule
  that hides resources is saved only after you have seen that list.
- **Accounts** sets the API tokens that may send an inventory and the paths to leave out.
- **Settings** sets the label keys, and turns scheduled reviews and rescans on or off.

While a rule, account access or settings change is saving, its fields are locked. If the save
fails, the form keeps your edits so you can correct them and try again.

### Classify resources

Each resource gets a trust level, owner, environment and resource group from the first source that
has one:

1. The first enabled classification rule that matches, by priority. An administrator saves rules
   with `inventory.classification_rule_upsert`. A rule matches on project, name, resource ID or one
   label, with `*` and `?` as wildcards. `inventory.classification_rule_preview` lists what a rule
   would match without saving it.
2. The resource's own labels.
3. The project's tags and labels. If both have the same key, the tag wins. When one of them can't be
   read, its last known values are used.

An unset environment falls back to the account's. An unset trust level stays empty, and
`default_trust_level` (`tl1` unless changed) is the level a CVE review scores it at. Change the label
keys, what each environment value means, and that default with `inventory.settings_set`. Only a rule can mark a
resource `sandbox` or excluded, which leaves it out of lookups. A label that says `sandbox` does
nothing by itself. Lookups always report how many resources are left out. New rules and settings
apply to collected resources within the next few collection cycles.

### Send packages and OS builds

The collector does not read installed packages, so CVE lookups have nothing to go on until something
sends them. Until then they answer `coverage.status: no_data`, which does not mean "not affected".

1. Register the project with `cloudposture.account_upsert`, or let the first listing create it.
2. Create an API token with `run` and list its ID with `inventory.ingest_access_set`. Without that,
   a token cannot write any inventory. The same operation sets path globs to leave out.
3. Send `inventory.fleet_ingest` from the host or an export. For a VM the collector lists, use its
   resource ID: `//compute.googleapis.com/projects/<project>/zones/<zone>/instances/<name>`.

- One call takes up to 5,000 packages and 8 MiB. For a longer list, up to 20,000 per host, send
  parts with the same `software_snapshot.id` and `taken_at`. End with `finalize` and
  `expected_count`, the number of distinct package and path pairs. Packages missing from the list
  are removed only if the count matches and no newer list is complete. The reply says which.
- `resources_snapshot` lists every resource of an account in parts. Its final call retires the
  resources only ingest knows that are not in the list. Send one for an account no collector lists,
  or coverage can't be `complete`.
- `bindings_snapshot` works the same way for `bindings`. Without it, bindings are only added and
  changed. A binding that names an unknown host is unlinked, and the reply lists that host.
- A report about a time before the one already stored changes no resource fields. The reply counts
  these in `outdated_resources`.
- Project, resource group, owner and package names can't contain `*` or `?`, because ratings use them
  as patterns.
- A field you leave out keeps its value, and `null` clears it. On a VM the collector lists, name,
  exposure, owner, environment and resource group stay the collector's.
- `coverage.status` is `complete` only when every live VM, host, node pool, cluster, Cloud Run
  service and database has a package list under three days old, even an empty one, every package on
  it was checked for vulnerabilities in that time, and every account was listed in full. It says
  nothing about a CVE published since the last check.
- `vulnerabilities` says which CVEs affect a package on that host, and an empty list says a check
  found none. Leave it out and the package counts as not checked. Panoptes does not match packages
  to CVEs itself. A claim stands while any host of the account still makes it, with the highest
  severity any of them gives, and an account can withdraw only its own claims.
- `patch_status: current` counts for three days. After that `inventory.fleet_patch_status` answers
  `unknown` until the host reports again.

### Rescan a project now

Send `inventory.rescan_request` with `cloud_project` to have a GCP project listed before its next
turn. Without `cloud_project`, the projects of the stored resources in `target_resource_uids` are
listed, or else those of the stored resources in `resource_group`. The worker looks for requests every
minute.

- The whole project is listed, as in the hourly run. Packages and CVE claims still come only from
  `inventory.fleet_ingest`.
- Any listing that began after the request answers it, so requests for one project share one.
- Sending the same request again returns the queued one, unless a listing has begun since.
- A project is listed on request at most every five minutes, and never while Google asked to wait.
- A listing whose worker stopped is started again after three minutes.

`inventory.rescan_list` shows how each request ended:

| Status      | Meaning                                                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------------- |
| `queued`    | No listing has started for it                                                                                             |
| `running`   | A listing of one of its projects started                                                                                  |
| `completed` | Every project was listed. `reason` names what could not be read and which `target_resource_uids` are not in the inventory |
| `failed`    | `reason` says why                                                                                                         |

A request fails when nothing stored matches it, no GCP collector is configured for the project,
nothing in the project could be read, or no listing ended within an hour of the first try or 24 hours
of the request. AWS and Azure accounts have no rescan: the regular poll reads them every five minutes.
At most 1,000 requests wait, and one more ends the oldest as failed.

To turn this off, a signed-in administrator sets `rescans_enabled` to `false` with
`inventory.settings_set`. Requests then stay queued.

Deployments, registry pushes and new CVEs don't create requests by themselves. Images in Artifact
Registry are not scanned. Scheduled CVE reviews are described in
[Review vulnerabilities and write advisories](exploitability.md#scheduled-reviews).

#### Ask from a deployment pipeline

Let the last step of a deployment send the request. The hourly listing still covers whatever a
pipeline misses.

1. Under **API tokens**, create a token with **Custom permissions**, only **Run** and an expiry date.
   Such a token works in every workspace and for the other operations with that permission, so keep it
   in the pipeline's secret store and use it for nothing else.
2. Send the request from a machine that reaches the desk. Behind an
   [access gateway](access-gateways.md), that is the private listener for clients.

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PANOPTES_RUN_TOKEN" |
     curl --config - --fail --silent --show-error \
       --header 'Content-Type: application/json' \
       "$PANOPTES_URL/api/v1/capabilities/inventory.rescan_request" \
       --data '{"trigger_source":"github_deployment","resource_group":"payments","cloud_project":"northwind-ledger","event_ref":"deploy-1842"}'
   ```

`trigger_source` is `github_deployment`, `registry_push`, `gcp_api_event`, `cve_drop` or `manual`.
`event_ref` is your own label for the event, such as the number of the run. Neither one changes what
is listed. `resource_group` is always required, and picks the project only when `cloud_project` and
`target_resource_uids` are left out.

The answer says `queued`, also for a project that Panoptes does not know. Whether it was listed shows
later in `inventory.rescan_list`, which needs a token with **Read**.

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
playbooks, provider reads, rescan requests, scheduled CVE reviews, reporting, address minimization and expiry of manual handoffs.
Alert sinks keep a failed notice and retry it for up to a day. Jira and Linear are not retried once a
request was sent and the connection was lost, or Linear after an unclear reply, because the ticket may already exist. See [alert and ticketing sinks](inbox.md#optional-alert-and-ticketing-sinks-6-supported-destinations).
No live response action is executed by this worker.
