# Inbox and team delivery

Open **Inbox** or the bell beside the account menu to see notifications. The bell shows the number you have yet to read. It refreshes when you return to a tab, when you mark items read, or once a minute while the tab is visible. **Refresh** reloads the list, count, and delivery status together.

Each account active when a notice is created gets its own receipt for that topic. New accounts start empty. Follow a notification to review the related record or queue. **Mark read** acknowledges one item. An orange dot and a **Mark read** action identify an unread item. **Mark page read** acknowledges the unread items on the current page. Check the number beside **Unread only** first. For example, with 40 unread notices and 25 on the current page, marking the page read leaves 15. New notices may arrive while you work. **Unread only** hides previous acknowledgements. Opening a record leaves the receipt unchanged.

The bell can show the unread count before you open the full inbox. If the list cannot load, choose **Reload page**. Refreshing the page leaves receipts unchanged.

## Choose topics

An administrator signed in through the site can change inbox and Discord topic toggles in **Team delivery**, and configure any of the **6 supported alert and ticketing sinks** (**Discord**, **Slack**, **PagerDuty**, **Linear**, **Jira**, and **HMAC-SHA256 Generic Webhooks**) in **Integrations** (`/providers`) via `sinks.list`, `sinks.upsert`, `sinks.delete`, `sinks.test`, and `sinks.deliveries`. Clear a topic's channels to mute it. Keep at least one topic in the inbox. Use **Save delivery** before switching topics, or **Discard changes** to keep the saved settings. If someone else changes the topic while you are editing, reload and review their change.

These settings apply to the whole team. Muting a topic leaves existing inbox receipts intact. Turning Discord off for a topic also skips its queued deliveries. It cannot recall a message already in flight.

| Topic                      | When it appears                                                                                                                  |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| High and critical findings | First qualifying open finding or escalation into the high or critical range. Later imports of the same finding do not repeat it. |
| New alerts                 | A new active alert. Additional events in the same alert do not create more notices.                                              |
| New cases                  | The first time a case opens. Reopening the same case does not duplicate the original notice.                                     |
| Case escalations           | Once per higher severity reached while a case is open.                                                                           |
| Approval requests          | A new proposed manual response.                                                                                                  |
| Response outcomes          | A recorded completion, refusal, failure, missing target, or unchanged result.                                                    |
| Workflow notices           | A rule application requests a notification.                                                                                      |
| Playbook notices           | A playbook step requests a notification.                                                                                         |
| Repeated job failures      | Three consecutive failures of the same job type. A successful run starts a new streak.                                           |
| Stale provider feeds       | After 30 minutes without a successful refresh of a configured feed in scope. A fresh checkpoint resets the timer.                |
| Missed deadlines           | An active case or finding passes its due time. A different deadline can create a new notice.                                     |
| Daily summary              | At the first worker check after 08:00 UTC, counts of open high or critical findings, open cases, and overdue work.               |

The initial worker check establishes a baseline. The inbox skips historical events and deadlines before installation. The summary counts all currently active work, including older overdue items. A late worker check creates at most the current day's summary.

## Optional alert and ticketing sinks (6 supported destinations)

All external notification sinks start **off**. The inbox runs without any external destination configured. Panoptes supports **6 outbound alert and ticketing sinks** whose secrets (webhook URLs, routing keys, API tokens, and HMAC signing secrets) are encrypted at rest in `alert_sink_secrets` with AES-256-GCM under `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` (never returned in plaintext, logged, or included in backups):

| Sink                | Configuration and destination                                                                                                   | Security and delivery behavior                                                                                                                                                                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Discord**         | Configure via **Integrations** (`sinks.upsert`) or legacy worker `PANOPTES_DISCORD_WEBHOOK_URL`.                                | Strict `https://discord.com/api/webhooks/` allowlist, mentions disabled, grouped 429 backoff honoring `Retry-After`, mute/resolve re-check before retry.                                                                                                                                                                                                     |
| **Slack**           | Configure via **Integrations** (`sinks.upsert`) with an Incoming Webhook (`https://hooks.slack.com/services/...`) or Bot token. | Strict Slack HTTPS origin allowlist, concise summaries without raw credentials or full log dumps.                                                                                                                                                                                                                                                            |
| **PagerDuty**       | Configure via **Integrations** (`sinks.upsert`) with an Events API v2 routing key (`https://events.pagerduty.com/v2/enqueue`).  | Deterministic `dedup_key` per case/alert preventing duplicate pages on retry; supports trigger, acknowledge, and resolve lifecycle events.                                                                                                                                                                                                                   |
| **Linear**          | Configure via **Integrations** (`sinks.upsert`) with a scoped team/project API key.                                             | Idempotent external-ID tracking prevents duplicate issues on retries.                                                                                                                                                                                                                                                                                        |
| **Jira**            | Configure via **Integrations** (`sinks.upsert`) with an HTTPS Jira site URL, project key, and API token.                        | SSRF-guarded HTTPS site URL, idempotent issue-key tracking, bounded retries on `429`/`5xx`.                                                                                                                                                                                                                                                                  |
| **Generic Webhook** | Configure via **Integrations** (`sinks.upsert`) with an allowlisted public HTTPS URL and HMAC secret.                           | Mandatory timestamped **HMAC-SHA256** headers (`X-Panoptes-Timestamp`, `X-Panoptes-Signature: v1=<hex>`, and legacy `X-Panoptes-Signature-256: sha256=<hex>`) over `${timestamp}.${rawBody}` with constant-time replay-window verification (`verifyWebhookSignature`); requires host allowlisting in `PANOPTES_SINK_WEBHOOK_HOSTS` (fail-closed if invalid). |

Control global hourly sink volume with `PANOPTES_SINK_HOURLY_CAP` on the worker (default `20` attempts per rolling hour for the legacy Discord relay; multi-sink deliveries enforce deduplication and bounded exponential backoff retries in `alert_sink_deliveries`, inspectable via `sinks.deliveries`).

### Enterprise sink adapters and delivery resilience

The worker notification engine (`apps/worker/src/notifications/`) also provides SSRF-hardened adapters and SOAR delivery resilience controls built on the same DNS-pinned HTTPS transport (`ssrf.ts`):

| Capability                                                    | Behavior                                                                                                                                                                                                                                              |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Microsoft Teams** (`teams.ts`)                              | Adaptive Card v1.4 webhook payloads with severity badges, HTML/Markdown escaping, validated HTTPS deep links, and Microsoft host allowlisting (`*.webhook.office.com`, `*.logic.azure.com`, `*.api.powerplatform.com`).                               |
| **Opsgenie Alert API v2** (`opsgenie.ts`)                     | US and EU endpoints (`api.opsgenie.com`, `api.eu.opsgenie.com`), deterministic `alias` deduplication, `critical -> P1` through `info -> P5` priority mapping, safe tags/entity fields, and close-on-resolve support.                                  |
| **SIEM Export** (`siem.ts`)                                   | Strictly sanitized **OCSF 1.3.0** Security Finding (`class_uid: 2001`), **ArcSight CEF**, **RFC 5424 Syslog** (`[panoptes@32473 ...]`), and **Splunk HEC** HTTP envelopes; see [telemetry](telemetry.md#outbound-siem-and-security-event-export).     |
| **Flapping suppression** (`AlertFlapSuppressor`)              | Deterministic per-sink `(action, dedupKey)` cooldown window suppressing duplicate alert storms while still permitting incident `resolve` events and synthetic connectivity tests.                                                                     |
| **Per-sink circuit breaker** (`SinkCircuitBreaker`)           | Transitions `closed -> open -> half_open -> closed` with exponential cooldown backoff after consecutive failures so one dead downstream webhook cannot stall delivery to healthy sinks.                                                               |
| **Webhook signature verification** (`verifyWebhookSignature`) | Constant-time `timingSafeEqual` verification of `X-Panoptes-Signature: v1=<hex>` (supporting comma-separated key-rotation signatures) and `X-Panoptes-Signature-256: sha256=<hex>` with replay-window enforcement (`toleranceSeconds`, default 300s). |

### Legacy environment-configured Discord delivery

To configure the standalone environment-variable Discord relay without the encrypted UI vault:

1. Set `PANOPTES_DISCORD_WEBHOOK_URL` on the worker only. Use the HTTPS URL supplied for a standard Discord webhook on `discord.com`. Additional query parameters, fragments, and redirects are rejected. Keep the value out of browser configuration, screenshots, logs, and version control.
2. Apply the settings to the worker.
   - **Supplied Compose installation.** Messages omit links because Compose supplies the worker with a local HTTP address. Changing `PANOPTES_PUBLIC_URL` in `.env` does not override that address. On a healthy installation with the current image, [recreate the worker](configuration.md#apply-a-change) with `docker compose up -d --no-deps --force-recreate --wait worker`. A plain restart retains the old settings.
   - **Standalone worker.** To include links, set `PANOPTES_PUBLIC_URL` on the worker to the desk's HTTPS origin, without a path, query, or fragment. Omit the setting to leave out links. Restart the worker with its updated environment.
3. Refresh the inbox after the next worker check. **Discord configured** means the worker recognizes the address. Use **Send Discord test** only when authorized to post a fixed message to that channel. Refresh to check its receipt. There is a shared limit of one test per minute.
4. Select each desired topic, check **Discord**, and save. Only new notices become eligible. To disable the relay entirely, clear the webhook setting and repeat step 2.

Every sink relay sends a fixed summary and, where relevant, counts, severity, a short record reference, and an optional link. A link can include a full record ID. Titles, message text from imported records, and account names stay out of the relay payload. Discord mentions are disabled. The worker requires outbound HTTPS and public IP resolution for configured destinations.

## Understand delivery status

The inbox shows pending sends, a pause time when applicable, and failed or unconfirmed notices created in the last day. A check-in older than five minutes shows **Worker unavailable**. Confirm that the worker is running and refresh after the next check. An invalid address shows **Discord needs attention**.

The worker reserves one send at a time. It allows 20 attempts per rolling hour, including tests and retries. In the last slot it can combine up to 250 eligible notices with the same number of prior attempts into a single count. Each notice uses one of its three attempts. Tests always go separately.

- A temporary failure returns each notice to the queue if it has attempts left. A rate limit also pauses subsequent sends. The worker checks each notice again before retrying. It can send the remaining notices separately or combine them into a new count.
- A permanent refusal or a third unsuccessful attempt marks each affected notice **Discord delivery failed**.
- A missing acknowledgement marks each affected notice **Discord delivery unconfirmed**. The worker will not resend it automatically. Check the destination before deciding whether to follow up.

The worker skips queued notices older than a day and rechecks that linked work still needs attention before sending. Delivery history records times and outcome categories. It stores neither the destination nor a copy of the outbound text.

See [Discord webhooks](https://docs.discord.com/developers/resources/webhook) and [rate limits](https://docs.discord.com/developers/topics/rate-limits) for provider details.
