# Inbox and team delivery

Open **Inbox** or the bell beside the account menu to see notifications. The bell shows the number you have yet to read. It refreshes when you return to a tab, when you mark items read, or once a minute while the tab is visible. **Refresh** reloads the list, count, and delivery status together.

Each account active when a notice is created gets its own receipt for that topic. New accounts start empty. Follow a notification to review the related record or queue. **Mark read** acknowledges one item. An orange dot and a **Mark read** action identify an unread item. **Mark page read** acknowledges the unread items on the current page. Check the number beside **Unread only** first. For example, with 40 unread notices and 25 on the current page, marking the page read leaves 15. New notices may arrive while you work. **Unread only** hides previous acknowledgements. Opening a record leaves the receipt unchanged.

The bell can show the unread count before you open the full inbox. If the list cannot load, choose **Reload page**. Refreshing the page leaves receipts unchanged.

## Choose topics

An administrator signed in through the site can change inbox and Discord topic toggles in **Team delivery**, and configure any of the **6 supported alert and ticketing sinks** (**Discord**, **Slack**, **PagerDuty**, **Linear**, **Jira**, and **HMAC-SHA256 Generic Webhooks**) in **Integrations** (`/providers`) via `sinks.list`, `sinks.upsert`, `sinks.delete`, `sinks.test`, and `sinks.deliveries`. Clear a topic's channels to mute it. Keep at least one topic in the inbox. Use **Save delivery** before switching topics, or **Discard changes** to keep the saved settings. If someone else changes the topic while you are editing, reload and review their change.

These settings apply to the whole team. Muting a topic leaves existing inbox receipts intact. Turning Discord off for a topic also skips its queued deliveries. It cannot recall a message already in flight.

| Topic                      | When it appears                                                                                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| High and critical findings | First qualifying open finding or escalation into the high or critical range. Later imports of the same finding do not repeat it.                                |
| New alerts                 | A new active alert, or a high or critical [runtime detection](#serious-detections).                                                                             |
| New cases                  | The first time a case opens. Reopening the same case does not duplicate the original notice.                                                                    |
| Case escalations           | Once per higher severity reached while a case is open.                                                                                                          |
| Approval requests          | A new proposed manual response.                                                                                                                                 |
| Response outcomes          | A recorded completion, refusal, failure, missing target, or unchanged result.                                                                                   |
| Workflow notices           | A rule application requests a notification, a temporary mitigation or its fix is due, or evidence for an open case is about to expire.                          |
| Playbook notices           | A playbook step requests a notification.                                                                                                                        |
| Repeated job failures      | Three consecutive failures of the same job type. A successful run starts a new streak.                                                                          |
| Stale provider feeds       | After 30 minutes without a successful refresh of a configured feed in scope. A fresh checkpoint resets the timer.                                               |
| Stopped log sources        | SIEM log sources that have been quiet for much longer than usual. Sources that stop together share one notice. See [log source health](behavioral-edr-siem.md). |
| Missed deadlines           | An active case or finding passes its due time. A different deadline can create a new notice.                                                                    |
| Unanswered work            | High or critical cases and runtime detections that nobody has picked up. See [reminders](#reminders-for-unanswered-work).                                       |
| Daily summary              | At the first worker check after 08:00 UTC, counts of open high or critical findings, open cases, and overdue work.                                              |

The initial worker check establishes a baseline. The inbox skips historical events and deadlines before installation. The summary counts all currently active work, including older overdue items. A late worker check creates at most the current day's summary.

### Serious detections

- **Runtime detections:** A high or critical detection creates a **New alerts** notice when it first appears, when it gets more severe, and when activity returns after someone closed it. The same rule on the same host creates at most one notice an hour per severity, and one more if activity returns after someone closed it. Events that arrive more than a day late create none.
- **Log rules:** A high or critical log rule match opens a case, and later matches join it. A case note lists what matched. Once someone owns the case, or it lists 50 hosts, actors or addresses, a new one opens another case, at most hourly. A more severe match raises the case. If you close the case and the rule matches again, a new case opens. If a single-event or threshold rule keeps matching accounts or addresses you expect, an administrator can add them under **Exclusions** on the rule, each account with [the program it uses](behavioral-edr-siem.md#watch-kubernetes-secrets). You can also disable the rule or lower its severity.

### Reminders for unanswered work

One **Unanswered work** notice counts everything high or critical that has waited an hour:

- open cases without an active assignee
- `open` runtime detections that no open case covers

It repeats every 4 hours while critical work was active in the last 24 hours, otherwise once a day. It stops when each case has an assignee or is closed, and each detection has another status. An assignee set by a workflow rule counts, so give those rules an owner who watches the queue.

After the upgrade, the topic starts on in the team inbox, unless new alerts and new cases were both turned off there. Existing sinks that already receive new alerts or new cases also receive reminders. Clear the topic to stop them. PagerDuty and Opsgenie keep one incident for all reminders. Jira and Linear sinks can't receive them, because each one would open a ticket.

## Optional alert and ticketing sinks (6 supported destinations)

All external notification sinks start **off**. The inbox runs without any external destination configured. Panoptes supports **6 outbound alert and ticketing sinks** whose secrets (webhook URLs, routing keys, API tokens, and HMAC signing secrets) are encrypted at rest in `alert_sink_secrets` with AES-256-GCM under `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` (never returned in plaintext, logged, or included in backups):

| Sink                | Configuration and destination                                                                                                                                                                                                                                                         | Security and delivery behavior                                                                                                                                                                                                                                                                                                                                       |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Discord**         | Configure via **Integrations** (`sinks.upsert`) or legacy worker `PANOPTES_DISCORD_WEBHOOK_URL`.                                                                                                                                                                                      | Strict `https://discord.com/api/webhooks/` allowlist, mentions disabled, grouped 429 backoff honoring `Retry-After`, mute/resolve re-check before retry.                                                                                                                                                                                                             |
| **Slack**           | Configure via **Integrations** (`sinks.upsert`) with an Incoming Webhook (`https://hooks.slack.com/services/...`) or Bot token.                                                                                                                                                       | Strict Slack HTTPS origin allowlist, concise summaries without raw credentials or full log dumps.                                                                                                                                                                                                                                                                    |
| **PagerDuty**       | Configure via **Integrations** (`sinks.upsert`) with an Events API v2 routing key (`https://events.pagerduty.com/v2/enqueue`).                                                                                                                                                        | Deterministic `dedup_key` per case/alert preventing duplicate pages on retry; closed work [resolves its incident](#pagerduty-incidents).                                                                                                                                                                                                                             |
| **Linear**          | Configure via **Integrations** (`sinks.upsert`) with a scoped team/project API key.                                                                                                                                                                                                   | Retried when Linear answers with an error or the connection never opened. Not retried after a connection lost later, or after a reply that is unreadable or unclear, such as `{"data":{}}`, because the issue may already exist.                                                                                                                                     |
| **Jira**            | Configure via **Integrations** (`sinks.upsert`) with an HTTPS Jira site URL, project key, account email, and API token. The sink sends one-way notices. To keep tickets in step with the cloud inventory, [set up a ticketing policy](#keep-jira-tickets-in-step-with-the-inventory). | SSRF-guarded HTTPS site URL. Retried when Jira answers with an error or the connection never opened. Not retried after a connection lost later, because the issue may already exist.                                                                                                                                                                                 |
| **Generic Webhook** | Configure via **Integrations** (`sinks.upsert`) with a public HTTPS URL and HMAC secret.                                                                                                                                                                                              | Mandatory timestamped **HMAC-SHA256** headers (`X-Panoptes-Timestamp`, `X-Panoptes-Signature: v1=<hex>`, and legacy `X-Panoptes-Signature-256: sha256=<hex>`) over `${timestamp}.${rawBody}` with constant-time replay-window verification (`verifyWebhookSignature`). A nonempty `PANOPTES_SINK_WEBHOOK_HOSTS` restricts hosts and an invalid list blocks delivery. |

### Which notices a sink gets

A sink gets the topics selected for it, at its minimum severity or above. Two rules differ from the inbox:

- **New cases and escalations:** One topic in the sink form covers both. A case that opens as medium and is raised to critical reaches a sink with a high minimum when it is raised. For this topic, Jira and Linear open one ticket for a case, when it first reaches the minimum. A missed deadline opens its own ticket. To get a ticket for every escalation, add the `case_raised` topic with `sinks.upsert`.
- **Topics without a severity:** Approval requests, stale provider feeds, stopped log sources, repeated job failures, and responses that failed, were refused or had no target are sent whatever the minimum severity is, marked medium. Other response outcomes and the daily summary count as info, so they need a minimum severity of Info. Existing sinks subscribed to stale provider feeds receive stopped log sources after upgrade. The inbox names the sources that are still stopped and links to `/events`. Messages to other tools give only the number.

Each message has a fixed sentence and a summary such as `Case 7d020c4e, severity critical`. Ticket titles end with the same short reference. Webhooks get the two parts as `title` and `summary`. Earlier releases repeated the title in `summary`, so check any receiver that matches on its text.

### Edit a sink

The form changes only the settings it shows. Jira issue type and labels, and Linear labels and project, are set through `sinks.upsert` and stay as they are.

**Jira account email** signs in together with the API token. Without it, enter the credential as `email:token`. Changing or clearing the email needs the token again, and puts a live [ticketing policy](#keep-jira-tickets-in-step-with-the-inventory) that uses the sink back in preview.

### PagerDuty incidents

The worker resolves an incident at its next check after the work behind it is closed: a case, finding, alert or runtime detection is closed, a deadline moves, an approval is decided, a feed, log source or job recovers (or a retired log source drops out after 7 silent days), or nothing is left unanswered. Lowering a severity does not resolve it. If a closed record is opened again and still meets the sink's minimum severity, the worker triggers its incident again.

Resolving does not count toward the hourly cap and is retried like any other send. When many incidents close at once, the worker resolves up to 25 at each check and takes turns between sinks. The worker looks back 90 days from the last page. Resolve these in PagerDuty yourself:

- Response outcomes and daily summaries, because they have nothing to close.
- An incident whose page is `unreachable` in `sinks.deliveries`, if its work closed before a later page was sent. PagerDuty may have opened it although its answer was lost.

### When a sink can't deliver right away

The worker sends the most severe notices first and takes turns between sinks. A notice stays pending for 24 hours, until it is sent or its case, alert or finding no longer needs anyone.

- **Failed send:** The worker tries again about 2 minutes, 10 minutes, 1 hour, 4 hours and 12 hours after each failure. Saving a new credential for the sink starts over at the next check.
- **Jira and Linear:** `not_connected` means the request never left, so the worker tries again. After `unreachable` or `malformed` the ticket may exist, so it does not. Check the tracker.
- **Hourly cap:** Each sink gets `PANOPTES_SINK_HOURLY_CAP` delivery rounds per rolling hour (default `60`). One round sends up to three requests when the destination is busy or unavailable, so the cap does not limit requests. The last quarter is kept for critical notices. Notices over the cap wait. The sink shows `hourly_cap_exceeded` while any wait, unless it has a delivery error to show.
- **New sink:** It gets notices created after you add it. A sink you switch back on also gets the notices it missed in the last 24 hours.

`sinks.deliveries` lists each send and each failure. A waiting notice has no entry yet. The legacy Discord relay has its own limits, described [below](#understand-delivery-status).

### Enterprise sink adapters and delivery resilience

The worker notification engine (`apps/worker/src/notifications/`) also provides SSRF-hardened adapters and SOAR delivery resilience controls built on the same DNS-pinned HTTPS transport (`ssrf.ts`):

| Capability                                                    | Behavior                                                                                                                                                                                                                                              |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Microsoft Teams** (`teams.ts`)                              | Adaptive Card v1.4 webhook payloads with severity badges, HTML/Markdown escaping, validated HTTPS deep links, and Microsoft host allowlisting (`*.webhook.office.com`, `*.logic.azure.com`, `*.api.powerplatform.com`).                               |
| **Opsgenie Alert API v2** (`opsgenie.ts`)                     | US and EU endpoints (`api.opsgenie.com`, `api.eu.opsgenie.com`), deterministic `alias` deduplication, `critical -> P1` through `info -> P5` priority mapping, safe tags/entity fields, and close-on-resolve support.                                  |
| **SIEM Export** (`siem.ts`)                                   | Strictly sanitized **OCSF 1.3.0** Security Finding (`class_uid: 2001`), **ArcSight CEF**, **RFC 5424 Syslog** (`[panoptes@32473 ...]`), and **Splunk HEC** HTTP envelopes; see [telemetry](telemetry.md#outbound-siem-and-security-event-export).     |
| **Flapping suppression** (`AlertFlapSuppressor`)              | Deterministic per-sink cooldown window for each notice suppressing repeated sends of one event while still permitting incident `resolve` events and synthetic connectivity tests.                                                                     |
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

The worker reserves one send at a time, most severe first. It allows 20 attempts per rolling hour, including tests and retries. In the last slot it can combine up to 250 eligible notices with the same number of prior attempts into a single count. Each notice uses one of its three attempts. Tests always go separately.

- A temporary failure returns each notice to the queue if it has attempts left. A rate limit also pauses subsequent sends. The worker checks each notice again before retrying. It can send the remaining notices separately or combine them into a new count.
- A permanent refusal or a third unsuccessful attempt marks each affected notice **Discord delivery failed**.
- A missing acknowledgement marks each affected notice **Discord delivery unconfirmed**. The worker will not resend it automatically. Check the destination before deciding whether to follow up.

The worker skips queued notices older than a day and rechecks that linked work still needs attention before sending. Delivery history records times and outcome categories. It stores neither the destination nor a copy of the outbound text.

See [Discord webhooks](https://docs.discord.com/developers/resources/webhook) and [rate limits](https://docs.discord.com/developers/topics/rate-limits) for provider details.

## Keep Jira tickets in step with the inventory

A ticketing policy opens Jira tickets for vulnerabilities in the stored [cloud inventory](providers.md) and updates, closes and reopens them as the inventory changes. It is separate from the Jira alert sink above, which sends one-way notices. Use the **Jira ticketing** page (`/ticketing`), or call `ticketing.*` through the [API](api.md).

Every policy starts disabled and in preview mode. Until an administrator approves it for live mode, the worker only reads Jira's list of fields and stores what it would do.

### Use the Jira ticketing page

Everyone signed in can read it. Only administrators can change policies and tickets.

1. Add a Jira connection under **Alert sinks** in **Integrations**. It can stay switched off there.
2. In **Policies**, select **New policy**. Give the project, what gets a ticket and any Jira fields to fill, then turn on **Run this policy**.
3. **See plan** shows what the policy would do now. To approve one, open the newest preview in **Runs**, read it, and select **Let it write to Jira**.
4. In **Tickets**, **Settle** answers for a ticket Jira never confirmed or no longer shows, or that is on another Jira site than its connection. **Exception** leaves a ticket's severity alone until a date you give.

**Stop writing** puts a live policy back in preview. Its tickets stay as they are in Jira.

### Set up a policy through the API

A signed-in administrator does these steps.

1. Add a Jira sink with `sinks.upsert`: the site URL, project key, account email and API token. The policy uses its site, email and token. The sink itself can stay disabled. A site outside `atlassian.net` also has to be in the worker's [`PANOPTES_SINK_WEBHOOK_HOSTS`](configuration.md), which you can set in the checkout's `.env` or the installer's worker environment.
2. Create the policy with `ticketing.policy_upsert`. Give its sink a Jira account that nobody else uses, so a person's changes can be told from the worker's. A setting you leave out of a later call keeps its value.

   ```json
   {
     "name": "Northwind Ledger",
     "alert_sink_id": "<sink id>",
     "project_key": "SEC",
     "enabled": true,
     "allow_lower_only_writeback": true,
     "field_mapping": {
       "severity_field_id": "customfield_10001",
       "severity_options": {
         "critical": { "value": "Critical" },
         "high": { "value": "High" },
         "medium": { "value": "Medium" },
         "low": { "value": "Low" },
         "info": { "value": "Low" }
       }
     }
   }
   ```

3. Wait for the worker's preview, then read it with `ticketing.runs_list` and `ticketing.run_get`. `summary` says what a live run would do, and `field_problems` lists mapped fields and options that Jira doesn't have.
4. Approve it with `ticketing.policy_mode_set`, `mode: "live"` and the `preview_run_id` you read.

Panoptes requires a matching plan and settings, a successful field check and a preview from the last 7 days. One Jira project can have one live policy. If another policy still has open tickets there, edit that policy instead.

To stop writes, set `mode: "preview"` or `enabled: false`. The worker checks the policy and Jira connection before every write and retry. A request already sent can finish. Changing what the policy writes puts it back in preview. The worker also returns the policy to preview on its next run if you change the site or email, remove the connection or replace a token that has no separate email. If you rotate a token for the same configured email, the current run stops before its next write and the next run uses the new token.

### What gets a ticket

| Setting                                            | Default                      | Effect                                                                                                                                                                                                      |
| -------------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `min_severity`, `kev_bypasses_min_severity`        | `medium`, `true`             | Findings below the floor get no ticket, unless the vulnerability is known to be exploited.                                                                                                                  |
| `require_fix_available`, `bypass_fix_gate_for_kev` | `true`, `true`               | Findings without a known fix get no ticket, unless the vulnerability is known to be exploited.                                                                                                              |
| `skip_p2_not_exploitable`                          | `true`                       | Leaves out findings an [exploitability rating](exploitability.md) or the running OS build rules out, unless the vulnerability is known to be exploited.                                                     |
| `honor_vex_not_affected`                           | `false`                      | Leaves out findings that a stored VEX statement calls not affected. The statement has to name the resource, or the package URL of the affected package. A version, qualifier or subpath in it has to match. |
| `exclude_sandbox`, `exclude_path_globs`            | `true`, none                 | Leaves out sandbox resources and matching paths.                                                                                                                                                            |
| `grouping_mode`                                    | `per_resource_severity_date` | One ticket per resource group (or resource without one), original severity and day of first detection. The others are `per_owner_remediation_unit` and `per_finding`.                                       |
| `max_creates_per_run`                              | `25`                         | Creates the known exploited and most severe tickets first and leaves the rest for later runs.                                                                                                               |
| `sync_interval_minutes`                            | `60`                         | Time between two runs.                                                                                                                                                                                      |
| `allow_lower_only_writeback`                       | `false`                      | Uses the severity that a rating or the running OS build lowered, on new and open tickets. A lower severity from the scanner alone changes nothing.                                                          |
| `auto_close_resolved`, `reopen_window_days`        | `true`, `7`                  | Closes finished tickets, and reopens one when a finding comes back within the window. Later, it gets a new ticket.                                                                                          |
| `close_transitions`, `reopen_transitions`          | Common names                 | The transitions to use, first match first, by transition or status name.                                                                                                                                    |

`skipped_counts` on each run says how many findings got no ticket and why. A finding with no stored severity gets none and is counted as `severity_unknown`. An open finding stays on its ticket, even when its rating or group changes.

The description lists each finding with its package, versions, fix, host, path, layer and day of first detection. It holds at most 32,000 characters, and an attached CSV always has the full list. Tickets link to the desk when the worker's `PANOPTES_PUBLIC_URL` is an HTTPS origin.

### What the worker never does

- **Close a ticket on missing data.** Every finding on it must be fixed or its resource retired. A fix needs the running OS build, or a complete package list from the last 3 days that no longer has the affected version. A newer version counts only when the vulnerability data covers it. A host that stopped reporting, a withdrawn claim, a partial list and a changed filter all leave the ticket open.
- **Raise a severity.** It can only lower one, after reading the value in Jira. It stops when that value isn't in the mapping. When a finding gets worse than its ticket shows, each run asks for a person until someone sets the severity in Jira.
- **Undo a person's change.** It leaves a severity, known exploited value or description that a person edited, and a ticket that a person closed. When it can't rewrite a description, it adds a comment with what changed. It never sets the assignee or priority, and changes the status only to close a finished ticket or reopen one it closed.
- **Create a ticket twice.** Each ticket carries its own `panoptes-` label. Keep that label: a create whose answer was lost is found by it and never sent again.

### When something needs a person

`ticketing.links_list` shows each ticket's `state` and `last_error`.

- **`create_unknown`:** Jira never confirmed the ticket, and later runs look for its label. If it stays, search Jira for the `marker` label. Then call `ticketing.link_resolve` with the `issue_key` you found, or with `null` when there is no ticket. A wrong `null` makes a duplicate.
- **`missing`:** Jira no longer shows the ticket to the sink's account. Restore it or the account's access, or settle it with `ticketing.link_resolve`.
- **Another Jira site:** After the sink's site changes, a ticket is followed when the new site has the same key with the same `panoptes-` label, as a renamed site does. The others are left alone until you settle them with `ticketing.link_resolve`.
- **Another Jira project:** A ticket that someone moves to another project is still updated and closed there. To stop that, remove the sink account's access to that project.
- **Accepted risk:** `ticketing.link_exception_set` leaves a ticket's severity alone until a date you give, or until you end it. The ticket still closes once everything on it is fixed.

A run is `partial` when it leaves work for later or for a person, and `error` when it ends early. If Jira refuses one change, the worker continues with the other tickets. A refused sign-in or a long rate limit ends a live run. A rate-limited preview keeps its plan with `field_check` set to `not_checked`. The worker waits for the longer of the preview interval and Jira's `Retry-After` delay, which Panoptes caps at 1 hour. Other due policies can still run.
