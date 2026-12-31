# Usage sharing

Panoptes can send a small set of product and service measurements to a configured PostHog project. The installation operator controls sharing. It starts off. When enabled, it covers signed-in staff across roles, supported HTTP requests and background work. The operator can run the API and worker with different settings.

## Check your browser

Open the account menu at the top right and select **Usage sharing**. On a phone, use your initials to open the menu. The dialog opens with focus on the browser status. It lists the destination and which details are excluded. Choose **Close** or press Escape to return to the account button.

Sharing starts automatically after sign-in when the installation permits it. There is no account preference. To opt out in the browser, enable Global Privacy Control or Do Not Track and reload.

| Browser status                  | What to do                                                                                    |
| ------------------------------- | --------------------------------------------------------------------------------------------- |
| Checking browser sharing        | Wait for the check. The browser sends no usage events while it runs.                          |
| Browser sharing is on           | No action is needed. Only supported page categories and tasks are eligible.                   |
| Browser sharing is off          | Your installation or request settings have disabled browser sharing.                          |
| Browser privacy signal detected | Global Privacy Control or Do Not Track has paused browser sharing.                            |
| Browser sharing paused          | Read the reason and choose **Retry** to check again. After a rate limit, wait a minute first. |

Retry checks the current settings and discards failed events. If you sign out, the browser cancels outstanding reports. If sign-out fails, the current tab checks sharing again before resuming.

The browser sends only to the desk. It uses the current same-origin sign-in and keeps its settings in memory. The API checks the active account, session and destination again for each event. Another login or a changed destination invalidates the tab's prior settings. Signing out ends browser sharing. The API also skips request measurements when it receives a `Sec-GPC` or `DNT` header with value `1`. Browser preferences do not change background job metrics.

**My draft usage** is separate. Changing reporting does not change personal AI draft access, provider limits or billing.

## Which data leaves the desk?

The API and worker send JSON to the US [PostHog Capture API](https://posthog.com/docs/api/capture) at `https://us.i.posthog.com`. They use `/i/v0/e/` for a single event. The API uses `/batch/` for a group of HTTP measurements. Each request carries the project token once. Each event carries an opaque `distinct_id`, its name and the properties below. Every event includes `desk_policy` set to `1`, `$geoip_disable` set to `true`, `$ip` set to `null` and `$process_person_profile` set to `false`. PostHog can see the sending server's network address and when each request arrives.

| Event                     | Properties                                                | Meaning                                                                             |
| ------------------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `security_page_viewed`    | `screen`, `layout`                                        | Page category and desktop, tablet or phone layout                                   |
| `security_task_succeeded` | `task`, `elapsed`                                         | A selected task completed in the browser                                            |
| `security_task_failed`    | `task`, `elapsed`, `reason`                               | A selected task failed with `input`, `changed`, `unavailable`, `timeout` or `other` |
| `security_http_request`   | `surface`, `face`, `operation`, `status_class`, `elapsed` | API handler outcome, including denied requests                                      |
| `security_worker_job`     | `category`, `outcome`, `elapsed`                          | A job handler completed, failed or was interrupted                                  |
| `security_worker_summary` | `queued`, `claimed`, `activity_15m`                       | Current queue counts and activity rows dated within the previous fifteen minutes    |

Browser measurements use a stable, pseudonymous account alias. It links activity across sessions. The API uses one service alias across HTTP requests. The worker uses a different service alias. HMAC-SHA-256 binds each alias to its purpose, policy version, project and installation secret. No account or session ID is included in the payload.

- The [browser contract](../packages/analytics/src/usage.ts) enumerates page categories and tasks. The page at the root address reports as `rundown`. `overview` now means the **Trends** tab, so a chart of `overview` views drops when the rundown release starts. Timing ranges are `under_250ms`, `250ms_to_1s`, `1s_to_3s` and `over_3s`. The cutoffs are 250 ms, 1 s and 3 s. Exactly 3 s belongs to `1s_to_3s`.
- Identity imports have no browser task. To count successful REST batches, filter `security_http_request` to `operation = identities.upsert` and `status_class = 2xx`. This excludes MCP imports. One batch can contain several identities.
- Abandoning a queue export stops the browser request and any later pages. A canceled read produces no browser task outcome. A request already received by the API can still have its own HTTP measurement. If the server detects a disconnect after counting, it skips the ticket details and records the cancellation through the same rollback and audit path as other interrupted reads.
- HTTP surfaces and interfaces are `capabilities` over `rest`, `mcp` over `mcp`, and `logs` over `otlp`. The operation is a registered REST name or one of `capabilities.list`, `unknown`, `mcp.request`, `logs.ingest`, `siem.ingest`, `edr.ingest`, and `edr.heartbeat`. Responses use classes `2xx` through `5xx`. If a client disconnects and the desk rolls back the operation because of it, the status class is `cancelled`. Check for a successful retry before treating a canceled read as a service problem. MCP tool arguments and names are omitted. Health checks, static assets, sign-in, local plan routes and usage reporting itself do not generate request events.
- Job categories are `detections.evaluate`, `detections.rerun`, `hunts.run`, `baselines.refresh`, and `behavior.analyze`. The outcome is `completed`, `failed` or `interrupted`. This reflects a single handler attempt. Check **Jobs** for the saved result and retry history.
- Each enabled worker samples on startup and then at most once every fifteen minutes. Counts are reported as `none`, `1_to_9`, `10_to_99`, `100_to_999` or `1000_plus`. Multiple workers can sample the same queue. Do not sum their samples.

Usage events exclude names, email addresses, network addresses, cookies, sign-in links, URLs, report or event contents, entity identifiers, query text, repository details, job payloads, exceptions and Codex conversations. The desk does not send replay recordings, screenshots, raw logs, audit records or diagnostic events to this destination.

## Read the dashboards

Open your configured **Panoptes** PostHog project. Create or open the three dashboards tagged **panoptes** using the documented event names above.

| Question                             | Where to look        | How to read it                                                                                                                                                                                                                                                   |
| ------------------------------------ | -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Which screens do people return to?   | Panoptes usage       | Check daily operators, weekly return visits, screen views, task outcomes and layout. The three funnels connect actions by one operator within one day. The two actions may involve different reports or findings.                                                |
| Where do requests slow down or fail? | Panoptes reliability | Start with the interface and status class. Check operations above three seconds and the share of all requests above that threshold. Compare failed jobs with queue and activity samples. A sample describes one observation. Never add the ranges together.      |
| Where does the team make decisions?  | Panoptes reviews     | Compare intake, releases, assignments, exceptions, investigations, playbooks, responses, evidence and access reviews. These charts count successful browser actions. A successful review may record a rejection. Open the record in the desk to see the outcome. |

Use the same dates for comparisons. PostHog groups dates in UTC. Check whether the last day or week has ended. The two services use separate aliases, so an all-event user count would include services. Use **Daily active operators** for browser activity. A change of installation secret can split one operator into two aliases across the change.

### A chart is empty

1. Check the project, time window and event name. A chart can be empty before first use. A zero rate with no measured requests tells you nothing about latency.
2. Open **Usage sharing** on the affected installation. Check the browser status and the API and worker settings independently. Test jobs keep delivery off.
3. For missing worker samples, open **Jobs** and check when the worker last ran. For missing browser tasks, check the [task list](../packages/analytics/src/usage.ts). A screen change can cancel the measurement before completion.
4. Compare the same period with the desk's local records. Reporting can drop events. Do not send sample incidents, replay activity or copy logs into PostHog to fill a gap.

## Configure or turn off reporting

Set these variables in the runtime environment of each authorized API or worker process. Keep them out of browser builds, test jobs, logs and version control. Use a dedicated project and an independent installation secret for each environment.

| Variable                       | Required value                                                                                                                                            |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PANOPTES_USAGE_ENABLED`       | Exactly `true` to enable sharing                                                                                                                          |
| `PANOPTES_POSTHOG_HOST`        | Exactly `https://us.i.posthog.com` without a trailing slash                                                                                               |
| `PANOPTES_POSTHOG_KEY`         | The project's capture token starting with `phc_`. Personal API keys are refused.                                                                          |
| `PANOPTES_POSTHOG_FINGERPRINT` | Lowercase SHA-256 hex digest of the approved project's token, with no newline in the input. Supply this independently so a changed token fails the check. |
| `PANOPTES_USAGE_SECRET`        | 32 random bytes encoded as 64 lowercase hex characters, held by the server                                                                                |

For Compose, [recreate the API and worker containers](operations-runbook.md#change-usage-sharing) so they read the new environment. A plain restart keeps the old values. For native processes, restart each one with the updated environment. If the switch is off or any setting fails validation, the process continues with reporting off and writes a fixed notice without the values. After rotation, update the independent fingerprint if the token changed. Changing the secret or token changes the aliases. **Usage sharing** shows whether the browser is permitted to send events. It cannot confirm receipt by PostHog.

To stop all sharing, set `PANOPTES_USAGE_ENABLED` to `false` or unset it on **every** API and worker instance. [Recreate both services in Compose](operations-runbook.md#change-usage-sharing) or restart native processes with the new settings. Confirm the effective state in **Usage sharing** and check the worker startup notice. Shutdown drops unfinished groups and cancels outstanding sends. Nothing is saved for a later attempt. Operators manage retention and deletion for previously received data in the destination project.

## Delivery limits and verification

The [API](../apps/api/src/usage.ts) accepts at most 1 KiB per browser signal and 30 signals per visitor per rolling minute per API process. The [server transport](../packages/analytics/src/posthog.ts) allows eight outstanding requests and up to 240 individual measurements per rolling minute per process across all event types. Browser and worker events start immediately if capacity is available. Otherwise the sender discards them.

The API sends an HTTP measurement immediately when the sender is idle. When deliveries overlap, the API groups only the service fields listed above for `security_http_request`. It sets a 25 ms timer on the first waiting measurement and sends the group sooner if it reaches 32 entries. This keeps a burst of requests from using a separate connection for every measurement. The group stays in memory. It carries no browser identifiers or case data.

Each network request has a 1.5-second deadline. When a group goes out, only the events that fit the remaining minute budget can leave. HTTP measurements leave the last of the eight requests available for an immediate browser event. If seven or more requests are busy when the group is ready, the sender drops it. All events share the same minute budget. A failed request can lose the entire group. The sender never retries or follows redirects. API responses and worker results do not wait for the collector.

Compare the same time window in both systems. The local API log also covers routes such as sign-in that the sender excludes. In **HTTP responses**, include `cancelled` alongside the four status classes. Use the desk's own records for audit and incident decisions.

Contributors and agents should verify changes with synthetic fixtures and an injected receiver. Keep the default transport disabled during tests. Review new fields and collection purposes before changing the policy version. Update this guide, the [handbook](README.md) and the [agent guide](agents.md) together.
