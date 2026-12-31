# Operations reports

## Read the rundown

The desk opens on **Rundown**: one ranked list of open findings, open cases and alerts that are new or under investigation. Row 1 is what to do next. It carries the **Next** mark and an orange bar.

The list has three segments.

| Segment       | What it holds                                                                        |
| ------------- | ------------------------------------------------------------------------------------ |
| **Act now**   | Critical severity, anything past its deadline and alerts that nobody has triaged yet |
| **This week** | High severity and deadlines within seven days                                        |
| **Watching**  | Everything else that is still open                                                   |

The order is fixed: segment, overdue items first, severity from critical to info, earliest deadline with undated work last, oldest opening time, kind, then ID. Two people who load the list at the same moment see the same order. Under each title, one line says why the item is there, such as **Overdue by 3 days. Critical severity. No owner.** The line uses the record's own deadline, severity, state and owner.

An alert that an open case holds appears once, as the case. A fixed, accepted or suppressed finding and a closed case or alert never appear. The list loads 50 items at a time. **Show more** continues in rank order from the same moment, so items keep their segment while you page.

Select a row to read its details. Use the Up and Down arrow keys to move between rows and Enter or Space to open the details. From 1280 px the details stay beside the list. On a narrower screen they open as a sheet. **Escape** or **Close details** returns focus to the row. The details link to the finding, the case or **Alerts**, where you triage, comment and close. Back returns to the rundown with the same row selected.

**Assign to me** claims an unassigned finding or case for your account, as **Claim** does in [My work](workflow.md). The list then loads again. If the owner changed first, the desk says so and offers **Refresh owner**. Alerts have no owner.

Tick findings in the list to review several at once: assign them, clear their owner, or set a status with a reason. The desk saves them one at a time. If a request fails part way, the message says how many findings were saved. The list then loads again from its first page, and the findings that were not saved stay selected with your reason kept. If some of them are on a later page, the desk says how many. Choose **Show more** to see them. When a reply is lost, the desk reads that finding before it counts it as unsaved, so a decision that landed is not sent again. If that read fails too, the message says that one finding could not be confirmed. Choose **Apply** again with the same action and reason: the desk reads the finding before it sends anything.

When the queue deadline and the framework SLA differ, the deadline column names the clock that applies first, such as **SLA 72h governs**, and shows the other date below it.

The strip under the list counts open items, items in **Act now**, overdue items, workspaces that have reported and current feeds. It also gives the UTC time of the list. A token with `read` gets the same list from `rundown.list`. Its `path` field lists linked attack-path hops when an item participates in an open chain (or is empty when no chain connects to it).

## Read Trends

Open **Trends** beside **Rundown** for queue counts, work by severity, daily finding activity and coverage.

The desk always opens in dark mode. Choose **Table density** in the top bar for compact or comfortable rows. This choice stays in the browser. Touch targets retain their size.

Use **Open work**, **Overdue**, **Assigned to me** or **Unassigned** to open that queue. The urgent count includes open high and critical items. The colored strip in **Work by severity** divides the same work by severity. Choose a level to see the corresponding cases and findings.

In **Needs attention**, follow a subject to review its record. On narrow screens, the deadline sits below the subject. Back returns you to **Trends** with the same activity period.

### Inspect a day

**Finding activity** compares openings and closures over 7, 14 or 30 days in UTC. While another period loads, the caption identifies both the displayed period and the one you requested. The solid orange line and circles show openings. The dashed blue-gray line and squares show closures. A square inside a circle marks equal counts. Read the values at the dates. The straight lines connect day totals. Each thin vertical guide stops at the number opened that day. The chart has no hourly data. Hover, tap or slide across the chart to inspect a day. Touch selections stay visible after you lift your finger. With the chart focused, use the arrow keys, Home or End. Press Escape to return to the latest day. **View daily totals** opens the same counts in a table. Closures include accepted risks, false positives and findings retired with a repository or pull request. Retired findings never count as code fixes.

Each time you load **Rundown**, **Trends** or **Reports**, the totals, activity and examples on that page come from one snapshot of committed records. If someone imports a report or closes a finding while the page loads, refresh to see the change. The pages load independently.

## Compare periods

Open **Reports** to compare the last 7, 30, 90, 180 or 365 days with the preceding period of the same length. Pick a period, then select **Refresh** when you need a new snapshot. You can open a finding and use Back to return to the same period. The browser remembers that selection on reload.

**Print** and **Download Markdown** use the loaded report. The browser shows local times, and the Markdown file uses UTC. Treat both outputs as internal records. They can include finding titles, acceptance reasons, workspace and branch names, and custom rule keys. Review them before sharing. Markdown escapes punctuation in outside text and shortens long titles and reasons. The report excludes raw activity, provider settings, operator identifiers and handoff targets.

Both report operations require the `read` scope.

| Operation         | Input                                        | Result                                                                  |
| ----------------- | -------------------------------------------- | ----------------------------------------------------------------------- |
| `reports.posture` | `{}` or an integer `days` from 1 through 366 | Structured report and a Markdown export. Defaults to 30 days.           |
| `retention.get`   | `{}`                                         | Current event cutoff, address policy and the latest cleanup checkpoint. |

## Interpret the counts

- **Finding changes** counts openings, reopenings, fixes, accepted risks, false positives and retired repository findings at the time each occurred. Retired findings are tracked separately and never count as code fixes. A finding can contribute more than one change. Weekly rows group changes by severity and source starting Monday UTC. The first and last weeks can be partial.
- **Time to fix** measures each recorded fix from the initial observation. The on-time percentage uses only fixes with a known deadline. Changing the policy later leaves past deadlines intact. Where older findings predate tracking, the report identifies reconstructed openings and dated resolutions. Earlier reopenings and unknown deadlines remain unmeasured.
- **Open work** reflects current findings and cases across every period. The risk and overdue lists show up to eight findings each. The decisions list gives up to eight recent acceptances, including the reason recorded at the time. Titles reflect the current finding.
- **Cases and operator handoffs** counts case openings and recorded closure dates in the period. Handoff counts reflect outcomes operators recorded in the desk. Proposals and approvals alone are excluded. See [Manual incident response](responses.md).
- **Detections** counts alerts created in the period alongside current settings, available inputs and replay results. An empty input feed can explain a zero alert count.

## Read coverage and evidence

Inventory lists active asset types. The latest 20 CI receipts show which repositories, workspaces and branches reported, including skipped or duplicate items. A receipt with skipped records is partial. Unreported workspaces remain outside the evidence.

Application coverage groups recognized application events from the last 24 hours by action. An action is current when observed in the last 15 minutes. Managed feeds are grouped separately by provider and state. Their times reflect the oldest collection in each group. A current feed needs a recent successful read and recent collection boundary. A current feed can still lack information required for a specific rule, such as an account ID. A disabled, delayed or failed feed leaves a gap. Missing inputs and disabled rules cannot demonstrate control effectiveness.

The [control map](../rules/frameworks/nist.json) selects identifiers from the [NIST Cybersecurity Framework 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) and [NIST SP 800-53 Rev. 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf). Focus descriptions and evidence mappings are local interpretations. A finding can support multiple rows. Avoid adding the counts across controls or frameworks.

- **No check here** means the desk supplies no mapped check for that control.
- **N/A** means the supporting records have no applicable finding count.
- **0** means no open findings in the mapped source families. Check coverage before drawing conclusions.

**Framework readiness** uses the same scorecard as [Control evidence](controls.md) and its exports. **Unverified** includes controls with a warning and controls that have not run. **Verified %** leaves out both. The note names each framework with warnings and says when the access-review scope is empty.

Use the results as supporting evidence only. Neither operations reports nor [control coverage scorecards](controls.md) establish compliance or constitute an external audit attestation. Note also that work queue deadlines (`workflow_policy`, default 7 days for critical) and framework remediation SLAs (`compliance_sla_rules`, default 72 hours for critical) are separate clocks explained in [Findings and work queues](workflow.md) and [Control evidence](controls.md).

## Retain evidence

The worker removes uncited events older than 13 calendar months. It uses UTC and holds the cutoff fixed across retries for that day. The daily checkpoint records committed removals. A failed batch rolls back its removals, checkpoint and audit entry together. The next cycle resumes unfinished work. If another worker or an evidence writer holds the required lock, cleanup waits for a later cycle.

Alert event IDs, structured case citations and samples linked from a saved query to a case are held even after closure. A number typed in a free-form note does not create a hold. Searches before the retention cutoff can return incomplete results. This cleanup leaves findings, cases, alerts and audit history in place.

Separately, the worker reduces event IP addresses older than 30 days to IPv4 `/24` or IPv6 `/48` networks, including held events. This policy applies to the event address column. Keep sensitive details out of free-form text. If the worker is offline, cleanup and address reduction resume when it starts again.

## Composite risk scoring

`@panoptes/core` provides a deterministic, zero-dependency composite risk scorer (`computeFindingRiskScore`) and canonical cross-branch deduplication (`deduplicateFindings`). Every score is clamped to `0..100` and returns an ordered factor ledger (`factors[]` with `code`, `delta`, and `reason`) so operators and investigation drafts can cite the exact calculation without opaque weights.

| Signal category            | Factor                                          | Score delta                    |
| -------------------------- | ----------------------------------------------- | ------------------------------ |
| Base severity anchor       | `critical` / `high` / `medium` / `low` / `info` | `55` / `38` / `20` / `8` / `2` |
| Threat intelligence        | CISA KEV listed                                 | `+25`                          |
| Threat intelligence        | EPSS 30-day probability (`0..1`)                | `+0..18`                       |
| Threat intelligence        | Public exploit or proof-of-concept known        | `+14`                          |
| Exposure and graph context | Internet-exposed or public entry point          | `+12`                          |
| Exposure and graph context | Attack-path choke point                         | `+12`                          |
| Exposure and graph context | Crown-jewel asset                               | `+10`                          |
| Reachability and scope     | Direct / imported reachable dependency          | `+6`                           |
| Reachability and scope     | Unreachable / unused transitive package         | `-14`                          |
| Reachability and scope     | Static SCA `direct_prod_imported`               | `+10`                          |
| Reachability and scope     | Static SCA `dev_or_test_only` (non-KEV/exploit) | `-15`                          |
| Reachability and scope     | Static SCA `not_imported_in_source` (non-KEV)   | `-8`                           |
| Reachability and scope     | Static SCA `transitive_or_unknown`              | `0`                            |
| Reachability and scope     | Non-shipped dev, test, or fixture path          | `-28`                          |
| Operational urgency        | SLA breached / SLA at risk                      | `+12` / `+6`                   |
| Operational urgency        | Duplicate instances across branches/repos       | `+3..6`                        |

Priority tiers map deterministically from the clamped score:

| Tier           | Score range | Intended response window                |
| -------------- | ----------- | --------------------------------------- |
| `p0_immediate` | `80..100`   | Immediate remediation or containment    |
| `p1_urgent`    | `55..79`    | Urgent triage and near-term remediation |
| `p2_scheduled` | `25..54`    | Planned sprint remediation              |
| `p3_backlog`   | `0..24`     | Backlog tracking or low-impact hygiene  |

`deduplicateFindings` groups findings by canonical correlation key (`rule_id` + normalized relative path + asset/package) while retaining every branch, repository, and source occurrence in deterministic order.

## Export SARIF 2.1.0 and CycloneDX 1.6 VEX

`@panoptes/core` exports standards-compliant machine artifacts for external code scanning, audit evidence, and vulnerability exploitability exchange (VEX):

- **SARIF 2.1.0 (`exportFindingsToSarif`)**: Emits `$schema`, `version: "2.1.0"`, `runs[].tool.driver` with deduplicated `rules[]`, `invocations[]`, relative `locations[].physicalLocation`, deterministic `partialFingerprints.primaryLocationLineHash`, `security-severity`, and allowlisted Panoptes composite risk properties (`panoptesRiskScore`, `panoptesRiskTier`, `panoptesRiskFactors`, `panoptesStatus`). Findings in `false_positive`, `accepted_risk`, or `retired` carry external SARIF suppressions.
- **CycloneDX 1.6 VEX (`exportFindingsToCycloneDxVex`)**: Emits `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, deduplicated `components[]` with PURLs where available, and `vulnerabilities[]` with strict VEX status mapping:

| Panoptes status      | CycloneDX VEX `analysis.state` | Justification / response                               | Notes                                                                              |
| -------------------- | ------------------------------ | ------------------------------------------------------ | ---------------------------------------------------------------------------------- |
| `open`               | `in_triage` or `exploitable`   | None                                                   | Escalates to `exploitable` when KEV, public exploit, or confirmation is set.       |
| `triaged`            | `exploitable` or `in_triage`   | None                                                   | Defaults to `exploitable` unless explicitly marked unconfirmed.                    |
| `awaiting_promotion` | `in_triage` or `exploitable`   | `response: ["update"]`                                 | Fix exists in a lower branch; production remains affected until promoted.          |
| `fixed`              | `resolved`                     | `response: ["update"]`                                 | Verified remediation; component version marked `unaffected`.                       |
| `false_positive`     | `false_positive`               | `analysis.detail`                                      | Preserves sanitized triage explanation.                                            |
| `accepted_risk`      | `not_affected`                 | `protected_at_perimeter`, `response: ["will_not_fix"]` | Explicitly distinguished from fixes and retired assets in `detail` and properties. |
| `retired`            | `not_affected`                 | `code_not_reachable`                                   | Decommissioned asset closure; never reported as a `resolved` code fix.             |

Both exporters sanitize all free-text fields before serialization (`sanitizeExportText`), redacting PEM private keys, prefixed API/cloud tokens, JWTs, HTTP `Authorization`/`Cookie` headers, URL credentials, query-string secrets, and inline credential assignments. Raw finding `evidence` blobs are never copied blindly into exported properties.

## Publish a static public Trust Center

To share an allowlisted, zero-tracking security posture page (`trust-center.html` and `trust-summary.json`) with external customers without exposing raw findings, internal hosts, or private repositories, follow [Static Customer Security and Trust Center](trust-center.md).
