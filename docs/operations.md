# Operation reference

Find the scope and tool name for each of the 394 operations in this checkout. Check `GET /api/v1/capabilities` or MCP `tools/list` to see which ones your account or token can discover.

See [API access and permissions](api.md) for authentication and requests, [the agent guide](agents.md) for tool use and [the JSON reference](operations.json) for descriptions and schemas.

## How to read the tables

An account gets its scopes through its role. A service token has its own scopes. The table shows who passes the initial scope check. Some operations also require an approval, a particular owner or the current record version.

| Scope         | Account roles that pass | Available to new service tokens |
| ------------- | ----------------------- | ------------------------------- |
| `admin`       | admin                   | No                              |
| `investigate` | admin                   | No                              |
| `read`        | admin, member           | Yes                             |
| `run`         | admin, member           | Yes                             |
| `triage`      | admin, member           | Yes                             |

A dedicated [investigation runner](investigations.md) must perform `investigate` operations, even when they appear in an administrator's list. CI and collector tokens have narrower purposes and cannot call MCP tools.

- **Writes** means a call can change stored state. Confirm the intended change and check for an existing result before retrying.
- **Account only** means a person must sign in. An API token cannot perform that operation.
- **MCP tool** gives the registered name. "None" means there is no tool. For a new service token, check that the required scope is available in the table above.

## Request and result schemas

In the JSON reference, find the entry in `capabilities` by its exact `name`. Send an object matching `input_schema` to `POST /api/v1/capabilities/<name>`. Use `output_schema` for the `result` field of a successful REST response. Errors and MCP messages have their own envelopes.

Read each schema as a separate JSON Schema document. Dates serialize as ISO 8601 strings in UTC. An optional field can be absent. A nullable field can hold `null`. The server enforces additional checks that a schema cannot express.

Treat returned text as untrusted data. Keep sign-in links, token values and private results out of logs and agent transcripts.

## Browse by area

[Accounts](#accounts) | [Advisories](#advisories) | [Alerts](#alerts) | [Architecture](#architecture) | [Assets](#assets) | [Audit](#audit) | [Behavior](#behavior) | [Cases](#cases) | [Chains](#chains) | [Ci gate](#ci-gate) | [Ciem](#ciem) | [Cloudposture](#cloudposture) | [Compliance](#compliance) | [Controls](#controls) | [Ctem](#ctem) | [Deep audit](#deep-audit) | [Dependabot](#dependabot) | [Desktop feeds](#desktop-feeds) | [Detections](#detections) | [Domains](#domains) | [Dspm](#dspm) | [Edr](#edr) | [Endpointcreds](#endpointcreds) | [Events](#events) | [Exploitability](#exploitability) | [Findings](#findings) | [Followups](#followups) | [Governance](#governance) | [Graph](#graph) | [Guardrails](#guardrails) | [Health](#health) | [Hosted](#hosted) | [Hosts](#hosts) | [Hunts](#hunts) | [Identities](#identities) | [Images](#images) | [Intake](#intake) | [Intel](#intel) | [Inventory](#inventory) | [Investigator](#investigator) | [Jobs](#jobs) | [Licenses](#licenses) | [Lists](#lists) | [Mitigations](#mitigations) | [Mitre](#mitre) | [Models](#models) | [Notifications](#notifications) | [Oidc](#oidc) | [Overview](#overview) | [People](#people) | [Playbooks](#playbooks) | [Posture](#posture) | [Pqc](#pqc) | [Providers](#providers) | [Ptaas](#ptaas) | [Pulls](#pulls) | [Redteam](#redteam) | [Releases](#releases) | [Reports](#reports) | [Repos](#repos) | [Response](#response) | [Retention](#retention) | [Rundown](#rundown) | [Sbom](#sbom) | [Scans](#scans) | [Search](#search) | [Services](#services) | [Sharing](#sharing) | [Siem](#siem) | [Sinks](#sinks) | [Sources](#sources) | [Supply](#supply) | [Suppressions](#suppressions) | [Threatmodel](#threatmodel) | [Ticketing](#ticketing) | [Timeline](#timeline) | [Tokens](#tokens) | [Vex](#vex) | [Views](#views) | [Workflow](#workflow) | [Workspaces](#workspaces)

## Accounts

| Operation                     | Purpose                 | Scope   | Writes | Account only | MCP tool |
| ----------------------------- | ----------------------- | ------- | ------ | ------------ | -------- |
| `accounts.create`             | Create an account       | `admin` | Yes    | Yes          | None     |
| `accounts.create_signin_link` | Create a sign-in link   | `admin` | Yes    | Yes          | None     |
| `accounts.reset_credentials`  | Reset local credentials | `admin` | Yes    | Yes          | None     |

## Advisories

| Operation                    | Purpose                                         | Scope    | Writes | Account only | MCP tool                  |
| ---------------------------- | ----------------------------------------------- | -------- | ------ | ------------ | ------------------------- |
| `advisories.settings_get`    | Read the advisory draft settings                | `triage` | No     | No           | None                      |
| `advisories.settings_set`    | Change the advisory draft settings              | `admin`  | Yes    | Yes          | None                      |
| `advisories.tracker_approve` | Approve the wording of a vulnerability advisory | `admin`  | Yes    | Yes          | None                      |
| `advisories.tracker_draft`   | Draft a private vulnerability advisory          | `triage` | Yes    | No           | None                      |
| `advisories.tracker_list`    | List vulnerability advisory drafts              | `read`   | No     | No           | `advisories_tracker_list` |

## Alerts

| Operation       | Purpose       | Scope  | Writes | Account only | MCP tool        |
| --------------- | ------------- | ------ | ------ | ------------ | --------------- |
| `alerts.search` | Search alerts | `read` | No     | No           | `alerts_search` |

## Architecture

| Operation                      | Purpose                             | Scope  | Writes | Account only | MCP tool                       |
| ------------------------------ | ----------------------------------- | ------ | ------ | ------------ | ------------------------------ |
| `architecture.changelog`       | Get architecture security changelog | `read` | No     | No           | `architecture_changelog`       |
| `architecture.snapshot_latest` | Get latest architecture snapshot    | `read` | No     | No           | `architecture_snapshot_latest` |

## Assets

| Operation       | Purpose              | Scope  | Writes | Account only | MCP tool        |
| --------------- | -------------------- | ------ | ------ | ------------ | --------------- |
| `assets.list`   | List declared assets | `read` | No     | No           | `assets_list`   |
| `assets.upsert` | Declare an asset     | `run`  | Yes    | No           | `assets_upsert` |

## Audit

| Operation      | Purpose              | Scope   | Writes | Account only | MCP tool       |
| -------------- | -------------------- | ------- | ------ | ------------ | -------------- |
| `audit.search` | Search the audit log | `admin` | No     | No           | `audit_search` |

## Behavior

| Operation                  | Purpose                              | Scope    | Writes | Account only | MCP tool                  |
| -------------------------- | ------------------------------------ | -------- | ------ | ------------ | ------------------------- |
| `behavior.analyze`         | Run behavioral intelligence analysis | `run`    | Yes    | No           | None                      |
| `behavior.campaigns_list`  | List behavioral campaigns            | `read`   | No     | No           | `behavior_campaigns_list` |
| `behavior.insight_get`     | Get a behavioral insight             | `read`   | No     | No           | `behavior_insight_get`    |
| `behavior.insight_promote` | Promote behavioral insight to case   | `triage` | Yes    | No           | None                      |
| `behavior.insight_review`  | Review a behavioral insight          | `triage` | Yes    | No           | None                      |
| `behavior.insights_list`   | List behavioral insights             | `read`   | No     | No           | `behavior_insights_list`  |
| `behavior.model_info`      | Inspect behavioral ML model metadata | `read`   | No     | No           | `behavior_model_info`     |
| `behavior.profile_get`     | Get a subject behavioral profile     | `read`   | No     | No           | `behavior_profile_get`    |
| `behavior.profiles_list`   | List behavioral subject profiles     | `read`   | No     | No           | `behavior_profiles_list`  |

## Cases

| Operation                         | Purpose                                                 | Scope    | Writes | Account only | MCP tool                     |
| --------------------------------- | ------------------------------------------------------- | -------- | ------ | ------------ | ---------------------------- |
| `cases.add_note`                  | Add a note to a case                                    | `triage` | Yes    | No           | `cases_add_note`             |
| `cases.asset_hold_place`          | Place a forensic maintenance hold on a cloud resource   | `triage` | Yes    | Yes          | None                         |
| `cases.asset_hold_release`        | Release a forensic maintenance hold on a cloud resource | `triage` | Yes    | Yes          | None                         |
| `cases.asset_holds_list`          | List forensic maintenance holds on cloud resources      | `read`   | No     | No           | `cases_asset_holds_list`     |
| `cases.containment_plan_get`      | Read ordered credential containment plan for a case     | `read`   | No     | No           | `cases_containment_plan_get` |
| `cases.containment_step_complete` | Complete or skip an ordered containment step            | `triage` | Yes    | Yes          | None                         |
| `cases.containment_step_upsert`   | Add or update an ordered credential containment step    | `triage` | Yes    | Yes          | None                         |
| `cases.get`                       | Get a case                                              | `read`   | No     | No           | `cases_get`                  |
| `cases.preservation_list`         | List forensic evidence preservation deadlines           | `read`   | No     | No           | `cases_preservation_list`    |
| `cases.preservation_upsert`       | Track or update a forensic evidence preservation item   | `triage` | Yes    | No           | None                         |
| `cases.search`                    | Search cases                                            | `read`   | No     | No           | `cases_search`               |
| `cases.update`                    | Update a case                                           | `triage` | Yes    | No           | `cases_update`               |

## Chains

| Operation       | Purpose                            | Scope    | Writes | Account only | MCP tool      |
| --------------- | ---------------------------------- | -------- | ------ | ------------ | ------------- |
| `chains.get`    | Read a chain                       | `read`   | No     | No           | `chains_get`  |
| `chains.list`   | List attack paths and combinations | `read`   | No     | No           | `chains_list` |
| `chains.triage` | Triage a chain                     | `triage` | Yes    | Yes          | None          |

## Ci gate

| Operation               | Purpose                                       | Scope   | Writes | Account only | MCP tool                |
| ----------------------- | --------------------------------------------- | ------- | ------ | ------------ | ----------------------- |
| `ci_gate.audit_request` | Request budgeted CI PR security audit         | `run`   | Yes    | No           | `ci_gate_audit_request` |
| `ci_gate.audit_status`  | Get CI PR security audit status               | `run`   | No     | No           | `ci_gate_audit_status`  |
| `ci_gate.policy_get`    | Get effective CI gate policy for a repository | `run`   | No     | No           | `ci_gate_policy_get`    |
| `ci_gate.policy_list`   | List CI gate policies                         | `read`  | No     | No           | `ci_gate_policy_list`   |
| `ci_gate.policy_set`    | Configure CI gate policy                      | `admin` | Yes    | Yes          | None                    |

## Ciem

| Operation      | Purpose                  | Scope  | Writes | Account only | MCP tool       |
| -------------- | ------------------------ | ------ | ------ | ------------ | -------------- |
| `ciem.list`    | List CIEM access entries | `read` | No     | No           | `ciem_list`    |
| `ciem.summary` | Summarize CIEM exposure  | `read` | No     | No           | `ciem_summary` |

## Cloudposture

| Operation                     | Purpose                                              | Scope   | Writes | Account only | MCP tool                      |
| ----------------------------- | ---------------------------------------------------- | ------- | ------ | ------------ | ----------------------------- |
| `cloudposture.account_upsert` | Register or update a cloud posture account           | `admin` | Yes    | Yes          | None                          |
| `cloudposture.accounts_list`  | List cloud, Kubernetes, and host posture accounts    | `read`  | No     | No           | `cloudposture_accounts_list`  |
| `cloudposture.checks_list`    | List posture check results                           | `read`  | No     | No           | `cloudposture_checks_list`    |
| `cloudposture.resources_list` | List cloud, Kubernetes, and host resources           | `read`  | No     | No           | `cloudposture_resources_list` |
| `cloudposture.scan_run`       | Queue a cloud, Kubernetes, or host CIS posture scan  | `admin` | Yes    | Yes          | None                          |
| `cloudposture.summary_get`    | Read cloud, Kubernetes, and host CIS posture summary | `read`  | No     | No           | `cloudposture_summary_get`    |

## Compliance

| Operation                    | Purpose                                    | Scope   | Writes | Account only | MCP tool                     |
| ---------------------------- | ------------------------------------------ | ------- | ------ | ------------ | ---------------------------- |
| `compliance.evidence_export` | Export SHA-256 compliance evidence summary | `run`   | Yes    | No           | `compliance_evidence_export` |
| `compliance.evidence_list`   | List compliance evidence export receipts   | `read`  | No     | No           | `compliance_evidence_list`   |
| `compliance.frameworks_list` | List compliance framework catalogs         | `read`  | No     | No           | `compliance_frameworks_list` |
| `compliance.scorecard_get`   | Evaluate compliance framework scorecard    | `read`  | No     | No           | `compliance_scorecard_get`   |
| `compliance.sla_list`        | List compliance remediation SLA rules      | `read`  | No     | No           | `compliance_sla_list`        |
| `compliance.sla_set`         | Set compliance remediation SLA rule        | `admin` | Yes    | Yes          | None                         |

## Controls

| Operation                     | Purpose                                 | Scope   | Writes | Account only | MCP tool                      |
| ----------------------------- | --------------------------------------- | ------- | ------ | ------------ | ----------------------------- |
| `controls.drills_list`        | List compliance drill records           | `read`  | No     | No           | `controls_drills_list`        |
| `controls.drills_record`      | Record an operational control drill     | `admin` | Yes    | Yes          | None                          |
| `controls.framework_coverage` | Summarize compliance framework coverage | `read`  | No     | No           | `controls_framework_coverage` |
| `controls.history`            | Read control history                    | `read`  | No     | Yes          | None                          |
| `controls.mapping_set`        | Set a compliance rule mapping           | `admin` | Yes    | Yes          | None                          |
| `controls.owners`             | Find control owners                     | `admin` | No     | Yes          | None                          |
| `controls.packet`             | Download a control evidence packet      | `read`  | No     | Yes          | None                          |
| `controls.register`           | Read the control register               | `read`  | No     | Yes          | None                          |
| `controls.update`             | Record a control change                 | `admin` | Yes    | Yes          | None                          |

## Ctem

| Operation                   | Purpose                                 | Scope   | Writes | Account only | MCP tool                    |
| --------------------------- | --------------------------------------- | ------- | ------ | ------------ | --------------------------- |
| `ctem.crown_jewels_summary` | Summarize CTEM crown-jewel exposure     | `read`  | No     | No           | `ctem_crown_jewels_summary` |
| `ctem.priorities_list`      | List CTEM prioritized findings          | `read`  | No     | No           | `ctem_priorities_list`      |
| `ctem.recompute`            | Recompute CTEM blast-radius risk scores | `admin` | Yes    | No           | `ctem_recompute`            |

## Deep audit

| Operation             | Purpose                      | Scope   | Writes | Account only | MCP tool              |
| --------------------- | ---------------------------- | ------- | ------ | ------------ | --------------------- |
| `deep_audit.findings` | List deep audit findings     | `read`  | No     | No           | `deep_audit_findings` |
| `deep_audit.launch`   | Launch a budgeted deep audit | `admin` | Yes    | Yes          | None                  |
| `deep_audit.plan`     | Preview a deep audit plan    | `read`  | No     | No           | `deep_audit_plan`     |
| `deep_audit.runs`     | List deep audit runs         | `read`  | No     | No           | `deep_audit_runs`     |

## Dependabot

| Operation         | Purpose                      | Scope  | Writes | Account only | MCP tool          |
| ----------------- | ---------------------------- | ------ | ------ | ------------ | ----------------- |
| `dependabot.list` | List saved Dependabot alerts | `read` | No     | No           | `dependabot_list` |

## Desktop feeds

| Operation               | Purpose                                      | Scope   | Writes | Account only | MCP tool                |
| ----------------------- | -------------------------------------------- | ------- | ------ | ------------ | ----------------------- |
| `desktop_feeds.check`   | Queue a desktop release feed integrity check | `admin` | Yes    | Yes          | None                    |
| `desktop_feeds.history` | Read desktop release feed check history      | `read`  | No     | No           | `desktop_feeds_history` |
| `desktop_feeds.list`    | List desktop release feeds                   | `read`  | No     | No           | `desktop_feeds_list`    |

## Detections

| Operation                | Purpose                           | Scope   | Writes | Account only | MCP tool                 |
| ------------------------ | --------------------------------- | ------- | ------ | ------------ | ------------------------ |
| `detections.get`         | Inspect an application rule       | `read`  | No     | No           | `detections_get`         |
| `detections.list`        | List application rules            | `read`  | No     | No           | `detections_list`        |
| `detections.replay`      | Record example outcomes           | `run`   | Yes    | No           | `detections_replay`      |
| `detections.run`         | Recheck a stored time range       | `run`   | Yes    | No           | `detections_run`         |
| `detections.save`        | Save a versioned application rule | `admin` | Yes    | No           | `detections_save`        |
| `detections.set_enabled` | Change rule activation            | `admin` | Yes    | No           | `detections_set_enabled` |
| `detections.test`        | Check sample activity             | `read`  | No     | No           | `detections_test`        |
| `detections.validate`    | Validate an application rule      | `read`  | No     | No           | `detections_validate`    |

## Domains

| Operation        | Purpose         | Scope   | Writes | Account only | MCP tool       |
| ---------------- | --------------- | ------- | ------ | ------------ | -------------- |
| `domains.add`    | Add a domain    | `admin` | Yes    | Yes          | None           |
| `domains.list`   | List domains    | `read`  | No     | No           | `domains_list` |
| `domains.remove` | Remove a domain | `admin` | Yes    | Yes          | None           |

## Dspm

| Operation       | Purpose                        | Scope   | Writes | Account only | MCP tool    |
| --------------- | ------------------------------ | ------- | ------ | ------------ | ----------- |
| `dspm.classify` | Classify a data resource       | `admin` | Yes    | Yes          | None        |
| `dspm.list`     | List DSPM data classifications | `read`  | No     | No           | `dspm_list` |

## Edr

| Operation              | Purpose                                         | Scope    | Writes | Account only | MCP tool              |
| ---------------------- | ----------------------------------------------- | -------- | ------ | ------------ | --------------------- |
| `edr.detection_update` | Update eBPF EDR runtime detection triage status | `triage` | Yes    | No           | None                  |
| `edr.detections_list`  | List eBPF kernel EDR runtime detections         | `read`   | No     | No           | `edr_detections_list` |
| `edr.events_search`    | Search partition-pruned eBPF kernel telemetry   | `read`   | No     | No           | `edr_events_search`   |
| `edr.heartbeat`        | Record eBPF EDR sensor heartbeat                | `run`    | Yes    | No           | None                  |
| `edr.ingest`           | Ingest eBPF kernel EDR telemetry batch          | `run`    | Yes    | No           | None                  |
| `edr.sensors_list`     | List registered eBPF EDR sensors                | `read`   | No     | No           | `edr_sensors_list`    |

## Endpointcreds

| Operation                      | Purpose                                                  | Scope   | Writes | Account only | MCP tool                       |
| ------------------------------ | -------------------------------------------------------- | ------- | ------ | ------------ | ------------------------------ |
| `endpointcreds.case_close`     | Manually close an endpoint credential-file case          | `admin` | Yes    | Yes          | None                           |
| `endpointcreds.cases_list`     | List endpoint plaintext credential-file cases            | `read`  | No     | No           | `endpointcreds_cases_list`     |
| `endpointcreds.events_ingest`  | Ingest endpoint plaintext credential-file events         | `run`   | Yes    | No           | None                           |
| `endpointcreds.policy_list`    | List endpoint plaintext credential-file policies         | `read`  | No     | No           | `endpointcreds_policy_list`    |
| `endpointcreds.policy_upsert`  | Configure an endpoint credential-file hygiene policy     | `admin` | Yes    | Yes          | None                           |
| `endpointcreds.weekly_summary` | Summarize weekly endpoint credential-file hygiene trends | `read`  | No     | No           | `endpointcreds_weekly_summary` |

## Events

| Operation       | Purpose                   | Scope  | Writes | Account only | MCP tool        |
| --------------- | ------------------------- | ------ | ------ | ------------ | --------------- |
| `events.hunt`   | Hunt over activity events | `read` | No     | No           | `events_hunt`   |
| `events.ingest` | Ingest activity events    | `run`  | Yes    | No           | `events_ingest` |
| `events.search` | Search activity events    | `read` | No     | No           | `events_search` |
| `events.volume` | Event outcomes over time  | `read` | No     | No           | `events_volume` |

## Exploitability

| Operation                       | Purpose                                               | Scope   | Writes | Account only | MCP tool                       |
| ------------------------------- | ----------------------------------------------------- | ------- | ------ | ------------ | ------------------------------ |
| `exploitability.analyses_list`  | List stored exploitability analyses                   | `read`  | No     | No           | `exploitability_analyses_list` |
| `exploitability.cve_review_run` | Review one vulnerability against the stored inventory | `run`   | Yes    | No           | None                           |
| `exploitability.rating_list`    | List exploitability ratings                           | `read`  | No     | No           | `exploitability_rating_list`   |
| `exploitability.rating_revoke`  | Revoke an exploitability rating                       | `admin` | Yes    | Yes          | None                           |
| `exploitability.rating_upsert`  | Record a reviewed exploitability rating               | `admin` | Yes    | Yes          | None                           |
| `exploitability.review_status`  | Show what the worker still has to review              | `read`  | No     | No           | None                           |

## Findings

| Operation                        | Purpose                                      | Scope    | Writes | Account only | MCP tool                         |
| -------------------------------- | -------------------------------------------- | -------- | ------ | ------------ | -------------------------------- |
| `findings.assign`                | Set finding owner                            | `triage` | Yes    | No           | `findings_assign`                |
| `findings.bulk_triage`           | Bulk triage findings with per-record reasons | `triage` | Yes    | Yes          | None                             |
| `findings.comment`               | Add a finding comment                        | `triage` | Yes    | No           | `findings_comment`               |
| `findings.file`                  | Record a report item                         | `run`    | Yes    | No           | `findings_file`                  |
| `findings.get`                   | Read one finding                             | `read`   | No     | No           | `findings_get`                   |
| `findings.group_action`          | Change one filtered group                    | `triage` | Yes    | No           | `findings_group_action`          |
| `findings.groups`                | Group active report items                    | `read`   | No     | No           | `findings_groups`                |
| `findings.precedents`            | Match triage precedents                      | `read`   | No     | No           | `findings_precedents`            |
| `findings.recheck`               | Recheck one finding                          | `admin`  | Yes    | Yes          | None                             |
| `findings.remediation_brief`     | Draft or read cached remediation brief       | `run`    | Yes    | No           | None                             |
| `findings.remediation_brief_get` | Read cached remediation brief                | `read`   | No     | No           | `findings_remediation_brief_get` |
| `findings.search`                | List reported findings                       | `read`   | No     | No           | `findings_search`                |
| `findings.triage`                | Set finding status                           | `triage` | Yes    | No           | `findings_triage`                |
| `findings.waf_simulate`          | Simulate temporary WAF mitigation rule       | `read`   | No     | No           | `findings_waf_simulate`          |
| `findings.waf_suggest`           | Suggest temporary WAF mitigations            | `read`   | No     | No           | `findings_waf_suggest`           |

## Followups

| Operation          | Purpose                      | Scope    | Writes | Account only | MCP tool         |
| ------------------ | ---------------------------- | -------- | ------ | ------------ | ---------------- |
| `followups.create` | Create remediation follow-up | `triage` | Yes    | No           | None             |
| `followups.list`   | List remediation follow-ups  | `read`   | No     | No           | `followups_list` |
| `followups.update` | Update remediation follow-up | `triage` | Yes    | No           | None             |

## Governance

| Operation              | Purpose                      | Scope   | Writes | Account only | MCP tool               |
| ---------------------- | ---------------------------- | ------- | ------ | ------------ | ---------------------- |
| `governance.attest`    | Record an access decision    | `admin` | Yes    | Yes          | None                   |
| `governance.classify`  | Assign a data class          | `admin` | Yes    | Yes          | None                   |
| `governance.data`      | Review declared data classes | `read`  | No     | No           | `governance_data`      |
| `governance.grants`    | Review internal access       | `read`  | No     | No           | `governance_grants`    |
| `governance.history`   | Read decision history        | `read`  | No     | No           | `governance_history`   |
| `governance.scope_get` | Read access review settings  | `read`  | No     | No           | `governance_scope_get` |
| `governance.scope_set` | Set access review scope      | `admin` | Yes    | Yes          | None                   |

## Graph

| Operation           | Purpose                   | Scope   | Writes | Account only | MCP tool          |
| ------------------- | ------------------------- | ------- | ------ | ------------ | ----------------- |
| `graph.mark_target` | Mark a node as a target   | `admin` | Yes    | Yes          | None              |
| `graph.neighbors`   | Read a node and its edges | `read`  | No     | No           | `graph_neighbors` |
| `graph.search`      | Search the graph          | `read`  | No     | No           | `graph_search`    |

## Guardrails

| Operation                  | Purpose                               | Scope | Writes | Account only | MCP tool                   |
| -------------------------- | ------------------------------------- | ----- | ------ | ------------ | -------------------------- |
| `guardrails.llm_mcp_audit` | Run OWASP LLM and MCP guardrail audit | `run` | Yes    | No           | `guardrails_llm_mcp_audit` |

## Health

| Operation    | Purpose               | Scope  | Writes | Account only | MCP tool     |
| ------------ | --------------------- | ------ | ------ | ------------ | ------------ |
| `health.get` | Check platform health | `read` | No     | No           | `health_get` |

## Hosted

| Operation               | Purpose                      | Scope   | Writes | Account only | MCP tool                |
| ----------------------- | ---------------------------- | ------- | ------ | ------------ | ----------------------- |
| `hosted.baseline_set`   | Set a hosted config baseline | `admin` | Yes    | Yes          | None                    |
| `hosted.baselines_list` | List hosted config baselines | `read`  | No     | No           | `hosted_baselines_list` |

## Hosts

| Operation          | Purpose                       | Scope   | Writes | Account only | MCP tool           |
| ------------------ | ----------------------------- | ------- | ------ | ------------ | ------------------ |
| `hosts.discovered` | List discovered hostnames     | `read`  | No     | No           | `hosts_discovered` |
| `hosts.dismiss`    | Dismiss a discovered hostname | `admin` | Yes    | Yes          | None               |

## Hunts

| Operation         | Purpose                       | Scope    | Writes | Account only | MCP tool          |
| ----------------- | ----------------------------- | -------- | ------ | ------------ | ----------------- |
| `hunts.get`       | Get a retrohunt               | `read`   | No     | No           | `hunts_get`       |
| `hunts.list`      | List retrohunts               | `read`   | No     | No           | `hunts_list`      |
| `hunts.open_case` | Open a case from a hunt match | `triage` | Yes    | No           | `hunts_open_case` |
| `hunts.start`     | Start a retrohunt             | `triage` | Yes    | No           | `hunts_start`     |

## Identities

| Operation           | Purpose                     | Scope  | Writes | Account only | MCP tool            |
| ------------------- | --------------------------- | ------ | ------ | ------------ | ------------------- |
| `identities.get`    | Read an identity            | `read` | No     | No           | `identities_get`    |
| `identities.search` | Find application identities | `read` | No     | No           | `identities_search` |
| `identities.upsert` | Record identity metadata    | `run`  | Yes    | No           | `identities_upsert` |

## Images

| Operation     | Purpose                       | Scope  | Writes | Account only | MCP tool      |
| ------------- | ----------------------------- | ------ | ------ | ------------ | ------------- |
| `images.list` | List scanned container images | `read` | No     | No           | `images_list` |

## Intake

| Operation        | Purpose                 | Scope  | Writes | Account only | MCP tool         |
| ---------------- | ----------------------- | ------ | ------ | ------------ | ---------------- |
| `intake.apply`   | Save report             | `run`  | Yes    | No           | `intake_apply`   |
| `intake.compare` | Compare report receipts | `read` | No     | No           | `intake_compare` |
| `intake.get`     | View report receipt     | `read` | No     | No           | `intake_get`     |
| `intake.history` | Report history          | `read` | No     | No           | `intake_history` |
| `intake.preview` | Preview report          | `run`  | No     | No           | `intake_preview` |

## Intel

| Operation      | Purpose           | Scope  | Writes | Account only | MCP tool       |
| -------------- | ----------------- | ------ | ------ | ------------ | -------------- |
| `intel.get`    | Get an advisory   | `read` | No     | No           | `intel_get`    |
| `intel.search` | Search advisories | `read` | No     | No           | `intel_search` |

## Inventory

| Operation                               | Purpose                                                        | Scope   | Writes | Account only | MCP tool                                |
| --------------------------------------- | -------------------------------------------------------------- | ------- | ------ | ------------ | --------------------------------------- |
| `inventory.classification_rule_preview` | Preview what a classification rule matches                     | `read`  | No     | No           | None                                    |
| `inventory.classification_rule_upsert`  | Create or change a resource classification rule                | `admin` | Yes    | Yes          | None                                    |
| `inventory.classification_rules_list`   | List resource classification rules                             | `read`  | No     | No           | None                                    |
| `inventory.cve_blast_radius`            | Query fleet blast radius for a CVE, package, or OS build       | `read`  | No     | No           | `inventory_cve_blast_radius`            |
| `inventory.fleet_ingest`                | Ingest cloud compute patch and software catalog snapshot       | `run`   | Yes    | No           | None                                    |
| `inventory.fleet_patch_status`          | Summarize cloud compute and binding patch status               | `read`  | No     | No           | `inventory_fleet_patch_status`          |
| `inventory.ingest_access_set`           | Set who may write a cloud account inventory                    | `admin` | Yes    | Yes          | None                                    |
| `inventory.maintenance_window_simulate` | Simulate maintenance window duration against rollout profiles  | `read`  | No     | No           | `inventory_maintenance_window_simulate` |
| `inventory.rescan_list`                 | List rescan requests                                           | `read`  | No     | No           | `inventory_rescan_list`                 |
| `inventory.rescan_request`              | Ask for a rescan of a cloud project                            | `run`   | Yes    | No           | None                                    |
| `inventory.rollout_profile_upsert`      | Upsert service rollout profile for maintenance-window modeling | `admin` | Yes    | Yes          | None                                    |
| `inventory.search`                      | Search the inventory                                           | `read`  | No     | No           | `inventory_search`                      |
| `inventory.settings_get`                | Read fleet inventory settings                                  | `read`  | No     | No           | None                                    |
| `inventory.settings_set`                | Change fleet inventory settings                                | `admin` | Yes    | Yes          | None                                    |

## Investigator

| Operation                | Purpose                         | Scope         | Writes | Account only | MCP tool              |
| ------------------------ | ------------------------------- | ------------- | ------ | ------------ | --------------------- |
| `investigator.configure` | Change personal usage           | `triage`      | Yes    | Yes          | None                  |
| `investigator.finish`    | Submit an investigation draft   | `investigate` | Yes    | No           | None                  |
| `investigator.limits`    | View personal usage             | `read`        | No     | Yes          | None                  |
| `investigator.list`      | View case investigations        | `read`        | No     | No           | `investigator_list`   |
| `investigator.request`   | Request another investigation   | `triage`      | Yes    | Yes          | None                  |
| `investigator.review`    | Review a case brief             | `triage`      | Yes    | Yes          | None                  |
| `investigator.status`    | Read server investigator status | `read`        | No     | No           | `investigator_status` |
| `investigator.sync`      | Read runner limits              | `investigate` | Yes    | No           | None                  |
| `investigator.take`      | Take a private case brief       | `investigate` | Yes    | No           | None                  |

## Jobs

| Operation   | Purpose              | Scope  | Writes | Account only | MCP tool    |
| ----------- | -------------------- | ------ | ------ | ------------ | ----------- |
| `jobs.list` | Read background jobs | `read` | No     | No           | `jobs_list` |

## Licenses

| Operation                | Purpose                                            | Scope   | Writes | Account only | MCP tool                 |
| ------------------------ | -------------------------------------------------- | ------- | ------ | ------------ | ------------------------ |
| `licenses.evaluate_sbom` | Evaluate SBOM or components against license policy | `read`  | No     | No           | `licenses_evaluate_sbom` |
| `licenses.ignore_list`   | List scoped license ignore rules                   | `read`  | No     | No           | `licenses_ignore_list`   |
| `licenses.ignore_revoke` | Revoke a scoped license ignore rule                | `admin` | Yes    | Yes          | None                     |
| `licenses.ignore_upsert` | Create a scoped license ignore rule                | `admin` | Yes    | Yes          | None                     |
| `licenses.policy_list`   | List open-source license policies                  | `read`  | No     | No           | `licenses_policy_list`   |
| `licenses.policy_upsert` | Create or update an open-source license policy     | `admin` | Yes    | Yes          | None                     |

## Lists

| Operation              | Purpose                  | Scope   | Writes | Account only | MCP tool               |
| ---------------------- | ------------------------ | ------- | ------ | ------------ | ---------------------- |
| `lists.add_entries`    | Update reference entries | `admin` | Yes    | No           | `lists_add_entries`    |
| `lists.get`            | Read reference entries   | `read`  | No     | No           | `lists_get`            |
| `lists.list`           | List references          | `read`  | No     | No           | `lists_list`           |
| `lists.remove_entries` | Remove reference entries | `admin` | Yes    | No           | `lists_remove_entries` |
| `lists.save`           | Save a reference list    | `admin` | Yes    | No           | `lists_save`           |

## Mitigations

| Operation                         | Purpose                                  | Scope    | Writes | Account only | MCP tool                          |
| --------------------------------- | ---------------------------------------- | -------- | ------ | ------------ | --------------------------------- |
| `mitigations.consolidate_preview` | Preview consolidated temporary WAF rules | `read`   | No     | No           | `mitigations_consolidate_preview` |
| `mitigations.create`              | Record temporary mitigation              | `triage` | Yes    | No           | None                              |
| `mitigations.list`                | List temporary mitigations               | `read`   | No     | No           | `mitigations_list`                |
| `mitigations.record_check`        | Record a check of a temporary mitigation | `triage` | Yes    | Yes          | None                              |
| `mitigations.telemetry`           | Inspect WAF mitigation telemetry         | `read`   | No     | No           | `mitigations_telemetry`           |
| `mitigations.update_mode`         | Update temporary mitigation mode         | `triage` | Yes    | No           | None                              |

## Mitre

| Operation                | Purpose                                            | Scope  | Writes | Account only | MCP tool                 |
| ------------------------ | -------------------------------------------------- | ------ | ------ | ------------ | ------------------------ |
| `mitre.coverage_get`     | Read MITRE ATT&CK detection coverage matrix        | `read` | No     | No           | `mitre_coverage_get`     |
| `mitre.coverage_refresh` | Refresh and persist MITRE ATT&CK coverage snapshot | `run`  | Yes    | No           | `mitre_coverage_refresh` |

## Models

| Operation                     | Purpose                                  | Scope   | Writes | Account only | MCP tool                |
| ----------------------------- | ---------------------------------------- | ------- | ------ | ------------ | ----------------------- |
| `models.key_clear`            | Remove UI OpenRouter API key             | `admin` | Yes    | Yes          | None                    |
| `models.key_set`              | Save OpenRouter API key                  | `admin` | Yes    | Yes          | None                    |
| `models.provider_key_clear`   | Remove encrypted LLM provider credential | `admin` | Yes    | Yes          | None                    |
| `models.provider_key_set`     | Save encrypted LLM provider credential   | `admin` | Yes    | Yes          | None                    |
| `models.provider_models_list` | Discover models from LiteLLM gateway     | `admin` | No     | Yes          | None                    |
| `models.provider_select`      | Select active LLM provider               | `admin` | Yes    | Yes          | None                    |
| `models.provider_test`        | Verify LLM provider credential readiness | `admin` | Yes    | Yes          | None                    |
| `models.providers_list`       | List configured LLM providers            | `read`  | No     | No           | `models_providers_list` |
| `models.scorecard`            | Model accuracy and cost scorecard        | `read`  | No     | No           | `models_scorecard`      |
| `models.settings_get`         | Read model settings                      | `read`  | No     | No           | `models_settings_get`   |
| `models.settings_set`         | Change model settings                    | `admin` | Yes    | Yes          | None                    |
| `models.status_get`           | Read model provider status               | `read`  | No     | No           | `models_status_get`     |
| `models.usage_list`           | List model calls                         | `read`  | No     | No           | `models_usage_list`     |
| `models.usage_summary`        | Summarize model spend                    | `read`  | No     | No           | `models_usage_summary`  |

## Notifications

| Operation                    | Purpose               | Scope    | Writes | Account only | MCP tool                     |
| ---------------------------- | --------------------- | -------- | ------ | ------------ | ---------------------------- |
| `notifications.count`        | Count unread notices  | `read`   | No     | No           | `notifications_count`        |
| `notifications.list`         | Read inbox            | `read`   | No     | No           | `notifications_list`         |
| `notifications.mark_read`    | Mark inbox items read | `triage` | Yes    | No           | `notifications_mark_read`    |
| `notifications.settings_get` | View team delivery    | `read`   | No     | No           | `notifications_settings_get` |
| `notifications.settings_set` | Set team delivery     | `admin`  | Yes    | Yes          | None                         |
| `notifications.test`         | Queue a Discord test  | `admin`  | Yes    | Yes          | None                         |

## Oidc

| Operation           | Purpose                      | Scope   | Writes | Account only | MCP tool |
| ------------------- | ---------------------------- | ------- | ------ | ------------ | -------- |
| `oidc.config_clear` | Clear OIDC SSO configuration | `admin` | Yes    | Yes          | None     |
| `oidc.config_get`   | Get OIDC SSO configuration   | `admin` | No     | Yes          | None     |
| `oidc.config_save`  | Save OIDC SSO configuration  | `admin` | Yes    | Yes          | None     |

## Overview

| Operation      | Purpose                    | Scope  | Writes | Account only | MCP tool       |
| -------------- | -------------------------- | ------ | ------ | ------------ | -------------- |
| `overview.get` | Review security operations | `read` | No     | No           | `overview_get` |

## People

| Operation       | Purpose            | Scope   | Writes | Account only | MCP tool |
| --------------- | ------------------ | ------- | ------ | ------------ | -------- |
| `people.list`   | Manage team access | `admin` | No     | Yes          | None     |
| `people.update` | Change team access | `admin` | Yes    | Yes          | None     |

## Playbooks

| Operation               | Purpose                        | Scope    | Writes | Account only | MCP tool                |
| ----------------------- | ------------------------------ | -------- | ------ | ------------ | ----------------------- |
| `playbooks.list`        | Read incident checklists       | `read`   | No     | No           | `playbooks_list`        |
| `playbooks.run`         | Start an incident checklist    | `triage` | Yes    | No           | `playbooks_run`         |
| `playbooks.runs`        | Read incident review history   | `read`   | No     | No           | `playbooks_runs`        |
| `playbooks.task_add`    | Add a case task                | `triage` | Yes    | No           | `playbooks_task_add`    |
| `playbooks.task_update` | Complete or reopen a case task | `triage` | Yes    | No           | `playbooks_task_update` |

## Posture

| Operation            | Purpose                                     | Scope  | Writes | Account only | MCP tool             |
| -------------------- | ------------------------------------------- | ------ | ------ | ------------ | -------------------- |
| `posture.ai`         | Read the AI posture                         | `read` | No     | No           | `posture_ai`         |
| `posture.checks`     | List repository posture checks              | `read` | No     | No           | `posture_checks`     |
| `posture.fix_impact` | Rank highest-impact remediation chokepoints | `read` | No     | No           | `posture_fix_impact` |

## Pqc

| Operation             | Purpose                                      | Scope   | Writes | Account only | MCP tool              |
| --------------------- | -------------------------------------------- | ------- | ------ | ------------ | --------------------- |
| `pqc.inventory_list`  | List PQC cryptographic inventory assets      | `read`  | No     | No           | `pqc_inventory_list`  |
| `pqc.scan_run`        | Queue a PQC crypto-agility scan or TLS probe | `admin` | Yes    | Yes          | None                  |
| `pqc.summary_get`     | Read PQC crypto-agility readiness summary    | `read`  | No     | No           | `pqc_summary_get`     |
| `pqc.tls_probes_list` | List live PQC TLS 1.3 probe results          | `read`  | No     | No           | `pqc_tls_probes_list` |

## Providers

| Operation           | Purpose                          | Scope  | Writes | Account only | MCP tool            |
| ------------------- | -------------------------------- | ------ | ------ | ------------ | ------------------- |
| `providers.history` | Read provider collection changes | `read` | No     | No           | `providers_history` |
| `providers.list`    | List provider coverage           | `read` | No     | No           | `providers_list`    |

## Ptaas

| Operation                  | Purpose                                                     | Scope    | Writes | Account only | MCP tool                   |
| -------------------------- | ----------------------------------------------------------- | -------- | ------ | ------------ | -------------------------- |
| `ptaas.attestation_export` | Export executive pentest attestation and remediation report | `read`   | No     | No           | `ptaas_attestation_export` |
| `ptaas.engagement_create`  | Create a pentest or security audit engagement               | `triage` | Yes    | No           | `ptaas_engagement_create`  |
| `ptaas.engagement_get`     | Get pentest engagement details, findings, and retests       | `read`   | No     | No           | `ptaas_engagement_get`     |
| `ptaas.engagement_update`  | Update a pentest engagement                                 | `triage` | Yes    | No           | `ptaas_engagement_update`  |
| `ptaas.engagements_list`   | List pentest and audit engagements                          | `read`   | No     | No           | `ptaas_engagements_list`   |
| `ptaas.report_import`      | Import multi-format pentest report into an engagement       | `run`    | Yes    | No           | `ptaas_report_import`      |
| `ptaas.retest_record`      | Record proof-of-fix retest verification result              | `triage` | Yes    | No           | `ptaas_retest_record`      |
| `ptaas.retest_request`     | Request a safe proof-of-fix retest                          | `triage` | Yes    | No           | `ptaas_retest_request`     |
| `ptaas.retests_list`       | List proof-of-fix retests                                   | `read`   | No     | No           | `ptaas_retests_list`       |

## Pulls

| Operation    | Purpose            | Scope  | Writes | Account only | MCP tool     |
| ------------ | ------------------ | ------ | ------ | ------------ | ------------ |
| `pulls.get`  | Get a pull request | `read` | No     | No           | `pulls_get`  |
| `pulls.list` | List pull requests | `read` | No     | No           | `pulls_list` |

## Redteam

| Operation                     | Purpose                                         | Scope    | Writes | Account only | MCP tool                  |
| ----------------------------- | ----------------------------------------------- | -------- | ------ | ------------ | ------------------------- |
| `redteam.agent_queue`         | Queue a red-team agent draft                    | `admin`  | Yes    | Yes          | None                      |
| `redteam.agent_review`        | Review an agent draft                           | `triage` | Yes    | Yes          | None                      |
| `redteam.artifact_create`     | Record a red-team test artifact                 | `triage` | Yes    | Yes          | None                      |
| `redteam.artifact_update`     | Record red-team artifact cleanup                | `triage` | Yes    | Yes          | None                      |
| `redteam.check_update`        | Review a red-team check outcome                 | `triage` | Yes    | Yes          | None                      |
| `redteam.finding_create`      | Record a manually reviewed red-team finding     | `triage` | Yes    | Yes          | None                      |
| `redteam.offensive_queue`     | Queue an explicitly authorized offensive action | `admin`  | Yes    | Yes          | None                      |
| `redteam.principal_upsert`    | Save a red-team test principal                  | `admin`  | Yes    | Yes          | None                      |
| `redteam.surface_create`      | Add a red-team surface manually                 | `triage` | Yes    | No           | `redteam_surface_create`  |
| `redteam.surface_review`      | Review a red-team surface                       | `triage` | Yes    | Yes          | None                      |
| `redteam.workflow_create`     | Create an authorized red-team workflow          | `admin`  | Yes    | Yes          | None                      |
| `redteam.workflow_get`        | Get a red-team workflow and coverage ledger     | `read`   | No     | No           | `redteam_workflow_get`    |
| `redteam.workflow_list`       | List red-team workflows                         | `read`   | No     | No           | `redteam_workflow_list`   |
| `redteam.workflow_report`     | Generate a red-team coverage report             | `triage` | Yes    | No           | `redteam_workflow_report` |
| `redteam.workflow_scopes_set` | Replace red-team scope rules                    | `admin`  | Yes    | Yes          | None                      |
| `redteam.workflow_start`      | Start an authorized red-team workflow           | `admin`  | Yes    | Yes          | None                      |
| `redteam.workflow_test`       | Queue safe red-team probes                      | `admin`  | Yes    | Yes          | None                      |
| `redteam.workflow_update`     | Update red-team workflow rules                  | `admin`  | Yes    | Yes          | None                      |

## Releases

| Operation           | Purpose                  | Scope   | Writes | Account only | MCP tool            |
| ------------------- | ------------------------ | ------- | ------ | ------------ | ------------------- |
| `releases.activate` | Activate release policy  | `admin` | Yes    | Yes          | None                |
| `releases.evaluate` | Check a release commit   | `run`   | Yes    | No           | None                |
| `releases.get`      | Inspect release decision | `read`  | No     | No           | `releases_get`      |
| `releases.history`  | Release decisions        | `read`  | No     | No           | `releases_history`  |
| `releases.policies` | Browse release policies  | `read`  | No     | No           | `releases_policies` |
| `releases.preview`  | Preview release policy   | `admin` | No     | Yes          | None                |
| `releases.retire`   | Retire release policy    | `admin` | Yes    | Yes          | None                |

## Reports

| Operation         | Purpose                   | Scope  | Writes | Account only | MCP tool          |
| ----------------- | ------------------------- | ------ | ------ | ------------ | ----------------- |
| `reports.posture` | Read an operations report | `read` | No     | No           | `reports_posture` |

## Repos

| Operation                  | Purpose                               | Scope   | Writes | Account only | MCP tool                   |
| -------------------------- | ------------------------------------- | ------- | ------ | ------------ | -------------------------- |
| `repos.add`                | Watch a repository                    | `admin` | Yes    | Yes          | None                       |
| `repos.discovered`         | List the repositories the token sees  | `read`  | No     | No           | `repos_discovered`         |
| `repos.list`               | List watched repositories             | `read`  | No     | No           | `repos_list`               |
| `repos.pause`              | Pause or resume a repository          | `admin` | Yes    | Yes          | None                       |
| `repos.remove`             | Stop watching a repository            | `admin` | Yes    | Yes          | None                       |
| `repos.retire_findings`    | Retire repository findings            | `admin` | Yes    | Yes          | None                       |
| `repos.retirement_preview` | Preview repository finding retirement | `read`  | No     | No           | `repos_retirement_preview` |
| `repos.status`             | Read repository scan status           | `read`  | No     | No           | `repos_status`             |

## Response

| Operation          | Purpose                | Scope   | Writes | Account only | MCP tool           |
| ------------------ | ---------------------- | ------- | ------ | ------------ | ------------------ |
| `response.approve` | Approve one handoff    | `admin` | Yes    | Yes          | None               |
| `response.catalog` | Manual handoff options | `read`  | No     | No           | `response_catalog` |
| `response.list`    | Operator handoffs      | `read`  | No     | No           | `response_list`    |
| `response.propose` | Propose a handoff      | `admin` | Yes    | Yes          | None               |
| `response.record`  | Record an outcome      | `admin` | Yes    | Yes          | None               |
| `response.reject`  | Reject one handoff     | `admin` | Yes    | Yes          | None               |

## Retention

| Operation       | Purpose                            | Scope  | Writes | Account only | MCP tool        |
| --------------- | ---------------------------------- | ------ | ------ | ------------ | --------------- |
| `retention.get` | Read the activity retention policy | `read` | No     | No           | `retention_get` |

## Rundown

| Operation      | Purpose                   | Scope  | Writes | Account only | MCP tool       |
| -------------- | ------------------------- | ------ | ------ | ------------ | -------------- |
| `rundown.list` | List the security rundown | `read` | No     | No           | `rundown_list` |

## Sbom

| Operation             | Purpose                             | Scope   | Writes | Account only | MCP tool              |
| --------------------- | ----------------------------------- | ------- | ------ | ------------ | --------------------- |
| `sbom.export`         | Export a software bill of materials | `read`  | No     | No           | `sbom_export`         |
| `sbom.generate_run`   | Queue an SBOM snapshot generation   | `admin` | Yes    | Yes          | None                  |
| `sbom.snapshot_get`   | Read an SBOM or CBOM snapshot       | `read`  | No     | No           | `sbom_snapshot_get`   |
| `sbom.snapshots_list` | List SBOM and CBOM snapshots        | `read`  | No     | No           | `sbom_snapshots_list` |

## Scans

| Operation              | Purpose                     | Scope   | Writes | Account only | MCP tool               |
| ---------------------- | --------------------------- | ------- | ------ | ------------ | ---------------------- |
| `scans.engines_status` | Read scanner engines status | `read`  | No     | No           | `scans_engines_status` |
| `scans.get`            | Read a scan                 | `read`  | No     | No           | `scans_get`            |
| `scans.launch`         | Request a scan              | `admin` | Yes    | Yes          | None                   |
| `scans.list`           | List scans                  | `read`  | No     | No           | `scans_list`           |

## Search

| Operation     | Purpose                              | Scope  | Writes | Account only | MCP tool |
| ------------- | ------------------------------------ | ------ | ------ | ------------ | -------- |
| `search.ask`  | Ask a plain-language security search | `read` | Yes    | Yes          | None     |
| `search.get`  | Read a security search result        | `read` | No     | Yes          | None     |
| `search.list` | List security searches               | `read` | No     | Yes          | None     |

## Services

| Operation                  | Purpose                               | Scope   | Writes | Account only | MCP tool                   |
| -------------------------- | ------------------------------------- | ------- | ------ | ------------ | -------------------------- |
| `services.archive`         | Archive a service                     | `admin` | Yes    | Yes          | None                       |
| `services.edit`            | Update service ownership              | `admin` | Yes    | Yes          | None                       |
| `services.list`            | Browse services                       | `read`  | No     | No           | `services_list`            |
| `services.mapping_preview` | Preview unmapped reporting workspaces | `read`  | No     | No           | `services_mapping_preview` |
| `services.membership`      | Change workspace ownership            | `admin` | Yes    | Yes          | None                       |
| `services.owners`          | Select a service owner                | `admin` | No     | Yes          | None                       |
| `services.register`        | Register a service                    | `admin` | Yes    | Yes          | None                       |
| `services.restore`         | Restore an archived service           | `admin` | Yes    | Yes          | None                       |
| `services.workspaces`      | Review service workspaces             | `read`  | No     | No           | `services_workspaces`      |

## Sharing

| Operation         | Purpose                            | Scope    | Writes | Account only | MCP tool |
| ----------------- | ---------------------------------- | -------- | ------ | ------------ | -------- |
| `sharing.history` | Read local issue history           | `read`   | No     | Yes          | None     |
| `sharing.prepare` | Prepare a local issue file or copy | `triage` | Yes    | Yes          | None     |
| `sharing.preview` | Preview a developer handoff        | `read`   | No     | Yes          | None     |
| `sharing.record`  | Track an existing issue            | `triage` | Yes    | Yes          | None     |

## Siem

| Operation             | Purpose                                         | Scope    | Writes | Account only | MCP tool              |
| --------------------- | ----------------------------------------------- | -------- | ------ | ------------ | --------------------- |
| `siem.attack_stories` | Correlate cross-layer attack stories            | `read`   | No     | No           | `siem_attack_stories` |
| `siem.ingest`         | Ingest high-volume SIEM telemetry batch         | `run`    | Yes    | No           | None                  |
| `siem.ioc_activity`   | Check whether an indicator is still active      | `read`   | No     | No           | `siem_ioc_activity`   |
| `siem.ioc_revoke`     | Revoke a SIEM IOC                               | `triage` | Yes    | No           | None                  |
| `siem.ioc_upsert`     | Create or update a SIEM IOC                     | `triage` | Yes    | No           | None                  |
| `siem.iocs_list`      | List SIEM threat-intelligence IOCs              | `read`   | No     | No           | `siem_iocs_list`      |
| `siem.rule_save`      | Save a SIEM correlation rule                    | `admin`  | Yes    | No           | None                  |
| `siem.rules_list`     | List SIEM correlation rules                     | `read`   | No     | No           | `siem_rules_list`     |
| `siem.search`         | Search partitioned SIEM events                  | `read`   | No     | No           | `siem_search`         |
| `siem.sources_health` | Check SIEM log source health                    | `read`   | No     | No           | `siem_sources_health` |
| `siem.stats`          | Summarize SIEM ingestion rollups and partitions | `read`   | No     | No           | `siem_stats`          |
| `siem.story_promote`  | Promote cross-layer attack story to case        | `triage` | Yes    | No           | `siem_story_promote`  |

## Sinks

| Operation          | Purpose                          | Scope   | Writes | Account only | MCP tool           |
| ------------------ | -------------------------------- | ------- | ------ | ------------ | ------------------ |
| `sinks.delete`     | Delete an alert sink             | `admin` | Yes    | Yes          | None               |
| `sinks.deliveries` | List alert sink deliveries       | `read`  | No     | No           | `sinks_deliveries` |
| `sinks.list`       | List alert and ticketing sinks   | `read`  | No     | No           | `sinks_list`       |
| `sinks.test`       | Queue a test alert sink delivery | `admin` | Yes    | Yes          | None               |
| `sinks.upsert`     | Create or update an alert sink   | `admin` | Yes    | Yes          | None               |

## Sources

| Operation         | Purpose                                         | Scope  | Writes | Account only | MCP tool          |
| ----------------- | ----------------------------------------------- | ------ | ------ | ------------ | ----------------- |
| `sources.catalog` | Read the live catalog of the monitored database | `read` | No     | No           | `sources_catalog` |
| `sources.list`    | Review application activity                     | `read` | No     | No           | `sources_list`    |
| `sources.monitor` | List monitored database sources and views       | `read` | No     | No           | `sources_monitor` |

## Supply

| Operation     | Purpose                | Scope  | Writes | Account only | MCP tool      |
| ------------- | ---------------------- | ------ | ------ | ------------ | ------------- |
| `supply.list` | List registry metadata | `read` | No     | No           | `supply_list` |

## Suppressions

| Operation              | Purpose                           | Scope   | Writes | Account only | MCP tool               |
| ---------------------- | --------------------------------- | ------- | ------ | ------------ | ---------------------- |
| `suppressions.create`  | Create workspace suppression rule | `admin` | Yes    | Yes          | None                   |
| `suppressions.list`    | List workspace suppression rules  | `admin` | No     | No           | `suppressions_list`    |
| `suppressions.preview` | Preview suppression rule matches  | `admin` | No     | No           | `suppressions_preview` |
| `suppressions.revoke`  | Revoke workspace suppression rule | `admin` | Yes    | Yes          | None                   |

## Threatmodel

| Operation              | Purpose                                                               | Scope  | Writes | Account only | MCP tool               |
| ---------------------- | --------------------------------------------------------------------- | ------ | ------ | ------------ | ---------------------- |
| `threatmodel.generate` | Generate defensive STRIDE threat model and purple-team tabletop brief | `run`  | Yes    | No           | `threatmodel_generate` |
| `threatmodel.get`      | Read a defensive threat model snapshot                                | `read` | No     | No           | `threatmodel_get`      |
| `threatmodel.list`     | List defensive threat model snapshots                                 | `read` | No     | No           | `threatmodel_list`     |

## Ticketing

| Operation                      | Purpose                                                                | Scope   | Writes | Account only | MCP tool                 |
| ------------------------------ | ---------------------------------------------------------------------- | ------- | ------ | ------------ | ------------------------ |
| `ticketing.items_list`         | List the findings on tracked Jira tickets                              | `read`  | No     | No           | `ticketing_items_list`   |
| `ticketing.link_exception_set` | Put a Jira ticket under a risk exception, or end it                    | `admin` | Yes    | Yes          | None                     |
| `ticketing.link_resolve`       | Settle a ticket whose create was never confirmed, or that went missing | `admin` | Yes    | Yes          | None                     |
| `ticketing.links_list`         | List the Jira tickets ticketing policies track                         | `read`  | No     | No           | `ticketing_links_list`   |
| `ticketing.plan_preview`       | Preview what a ticketing policy would do now                           | `read`  | No     | No           | `ticketing_plan_preview` |
| `ticketing.policy_list`        | List Jira ticketing policies                                           | `read`  | No     | No           | `ticketing_policy_list`  |
| `ticketing.policy_mode_set`    | Approve a ticketing policy for live mode, or put it back in preview    | `admin` | Yes    | Yes          | None                     |
| `ticketing.policy_upsert`      | Create or update a Jira ticketing policy                               | `admin` | Yes    | Yes          | None                     |
| `ticketing.run_get`            | Read the writes one ticketing run planned or made                      | `read`  | No     | No           | `ticketing_run_get`      |
| `ticketing.runs_list`          | List ticketing runs                                                    | `read`  | No     | No           | `ticketing_runs_list`    |

## Timeline

| Operation           | Purpose                    | Scope    | Writes | Account only | MCP tool |
| ------------------- | -------------------------- | -------- | ------ | ------------ | -------- |
| `timeline.conclude` | Sign a case conclusion     | `triage` | Yes    | Yes          | None     |
| `timeline.export`   | Prepare a redacted handoff | `read`   | Yes    | Yes          | None     |
| `timeline.list`     | Read case history          | `read`   | No     | Yes          | None     |

## Tokens

| Operation       | Purpose             | Scope   | Writes | Account only | MCP tool |
| --------------- | ------------------- | ------- | ------ | ------------ | -------- |
| `tokens.create` | Create an API token | `admin` | Yes    | Yes          | None     |
| `tokens.list`   | List API tokens     | `admin` | No     | Yes          | None     |
| `tokens.revoke` | Revoke an API token | `admin` | Yes    | Yes          | None     |

## Vex

| Operation         | Purpose                        | Scope    | Writes | Account only | MCP tool          |
| ----------------- | ------------------------------ | -------- | ------ | ------------ | ----------------- |
| `vex.for_finding` | Get VEX provenance for finding | `read`   | No     | No           | `vex_for_finding` |
| `vex.import`      | Import VEX document            | `triage` | Yes    | No           | `vex_import`      |
| `vex.list`        | List VEX statements            | `read`   | No     | No           | `vex_list`        |
| `vex.revoke`      | Revoke VEX statement           | `admin`  | Yes    | Yes          | None              |

## Views

| Operation      | Purpose                | Scope    | Writes | Account only | MCP tool |
| -------------- | ---------------------- | -------- | ------ | ------------ | -------- |
| `views.delete` | Delete event view      | `triage` | Yes    | Yes          | None     |
| `views.get`    | Preview event view     | `read`   | No     | Yes          | None     |
| `views.list`   | List saved event views | `read`   | No     | Yes          | None     |
| `views.rename` | Rename event view      | `triage` | Yes    | Yes          | None     |
| `views.save`   | Save view              | `triage` | Yes    | Yes          | None     |
| `views.share`  | Change team visibility | `triage` | Yes    | Yes          | None     |

## Workflow

| Operation                     | Purpose                             | Scope    | Writes | Account only | MCP tool                      |
| ----------------------------- | ----------------------------------- | -------- | ------ | ------------ | ----------------------------- |
| `workflow.applications`       | Read rule history                   | `admin`  | No     | No           | `workflow_applications`       |
| `workflow.claim`              | Claim an available ticket           | `triage` | Yes    | No           | `workflow_claim`              |
| `workflow.due_get`            | Read deadlines                      | `read`   | No     | No           | `workflow_due_get`            |
| `workflow.due_set`            | Update the deadline policy          | `admin`  | Yes    | No           | `workflow_due_set`            |
| `workflow.exceptions_accept`  | Accept risk with a formal exception | `admin`  | Yes    | Yes          | None                          |
| `workflow.exceptions_decide`  | Decide a timed request              | `admin`  | Yes    | Yes          | None                          |
| `workflow.exceptions_drift`   | Detect compensating-control drift   | `read`   | No     | No           | `workflow_exceptions_drift`   |
| `workflow.exceptions_list`    | Review risk exception register      | `read`   | No     | No           | `workflow_exceptions_list`    |
| `workflow.exceptions_renew`   | Renew a risk exception              | `triage` | Yes    | No           | `workflow_exceptions_renew`   |
| `workflow.exceptions_request` | Request a timed risk exception      | `triage` | Yes    | No           | `workflow_exceptions_request` |
| `workflow.exceptions_revoke`  | Revoke an active risk exception     | `admin`  | Yes    | Yes          | None                          |
| `workflow.rules_list`         | List routing rules                  | `admin`  | No     | No           | `workflow_rules_list`         |
| `workflow.rules_preview`      | Preview routing                     | `admin`  | No     | No           | `workflow_rules_preview`      |
| `workflow.rules_remove`       | Retire a routing rule               | `admin`  | Yes    | No           | `workflow_rules_remove`       |
| `workflow.rules_save`         | Activate a previewed rule           | `admin`  | Yes    | No           | `workflow_rules_save`         |
| `workflow.tickets`            | List active tickets                 | `read`   | No     | No           | `workflow_tickets`            |

## Workspaces

| Operation               | Purpose                           | Scope  | Writes | Account only | MCP tool                |
| ----------------------- | --------------------------------- | ------ | ------ | ------------ | ----------------------- |
| `workspaces.components` | Browse current components         | `read` | No     | No           | `workspaces_components` |
| `workspaces.list`       | Explore monorepo workspaces       | `read` | No     | No           | `workspaces_list`       |
| `workspaces.packages`   | Find components across workspaces | `read` | No     | No           | `workspaces_packages`   |

## Update this reference

After changing the [operation registry](../packages/capabilities/src/index.ts), use `pnpm run docs:generate` to rebuild both files. Review the changes and run `pnpm run docs:check` before committing.
