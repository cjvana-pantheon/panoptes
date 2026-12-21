# Findings and work queues

## Priorities for integrations

A [read-only priority review](agents.md#review-urgent-work) combines critical and overdue work across owners in deadline order. Work queue deadlines (`workflow_policy`, default 7 days / 168 hours for critical) govern `/work` due dates, overdue counts, and the `due=week` ("Next 7 days", `work_queue_week_window_days: 7`) window. A [control scorecard](controls.md) uses separate compliance framework remediation SLA rules (`compliance_sla_rules`, default 72 hours for critical from `findings.first_seen_at`, with `at_risk` triggering at `escalate_at_pct` = 80% / `critical_at_risk_after_hours` = 57.6h) and only counts findings covered by its mappings. Because these two clocks have distinct targets and warning windows, brand-new critical findings under 57.6h old report `0 at risk` on `/controls` while appearing under "Next 7 days" (`due=week`) on `/work`, and a critical finding past 72 hours can breach its framework SLA while remaining within its 7-day work queue deadline.

## Review a report

Check the label beside the list before changing a group. **Findings** reports rows on this page. A group decision can affect matching records on other pages. Open the group, confirm the total and narrow the filters if you want a smaller set.

Open **Workspaces**, choose a workspace and select **View findings**. The repository and workspace fields use exact names without prefix collisions: for example, `org/app` excludes `org/app-web` and `org/app2`, and `apps/web` excludes `apps/web-preview`. Repository filtering on `findings.search`, `findings.groups`, and `workflow.tickets` matches `repo:<repo>` plus linked and detached pull request assets (`pull:<repo>#<number>`) by default -- even after a repository watch was removed via `repos.remove`. Pass `include_pulls: false` to match repository assets only. Use `.` for the repository root. When a finding appeared in more than one branch of that workspace, the list still shows one finding.

When a repository is decommissioned, use the two-step retirement flow (**Retire findings** or **Retire unwatched repository** on **Repositories & scans**, backed by `repos.retirement_preview` and `repos.retire_findings`) instead of marking findings `fixed`. Retired findings show a neutral **Retired** badge, leave already-closed findings untouched, are excluded from active work queues and overdue counts, and are tracked separately from code fixes in reports and compliance summaries.

On **Findings**, select **All findings** to include closed records. Enter part of the title or rule ID and press **Search**. The search treats characters such as `%` and `_` literally. In either view, press **Search** again to check for new results and return to the first page with the same filters. Select **Overdue only** to see active findings with a deadline in the past. **Reset** clears the filters. The selected view, applied filters and list page stay in browser history when you reload or return with **Back to findings**. Search text stays out of the address.

**Active groups** combines open, triaged and awaiting-promotion findings that share an asset, source and rule. Open a group to check the matching findings before adding a comment, changing the status, assigning them to yourself or clearing the owner. A change affects all matching pages, up to 500 records. The group action becomes available once the matching records load. If you edit the search text, run the search or restore the previous text before applying a change. Narrow the filters for a larger group. If the selected records changed, refresh the group and check the selection again.

For heterogeneous selections that require per-finding review justifications, switch to **All findings**, select up to 100 findings, and open **Reviewed bulk triage** (`findings.bulk_triage`, signed-in browser accounts only, unavailable over API tokens or MCP). Every selected record requires its own explicit 8-to-500-character review reason; an optional **Apply base reason to blank rows** helper fills only empty rows while leaving individually authored reasons intact. Use **Preview changes** (`dry_run: true`) to check per-record transitions, permission gates, and warnings without mutating data, then **Confirm & apply** (`dry_run: false`) to commit atomically with individual `finding_comments` per record and a complete `audit_log` entry recording all affected finding IDs, reasons, and admin-bypass provenance. Role boundaries and governance controls stay strictly enforced: members may bulk-triage `triaged`, `false_positive`, and `open`, while `accepted_risk` requires an active signed-in administrator (and still defers to `workflow.exceptions_request` / `workflow.exceptions_decide` whenever independent two-administrator review `workflow_policy.require_review` is enabled). When exercising admin bypass on `findings.bulk_triage` or self-approved `workflow.exceptions_decide`, administrators may optionally attach structured `review_reference`, `review_evidence`, and `reviewer_note` metadata without blocking urgent operations; both finding comments and `audit_log` honestly record `admin_bypass_used: true` and `exception_review_recorded: true | false`.

If a fresh import shows **501 active**, check which records should change. For example, if 500 are high severity and one is medium, setting **Severity** to **High** leaves 500 matches. Open the filtered group and confirm that count. The medium finding keeps its current owner and status.

Use the short ID to distinguish records with the same title. Open a title to read the report details, **Dual-clock SLA & deadline reconciliation** (`findings.get` -> `dual_clocks`: side-by-side `workflow_policy` vs `compliance_sla_rules` start dates, earliest applicable deadline, governing clock, 24h critical retest window on `awaiting_promotion` / unverified `fixed` findings, policy divergence warnings, exclusion reasons on dismissed findings, original `first_seen_at` retention on reopened findings, and PR-only `pull:<repo>#<number>` scope notes), verification and remediation status, location, available evidence and latest 100 comments. Comments and status changes are stored with their authors. Record a reason to change the status.

The **Verification & remediation status** panel on every finding detail page (`findings.get` -> `verification`) shows the last observed commit, watched branches versus branches where the finding was observed, the relevant scanner engine and its last clean full-coverage run, any failed or skipped engine coverage with sanitized error reasons and recovery hints, the next scheduled check window, repository scan state separated cleanly from deployed revision state, whether the finding auto-verifies across watched branches or requires manual review (`history:*`, `deep_analysis`, imported CI reports), structured `closure_evidence` and `verified_absent_at` timestamps, and shared remediation grouping (grouping fixes such as the same OSV advisory across multiple lockfiles without hiding individual file paths or counts; **All findings** also offers a **Group by shared remediation** toggle). Signed-in administrators can queue a scoped verification scan directly from the finding with **Recheck now** (`findings.recheck`), optionally scoped to a single watched branch.

A later report of the same fixed item reopens it as `open`, records `reopened_at`, clears `verified_absent_at` and `closure_evidence`, and adds an explicit comment explaining that the SLA deadline continues measuring from `first_seen_at`. A report that predates the fix cannot reopen it. Acknowledging a finding as `triaged` preserves its owner and analyst notes; when a deterministic multi-branch scanner confirms absence across all watched branches, it resolves cleanly with `closure_evidence` while retaining ownership and comments. False positives stay `false_positive` unless someone changes their status; **Reviewed severity** records the level of the last false-positive decision, and if a later scan observes higher severity, a new branch in `seen_on`, or changed evidence/location, Panoptes keeps `status = false_positive` and flags `fresh_review_required = true` with `fresh_review_reason` so reviewers re-verify the evidence. [Release checks](releases.md) can also require a fresh decision even when the queue status stays the same.

If the severity changes while you are editing, choose **Refresh finding**. The form keeps your reason and clears **New status**. Read the new evidence, revise the reason and select a status again. Saving **False positive** a second time records the severity you just reviewed.

In a finding, **Assign to me** can replace the current owner. Agree on a handoff first. Use **Clear owner** to release your own finding. If the owner changes before you save, choose **Refresh owner** and review the assignment before acting. If the refresh fails, choose **Retry**. Your unsent comment or reason stays on this finding while you retry. It clears when you leave, reload or lose access.

## Plan and export work

Use **Reset filters** on **My work** to keep the selected assignment and remove the query, type, severity and deadline. After a keyboard reset, type straight into search. This also works when you clear filters in **Findings**, **Alerts**, **Cases**, **Workspaces** or the history in **CI reports**. A tap clears the filters without opening the on-screen keyboard.

**My work** opens your active findings and cases. Use Left and Right to move between sections, or Home and End to reach the first or last section. Press Enter or Space to open the focused section. **All work** includes other owners. Choose **Unassigned** to see available tickets.

**Unassigned (inactive owner)** means the recorded owner's access is suspended. **Claim** transfers that ticket to you. If access returns first or someone else claims the ticket, your claim stops. Choose **Refresh** and check **All work** for the current owner. Restoring access reactivates only tickets that person still holds.

Use **Search work** to match a literal part of a title, active owner's name, asset key, rule ID, file path, branch, CI intake receipt repository or workspace folder. Every finding ticket surfaces its asset key, scanner source, rule ID, path, branch and commit alongside distinct CI receipt provenance (`repository` and `workspace` remain empty when no CI intake receipt exists). Use **Group duplicates** to inspect active findings sharing the same rule, normalized asset and optional package together without hiding any individual file paths or ticket counts. Cases do not inherit finding or receipt fields. Filter by ticket type, severity and deadline. The queue, filters and list page stay in the browser history entry on reload and when returning from a ticket. Choose **Reset filters** to clear them without leaving the selected queue. The next seven days start at the time of the request. Overdue tickets are separate. Undated tickets appear last.

### Export a queue

Choose **Export JSON** to save the active filters and matching tickets across all pages in `work-queue.json`. The desk checks the size first. If more than 10,000 tickets match, narrow the filters and try again. The desk returns the warning without sending ticket details for that export.

Keep the queue open until you see the exported ticket count. For longer exports, the progress bar shows how many tickets have loaded. Choose **Cancel export** to stop before the browser starts the download. The desk keeps your filters. If you cancel or the export ends while **Cancel export** has focus, focus returns to **Export JSON**. A new export starts from the first page.

The desk also cancels the download if you change the search or filters, refresh the queue, claim a ticket or leave the queue. If a page fails, a ticket repeats or the final count differs from the starting count, the desk discards the partial file. Choose **Refresh**, check the filters and try again. Each page reflects the work at the time it loads. Edits and replacements that keep the count unchanged can appear in the file.

The export includes the recorded owner ID and an `owner_inactive` flag. Suspended owners appear with `owner_name` set to `null`. Restoring access brings back the name on tickets the person still owns. The file omits comment bodies and report evidence. Treat downloaded titles and labels as untrusted text.

### Deadlines

An administrator can change the following defaults in **My work** under **Deadlines**.

| Severity      |       Days |
| ------------- | ---------: |
| Critical      |          7 |
| High          |         30 |
| Medium        |         90 |
| Low           |        180 |
| Informational | No default |

The clock starts when a finding first appears or when a case opens. Each day is 24 hours. Reassignment and reopening keep the original start time. Rules can override defaults, including an informational ticket's missing deadline. When multiple rules specify a deadline, the shortest rule duration wins. Changes to defaults affect active work. Each resolution retains the target in effect when it closed. Both `workflow.due_get` and `workflow.tickets` return `clock_policy` metadata detailing the active work queue deadlines alongside the active compliance framework remediation SLA windows so operators can reconcile the two clocks directly.

**My work** shows deadlines in your local time. For example, a high-severity case opened on March 1 at 14:00 UTC is due on March 31 at 14:00 UTC under the 30-day default. If an administrator changes the default to 14 days, the deadline moves to March 15 at 14:00 UTC. In Brisbane, that's midnight on March 16. Refresh the queue to see the change. A case closed before the edit keeps its original target while closed. Reopening it applies the new deadline, even if it has passed.

## Request and review an exception

From a noncritical active finding, select **Request timed exception**, enter a reason and choose 1 to 90 days. The ticket remains active while the request is pending. A request lapses after seven days without a decision.

**My work** under **Exceptions** shows your requests. Administrators can see all requests and approve or decline one with a decision note while signed in. Cancel or press Escape to discard your note and return to the original button. After you save, the desk moves keyboard focus to the confirmation. The **Deadlines** option **Require a different administrator to approve a request** starts off. Enable it once there are at least two active administrators. This blocks approval of your own requests while allowing you to decline them.

Approval starts the requested interval. A severity change ends the exception early. A manual status change supersedes it. The worker restores the previous active status when an unchanged exception expires. Keep the worker running for timely expiration and check its status if tickets appear late.

## Route work

Administrators can use **My work** under **Workflow rules** to route active findings and alerts.

1. Select **New rule** and name it. Choose a record type.
2. Pick conditions. All selected conditions must match. A path prefix is a literal repository-relative prefix such as `apps/web/`. Blank conditions match all active records of that type.
3. Choose actions. You can set an owner for work with no recorded owner, set a deadline, add a label or request inbox delivery. For alerts, select a case action to apply changes to a case. Case review requests a checklist. A finding rule can request an exception for a repository or path prefix. That action excludes critical findings and always requires an administrator's decision.
4. **Preview rule** counts matches and shows up to five example titles without writing a rule. Editing the form invalidates the preview. **Activate rule** within ten minutes or preview again.
5. Use **Refresh** to check the application history after a worker cycle. **Retire** stops new applications and withdraws pending requests made by that rule. Previous changes and history remain.

If activation reports a conflict, keep the form open. The desk keeps your entries and clears the preview. Check that the name differs from existing active rules, then choose **Preview rule** again. Review the updated matches before activating. You can have up to 100 active rules. Reloading the page discards an unsaved draft.

The worker processes at most 100 expirations and 50 applications per cycle. Each rule applies once per matching record and severity change. A repeat report at the same severity does not repeat an application. Inbox delivery uses the recipient's subscription settings.

For the exact request schemas and outputs, see [findings](../packages/capabilities/src/findings.ts), [finding verification](../packages/capabilities/src/finding-verification.ts), [group changes](../packages/capabilities/src/refined.ts), [repository retirement](../packages/capabilities/src/repos-retirement.ts), [tickets](../packages/capabilities/src/workflow.ts), [exceptions](../packages/capabilities/src/workflow-review.ts) and [rules](../packages/capabilities/src/workflow-routing.ts).
