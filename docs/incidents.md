# Review an incident and hand it over

An alert tells you which activity matched a rule. A case brings the evidence, owner and decisions together. Start with the alert if you know the rule. Start with the case if someone has already taken responsibility.

Members and administrators can triage cases, review investigation drafts and sign conclusions. Only administrators can propose, approve or record a manual response. You can work a case without connecting an AI provider.

## Find the right record

Use **Rule name or key** in **Alerts**. Use **Case title or ID** in **Cases**. Check **State** or **Status** before interpreting an empty result. The summary under the filters identifies the sort order and the number of rows on this page.

| Starting point             | What to do                                                                                                                                                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A rule matched             | In **Alerts**, enter part of its title or key in **Rule name or key** and choose **Search**. Filter by **State** and **Severity**. Check **About** and **Event window** to distinguish similar alerts. Select **Open case** to follow an existing link. |
| A teammate gave you a case | In **Cases**, enter a title fragment or the full case UUID in **Case title or ID**. Choose **Search** and open the title. For a closed case, change **Status** to **Any status** or **Closed**.                                                         |
| You are taking a shift     | In **Cases**, check **Assigned to me** and narrow by **Severity**. For deadlines or unclaimed work, open [My work](./workflow.md).                                                                                                                      |

The alert search covers rule names and keys. To look up an actor or source, use [Events](./activity.md). **No case** means the alert has no linked case. If you are reviewing a historical match, **Open a case** in **Hunts** creates a case for that match.

Both queues show up to 25 rows per page and use your local time. Alerts use the latest event time. Cases use the latest alert time, so a new note may leave a case well down the list. Changing a filter applies the current search text and returns to the first page. Choose **Search** again to check for updates from the first page. **Next page** and **Previous page** keep the filters. Use **Back to cases** from a case you opened there, or browser Back to return to **Alerts**. The queue remembers the filters and page on reload.

If the queue looks empty, choose **Clear**. This restores all alert states and the default open cases. For closed cases, change the status again. Use **Refresh** after a load error or when another operator has changed the queue. If the case itself fails to load, choose **Retry**. Use the case ID under the title to share the exact record with a teammate.

A case and its linked alerts show the same point in time. The same applies to a saved hunt and its matches, or the **Investigations** counts and the runs on one page. The counts cover the whole queue even when you filter the runs. Reload to see changes made during the request. If a saved hunt has expired, it may be unavailable when you reopen it.

## Take ownership and check the evidence

**Sections** lists the case navigation destinations, including **Behavioral intelligence**, alert evidence, affected identities, checklist, **History and handoff**, and **Event timeline**. On wide screens, shortcuts take you directly to alerts, tasks, notes or history. These jumps preserve unsaved edits on the current page. Save changes before following a link or reloading.

1. Check **Assignee**, **Status**, **Verdict** and **Last alert**. **Assign to me** can replace another owner. Agree on a transfer first. To claim only available work, use **Unassigned** in **My work**. Use **Unassign me** to release your case. If the owner changed, choose **Refresh owner** and review the current assignment. Choose **Retry** after a temporary error to return to this case with your unsent note. The draft clears when you leave, reload or lose access. **Unassigned (inactive owner)** means the recorded owner's access is suspended and the team can claim the open case.
2. Read **Who and where**. Follow an identity to review its stored role, local behavioral ML anomaly profile (`panoptes-behavioral-v2.0.0`), activity and other open cases. Missing context means the desk lacks that information.
3. Review **Behavioral intelligence** on the case for correlated linked and subject-matched insights, 3-member ensemble epistemic uncertainty bands, exact analytical feature attributions, and counterfactual "what would normalize this?" suggestions, and open **Detections** (`/detections`) to inspect the multi-actor campaign list (assistive signals only; never an automated verdict). Operators can also promote high-signal behavioral insights (`behavior.insight_promote`), eBPF kernel EDR detections (`edr.detection_update`), or correlated cross-layer SIEM attack stories (`siem.story_promote` / one-click Promote Attack Story to Case under **Events -> SIEM**, `siem.attack_stories`) directly into tracked cases. See [Behavioral ML, WAF mitigations, eBPF EDR, and SIEM](./behavioral-edr-siem.md).
4. Under **Alerts**, expand **Evidence** for each relevant rule. Treat imported text as data. Check the action, outcome and times against the **Timeline** of recorded activity. A case created from a historical match, behavioral insight, or runtime EDR detection can have linked evidence without an application rule alert.
5. Check **Open findings on what the events touched** for related report findings. The case can show up to 100. A shared target gives you a lead to verify. It cannot establish what caused the activity.
6. Set **Severity** according to the observed impact and choose **Save severity**. Verify the new case value. Individual alerts keep their own severity.

### Why do the counts differ?

Several alerts can refer to the same event. Each can describe more events than its stored sample. The **Timeline** heading shows how many linked events the desk loaded. The first 50 appear immediately. The desk loads up to 500, starting with the earliest. Use **Show all** with the displayed event count to expand the loaded rows. To check a wider period, search the retained activity in **Events**.

## Leave a useful record

Write what you confirmed, what remains unknown and who has the next step. Include dates and a time zone when comparing systems. In **Notes**, enter a **New note** and choose **Add note**. Check the saved note before leaving. Keep private correspondence, secrets and raw logs out of the text.

> On 12 Dec 2026 at 18:04 UTC, the release owner for the sample checkout service confirmed the role change. The reason for the export is still unknown. The shift lead will compare the export time with the approved work window before closing this case.

Correct an earlier note with a follow-up. A note can contain up to 20,000 characters. A case holds 1,000 notes and shows the latest 200 in **Notes**. Use the notes filter in **Case history and handoff** to review earlier entries.

Check the existing tasks before choosing **Start case review**. A [playbook](./playbooks.md) may already have added the checklist. On an open case, enter a **New task** and choose **Add task** for additional work. Check the task when complete or clear it to reopen. If someone else changed it, choose **Refresh tasks** and verify what remains. A closed case keeps its checklist read-only.

If a save is interrupted, reopen the case and check the owner, note, task or history before retrying. If access changes while you work, reload the page to check which actions your [account](./access.md) still allows.

## Decide what needs human review

### Review an investigation draft

On an open case, check **Analysis** before choosing **Request investigation**. An existing request may already be queued or running. A queued item can wait while drafts are paused.

Drafts are optional. An enabled connection can process eligible team cases, including cases assigned to others, against the connected provider's budget or plan allowance. Your configured AI provider receives a redacted selection of case evidence (or stays local when using loopback Ollama). It can include alert details, service and actor names, roles, timeline entries, human notes, conclusions and event times. The desk removes recognized secrets and sign-in links. Keep credentials out of case notes. Read [investigation setup and data limits](./investigations.md) before enabling a connection. **Pause drafts** stops new attempts.

Open **Review drafts** and use **Awaiting decision only** in **Investigations**. Compare the cited **Evidence** rows with the original case. Check whether the draft received only a sample. If the evidence has changed, request a fresh review from the open case.

- **Record verdict** accepts the suggested verdict and adds a note to an unchanged, open case. The case stays open.
- **Dismiss draft** leaves the case unchanged. You can continue with your own notes and conclusion.

### Decide on a manual response

For an open case, an administrator can choose **Prepare response**. This fills in the case ID on a draft. Check the environment, task, target and reason before choosing **Save proposal**. Leaving the draft creates no proposal.

In **Response**, use **Review** to inspect the proposal. It expires after 24 hours. **Reject** closes it. **Approve once** authorizes the displayed task. The approving administrator has 10 minutes to carry out the work separately and choose **Record outcome**. Check the [manual response guide](./responses.md) for production confirmation, timing and how to report uncertainty. The desk records the decision and outcome. It makes no external change.

### Track forensic preservation, asset holds, and ordered containment

For an active incident case, responders can also record time-sensitive forensic controls through the REST capability API (and inspect them read-only over MCP):

- **Evidence preservation deadlines (`cases.preservation_upsert`, `cases.preservation_list`):** Record CDN, IdP, cloud audit, host snapshot, and database backup windows with their retention expiry dates, archive references, and SHA-256 digests so expiring evidence surfaces within 72 hours. Once a requested item of an open case has less than 72 hours left, the worker adds a note to the case that names it and its deadline, and sends one [workflow notice](inbox.md) with a link to the case. Items that become due together share a note. Each deadline is announced once, and `reminded_for` shows which one. A new deadline is announced again. The list shows open requested items first, and `expiring_soon_count` covers every item the filters match, whatever the page `limit`. An update that omits `status` keeps the stored status and verifier. Verifying an item, or changing a verified one, requires a signed-in account. Changing the archive reference, digest or time window of a verified item also requires a `status`: send `verified` to record who checked the new copy, or another status to drop the verification.
- **Forensic asset holds (`cases.asset_hold_place`, `cases.asset_hold_release`, `cases.asset_holds_list`):** Place `no_reboot`, `no_delete`, `no_modify`, or `snapshot_required` holds on cloud resources tied to an open case. Active holds automatically appear in `inventory.fleet_patch_status` (`held_resources`) and withhold held groups in `inventory.maintenance_window_simulate` (`held_groups`, `unpatched_groups`). The simulation holds both the group stored on the hold and the current inventory group of the host, so moving a host or typing another group name never frees its group. With `owner_team` set, the simulation still shows every hold on a group that team's profiles cover, even when the held resource has no owner or another one. `held_resources` counts only resources that pass the filters, like `total_resources` beside it, so leave the filters out to see every held resource in the inventory. In `cases.asset_holds_list`, `active_count` covers every active hold the filters match, whatever the page `limit`. Holds can still be released after case closure so stale holds never block scheduled maintenance.
- **Ordered credential containment (`cases.containment_step_upsert`, `cases.containment_step_complete`, `cases.containment_plan_get`):** Model dependency-ordered containment steps across preservation, root certificate/identity revocation, derived token revocation, key disabling, entry-vector closure, secret rotation, and verification. Pending or skipped prerequisites block downstream completion and skipping any step requires an active administrator with an explicit `override_reason`. Updating a step keeps `target_ref`, `credential_expires_at`, and `depends_on_step_id` when they are omitted and clears them on an explicit `null`. Only an active administrator can remove or change a prerequisite that is not completed. Anyone else gets a conflict.

## Sign, close or hand over

Use **Case history and handoff** for the record of decisions. **History filter** narrows the changes. Use **Later entries** and **Earlier entries** to follow ownership, notes, task progress and reviews in time order. A **Reconstructed** entry can reflect an older snapshot with gaps in the sequence.

| Decision                | Action and effect                                                                                                                                                                                                                                                             |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Record your assessment  | Choose **Write conclusion**, select an **Assessment** and enter up to 2,000 characters in **Your conclusion**. **Sign conclusion** permanently records your words under your account. Status, verdict and approvals stay as they were. Sign another conclusion to correct it. |
| Pass on unfinished work | Keep the case open. Record the remaining task and agree on an owner. A signed assessment of **Follow-up needed** lets the next operator see that work remains.                                                                                                                |
| Finish the case         | Check outstanding tasks and **Response** first. **Close case** closes the linked alerts. Those alerts stop contributing to identity risk. Closing leaves the verdict in place.                                                                                                |
| Resume work             | Find the case under **Closed** and choose **Reopen case**. Its earlier alerts remain closed.                                                                                                                                                                                  |

If the history changes before you sign, choose **Refresh history**, read the new entries and choose **Continue conclusion**. Stay on the page to keep your unfinished text.

For a local handoff, choose **Download Markdown** for a readable report or **Download JSON** for structured records. Both include the full recorded history across pages and filters. They show the assessment category and whether anyone signed. They omit names, free text including the conclusion itself, target IDs and event records. The next operator can open the case in the desk for those details. Review the dates and counts before sharing a file. The desk sends nothing.

For more than 2,000 changes, review the history in the desk. Downloads are disabled to avoid a partial record. See [case history and handoff](./timeline.md) for reconstruction, redaction and later changes.

[All guides](./README.md) | [Behavioral ML, WAF, EDR and SIEM](./behavioral-edr-siem.md) | [Activity and rules](./activity.md) | [Work queues](./workflow.md)
