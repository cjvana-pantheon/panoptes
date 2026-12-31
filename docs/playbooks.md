# Activity rules and case review

The desk evaluates events already stored by an installation. The external event API reserves managed provider names, the internal source `review` and the action `risk_score_crossed`. A rule can open an alert. A playbook can then add tasks, request local analysis, shorten a due date and request a notification. Response proposals, approvals and handoffs are separate human decisions.

## Review a rule before enabling it

1. Open **Detections** and select an application rule. Check the action names, source coverage and both example outcomes. Rules ship paused. A source label indicates recent matching activity types, without guaranteeing that the rule's conditions will match.
2. Select **Validate** to check the current JSON, then **Test examples**. These operations check only the draft and its synthetic examples. **Record example results** runs the current saved examples and records their outcome.
3. To customise a built-in rule, give the draft a new key made of lowercase letters and underscores, starting with a letter. Keep it under 61 characters. Test the draft and select **Save a copy**. For an existing custom rule, **Save version** stores a revision. A changed rule is paused until an administrator enables it. Earlier versions remain available in **Saved version**.
4. For a preview on stored events, open **Hunts**. A review can cover up to 92 days. It reads up to 20,000 matching-action events, saves up to 500 groups and keeps at most 10 sample event IDs per group. Check the result for missing context, row limits and timeouts. Creating a case from a match takes a separate action.
5. An administrator can select **Enable rule** after the examples pass. The worker starts with newly ingested activity dated after activation. **Pause rule** stops new automatic evaluation. **Evaluate stored activity** queues a check of the current saved rule over a time range of up to 92 days. This can create alerts and cases even when automatic evaluation is paused. Times in the browser use the operator's time zone. The interval includes the start and excludes the end.

The worker evaluates up to 500 new records per transaction. Built-in rules run first in key order, and custom rules follow in key order. A page can load at most 50,000 context records. When a page needs more, the worker leaves that rule until the others have run and the risk scores are updated, then retries it with fewer new records. After about 30 seconds of retries it saves its place, and the next **Evaluate activity** job continues from there. A rule with a long backlog can need hours to catch up, and its jobs show as done meanwhile. A rule whose matching records keep arriving faster than these small pages clear them never catches up, and **Last evaluation** does not show that. The user agent rules `distributed_credential_stuffing` and `signup_bot_burst` use a 15-minute window, which stays within the limit up to about 55 matching records a second. A source that delivers late widens the window and lowers that rate. Existing case evidence is preserved. When selecting time ranges, consider the installation's retention policy.

One very busy account can need more than 50,000 records for a single new record. An example is a login check that signs in every two minutes, because `unfamiliar_region` reads 90 days of sign-ins. That rule then stops at that record, for every account, until you pause it or, for a custom rule, save a version with fewer actions. The other rules still run and identity risk is still updated, but the job shows as failed in **Jobs**. To find the rule, open **Detections** and look for an enabled rule whose **Last evaluation** is older than the others. A failed job is retried after 30 seconds and again after 60 seconds. The next one waits five minutes, so the other rules run less often until you act. **Evaluate stored activity** does not retry with fewer records. If it fails for this reason, select a shorter time range.

## Writing and testing a rule

The [rule schema](../packages/core/src/rules.ts) defines the allowed actions, fields and operators. The [installed rules](../rules/detections) include matching and ordinary examples for each template. Use synthetic values for tests. A draft can include up to 20 examples and 1,000 expanded sample records in total.

| Match        | Meaning                                                                              |
| ------------ | ------------------------------------------------------------------------------------ |
| `single`     | Each qualifying record meets the condition.                                          |
| `threshold`  | A group reaches a count or distinct-value threshold within a time window.            |
| `sequence`   | Stages occur in order for one subject within a time window.                          |
| `first_seen` | A value differs from earlier activity for the same identity in the previous 90 days. |

Records in a multi-event match share a source. Conditions in `events.where` must all match. Any matching `events.unless` condition excludes a record. A rule uses a single match type. Windows use seconds, minutes, hours or days, such as `10m`, and can span up to 90 days. Summaries support `{count}` and `{minutes}`. A rule has no facility for scripts, arbitrary queries, network calls or approvals.

`alert.subject` names what an alert is about: `identity`, `network`, `target` or `user_agent`. A rule cannot use `target` and `user_agent` together, and a threshold must group by its subject. User agents that differ only in surrounding whitespace, including tabs and no-break spaces, count as one subject.

For example, [role change followed by export](../rules/detections/role_then_export.yaml) groups two different activity types by identity within one hour. A role change alone is the ordinary example. This pairing prompts a review and does not establish that the activity was improper.

## Reference lists and identities

- **Reference lists** supports fixed value types. An administrator can create a list, edit its description, add or renew a value, set a future expiration, or remove a value. Saving an existing entry replaces both the reason and expiration. Expired entries stop matching and remain visible for review. The read-only `team_admins` list comes from identity metadata. Rule examples use the list's declared type and only the synthetic values supplied in the example.
- **Identities** filters stored identities by name, external ID, type and team administrator status. The profile shows the internal identity ID used for governance, recorded memberships, recent open cases, activity and the risk calculation. Metadata alone grants no desk permissions. Use a distinct external ID per application account across the installation.
- The 90-day activity summary counts successful events and reports whether at least three days of activity exist. A missing profile or baseline is shown explicitly. Match history is evaluated directly from the available events.
- Open alerts add 1, 4, 10, 25 or 40 points for informational through critical severity, with each contribution halving every 14 days and rounding to the nearest point. Each distinct additional rule adds 5 points, up to 15. Team administrators with contributing alerts receive 10 more points. The daily activity summary refresh applies time decay during quiet periods. An upward crossing of 50 records a review event once. Alerts based on that event do not feed back into the score.

## Manage an incident

Open **Playbooks** for the library, the status of its associated rules and the most recent runs. Expand a run for the recorded steps and counts, then follow the case link. A built-in alert can start its corresponding [playbook](../rules/playbooks) once. A workflow can also request `case_review` for an alert. On an open case, **Start case review** starts the same manual checklist once per version.

The review captures counts for up to 1,000 linked events and indicates partial coverage. Its 24-hour activity count uses the recorded source and actor from those events. A failed transaction leaves the work available for retry. Completed runs retain their version, timestamp and step results. Retries preserve existing tasks and an earlier deadline.

Use **New task** to add up to 240 characters. A case holds up to 200 unique tasks. Check a task to complete it and clear its checkbox to reopen it. If another operator changes the task first, review the latest state before retrying. A closed case retains its checklist and must be reopened before changes. Administrators can choose **Prepare response** to open a draft with the case attached. Leaving the draft without submitting creates no proposal.

| Capability scope | Operations                                                                                  |
| ---------------- | ------------------------------------------------------------------------------------------- |
| `read`           | Browse records, inspect versions, validate a draft and test examples                        |
| `triage`         | Start case reviews and historical reviews, add or update case tasks                         |
| `run`            | Record example outcomes, store identity metadata and queue range evaluations                |
| `admin`          | Save and activate rules, change reference lists and access the separate human response form |

Use the [local evaluation tests](../packages/capabilities/src/detect/engine.test.ts), [database workflows](../packages/capabilities/src/playbooks.test.ts) and [browser journeys](../e2e/playbooks.operations.spec.ts) to verify changes against disposable local data.
