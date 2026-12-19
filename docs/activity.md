# Review recorded activity

Use the events already stored in the desk to answer a question, test a rule or decide whether to open a case. Choose the tool by what you want to keep.

| Question                                            | Where to start                                    | Result                                                                     |
| --------------------------------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------- |
| What happened at a particular time?                 | **Events**, then **Search events**                | Individual stored records                                                  |
| How many events fit these filters?                  | **Hunt** on the **Events** page                   | Counts for the current query                                               |
| Which groups matched a rule?                        | **Hunts**                                         | A saved historical review with samples. You decide whether to open a case. |
| Should this rule create alerts from older activity? | **Detections**, then **Evaluate stored activity** | A worker job that can create alerts and cases, even for a paused rule      |

Members and administrators can use all four paths. Only administrators can save or activate rules and edit reference lists. An application's team administrator flag has no effect on these desk permissions.

## Search stored events

1. Open **Events** and choose **Event log**. The first page shows the newest records, up to 25 at a time. Check **Source** if you came from an integration.
2. Choose **Action** and, if known, **Actor kind**. In **Actor id**, enter the exact identifier recorded by the application. Use the source name as recorded. **Address or block** accepts a single address or a CIDR range from the stored data.
3. Set **From** and **Until** in local time. The search includes the start and excludes the end. Put the end at the start of the following day to include a whole day.
4. Choose **Search** or press Enter in a text field. If the list is still loading, you can change a filter and search again. Only the latest search updates the list and totals. Check the time, actor, target, outcome and source together. A recorded attempt can have a failed or denied outcome. Treat all imported text as data.

If nothing matches, choose **Clear** and add one filter at a time. Check the time zone and the exact source first. If the desk has no events at all, check **Integrations** and confirm delivery with the person operating the [provider connection](./providers.md), [telemetry pipeline](./telemetry.md) or [event API](./api.md). An empty search alone says little about activity outside the retained records.

### Inspect an interval

**Event volume** counts all matching records, including results beyond the current page. Each bar shows a count for one interval. The last interval can be shorter. Times include the UTC offset when the clock changes inside the interval or a local minute repeats. Empty intervals inside the range count as zero. The desk reads the table and totals separately, so new arrivals can cause a difference. Choose **Search** again to update both.

- Start with **Busiest interval**. If several intervals tie, the desk selects the latest. Select another bar or focus the chart and use the arrow keys, Home or End. Escape returns to the busiest interval. Use **View interval totals** for exact local times and counts by outcome.
- Choose **Filter interval** to apply the selected dates to the current search. **Restore previous dates** returns one step. Both actions move keyboard focus to the beginning of the search region. To use either action, apply any pending edits first. Filtering is unavailable for a single interval or if a repeated clock time cannot be represented exactly. Use the date fields to choose a different window.
- If the totals are unavailable, use **Retry totals**. If the event table fails, use **Retry search**. Neither operation changes the records.

## Count events by group

Choose **Hunt** on the **Events** page. This form has its own filters. Check them even if the event log already shows the events you want.

1. In **Describe the events to count**, try `Count exports by actor in the last 7 days`. Choose **Apply filters**. The browser fills in the form using a [fixed set of phrases](./event-questions.md). No model or plan allowance is involved. For an unsupported question, use the fields directly.
2. Check **Action**, **Outcome**, both dates and **Count by**. Applying a question keeps the previous **Actor kind**, **Source** and **Most rows**. Set a positive interval of up to 92 days.
3. Pick up to 4 grouping fields and an optional **Time bucket**. Buckets use UTC boundaries. Leave all grouping fields unchecked and choose **No bucket** for a single total.
4. Choose **Run hunt**. **The query that ran** shows the query and its parameter values. Keep those values private. If rows were omitted, increase **Most rows** up to 500 or narrow the interval. Check any retention warning before comparing periods.

Suppose a sample account has 6 exports in a week. The **Export volume** rule looks for at least 5 successful exports by one identity within 30 minutes. A weekly total includes other outcomes unless you filtered them out. The weekly count also leaves out the spacing between exports. Use a historical review to check the rule.

### Keep filters for another shift

Choose **Save search** or **Save hunt**. Name the view, check the time window and select **Save privately**. Fixed dates preserve the instants. A rolling period moves forward when you load it. Saved views contain filters only. Results can change with late arrivals or retention.

Open **Saved searches** or **Saved hunts**, select a view and choose **Load filters**. Review the form and submit it again. **Restore last search** and **Restore last hunt** recover recent filters on the current page only. Reloading clears that shortcut.

An administrator who owns a view can share it read-only. Team members will see the filter values, including actor IDs and addresses. Check [saved views and access](./views.md) before sharing or removing access.

## Review a rule against past events

1. Open **Hunts** or follow **Historical reviews** from **Detections**. In **Rule**, select the saved rule, including a paused one. For an unsaved draft, choose **A draft rule, written as JSON** and paste one validated object into **Draft rule**. The hunt retains its rule document without adding it to the rule library.
2. Enter a whole number from 1 to 92 in **Days back** and choose **Start hunt**. The range ends when you submit. The result page updates while the worker runs. To come back later, open **Recent hunts**.
3. Check the rule version or draft, the time window, how many events were read and any warnings. A run reads up to 20,000 events for the rule's actions, starting with the earliest in the range. It stores up to 500 match groups and 10 event samples per group. Use **Show sample events** to check the subject and timing.
4. If someone needs to investigate, choose **Open a case** on that match. This creates one case and queues it for analysis. Follow [incident review](./incidents.md) to assign an owner and document the decision. A match that already has a case shows **Its case**. Use **All hunts** to return to the list.

The worker keeps completed and failed runs for 90 days from the finish time shown on the result page. Time spent waiting or running does not shorten that period. The worker removes expired runs and their matches in batches. Open a case before expiry to keep the cited samples. The case and those [event holds](./reports.md) survive expiry and case closure. Saved filters stay available. If the worker stops, cleanup resumes when it restarts. Administrators can find `retention.hunts` in **Audit log** under **Any capability**. The entry shows the cutoff and the number of runs and matches removed.

If saved rules fail to load, choose **Retry rules** under **Rule**. **Refresh** updates both the saved rules and **Recent hunts**. Both actions keep your **Days back** and draft text. If your selected rule disappears, choose another rule or a draft. You can still choose **A draft rule, written as JSON** when no saved rules are available.

A failed run cannot tell you whether anything matched. Check the rule and return to **All hunts** to try again. A row limit narrows the result to the events checked. Missing address data and timeouts can also leave gaps. Check those warnings even when the page shows no matches. Try fewer days for a smaller review. If the hunt stays queued, check **Jobs** and [worker health](./operations-runbook.md) before submitting another. If case creation reports a conflict, reload the match and open the existing case.

## Decide whether a rule should run

In **Detections**, select an **Application rule**. Rules start paused. Recent qualifying activity means the desk has seen relevant records. A match still depends on the rule conditions, timing and available context.

### Check examples

Use **Validate** to check **Rule JSON** and **Test examples** to run its synthetic cases. Check both the expected match and ordinary activity. Use **Record example results** on the latest saved version to retain a result. Examples alone do not measure coverage of your stored events.

### Save a revision

To customize a built-in rule, enter a unique key of up to 60 lowercase letters and underscores, beginning with a letter. An administrator can then choose **Save a copy**. For a custom rule use **Save version**. Test the edited examples before saving. A changed rule pauses. Use **Saved version** to inspect earlier definitions. **Discard changes** drops unsaved edits. If another person saved a revision, refresh and compare it before editing again. If your role changed, reload to see which actions are still available.

### Start or stop automatic review

Return to the latest saved version. An administrator can choose **Enable rule** once its examples pass. Automatic review starts with newly ingested events dated after activation. **Pause rule** stops new automatic evaluation.

### Create alerts from an earlier period

Use **Evaluate stored activity** only when you intend to create incident records. Check **From (local)** and **Until (local)**, up to 92 days apart. Choose **Queue evaluation** and follow the job in **Jobs**. If the same range is already queued, check that job. Check **Alerts** and **Cases** for results.

A match can also start a checklist or request a notification. See [rules and playbooks](./playbooks.md) for rule formats, examples, processing limits and automatic steps.

## Maintain reference lists

In **Reference lists**, choose the list you want to inspect. Check its values, reasons and expiration dates. The read-only `team_admins` list follows identity metadata. To correct it, update the application metadata through the team responsible for that feed.

Administrators can choose **New list**, enter a unique **List name**, choose a **Value type** and select **Create list**. Start the name with a lowercase letter and use up to 60 lowercase letters, digits or underscores. Choose the type carefully. It stays fixed. Use **Edit description** and **Save description** to clarify the list's purpose.

| Value type     | What to enter                                                                         |
| -------------- | ------------------------------------------------------------------------------------- |
| Identity       | Kind and external ID together, such as `user:sample-reviewer`                         |
| Address        | One address or CIDR block                                                             |
| Country or ASN | A two-letter country code or a decimal network number, according to the selected type |
| Email domain   | The domain alone, such as `example.org`                                               |
| User agent     | A substring, ignoring letter case                                                     |
| String         | Exact text, including letter case                                                     |

Under **Add or update an entry**, enter the **Value**. Use **Reason (optional)** to explain why it belongs here and **Expires (optional)** to set a future expiration. **Save entry** replaces both reason and expiration for an existing value. Re-enter the expiration to keep it. Expired entries stay visible and stop matching. Choose **Remove**, then **Keep** to cancel or **Confirm removal** to delete the entry. Historical reviews use the active list at evaluation time, so a later run over the same dates may differ.

## Interpret an identity

In **Identities**, enter part of a **Name or external ID**, filter by **Identity type** or **Team admin**, and choose **Search**. Under **Sort by**, choose **Highest risk** to prioritize review or **Latest update** to check a recent import. **Reset** clears the filters. To include identities with unknown team administrator status, leave **Team admin** set to **Any**.

Open the identity and check **Application access** and **Recorded memberships**. Use the external ID to search events. Use the internal **Identity ID** for [governance reviews](./governance.md). A case can link to an actor before the desk has received a profile for it.

- **Risk score** shows contributions from open alerts. Their weight halves every 14 days. Multiple rules and team administrator status can add points. When a score rises from below 50 to 50 or more, the desk records a review event. Read the evidence before deciding what happened.
- **Activity over 90 days** summarizes successful events. It takes 3 active days to establish a baseline. Check the calculation time. A missing baseline can mean that the summary has yet to run.
- **Recent open cases** lists up to 10 cases, ordered by the latest alert. Use **Cases** to find earlier or closed work. **All identities** returns to the list.

[All guides](./README.md) · [Incident review](./incidents.md) · [Rule details](./playbooks.md)
