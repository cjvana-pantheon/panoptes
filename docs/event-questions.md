# Draft event filters from a question

In **Events**, select **Hunt**. Choose an example or write a question in **Describe the events to count**. Press Enter or choose **Apply filters**. Review the editable fields before choosing **Run hunt**. The results include the exact query and its parameters.

- `Show failed sign-ins by country in the last 24 hours` selects the failed sign-in action and the failure outcome, grouped by country.
- `Count exports by actor in the last 7 days` counts exports for each actor ID.
- `Count denied reads by hour over the past 3 days` groups denied reads into hourly UTC buckets.

The browser recognizes a fixed set of phrases. Start with **Show** or **Count**, then give one event type, one grouping introduced by **by**, and a time range such as **in the last 30 minutes** or **over the past 2 days**.

| Part              | Accepted words                                                                                                                                         |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Outcome, optional | successful, failed, denied                                                                                                                             |
| Event type        | events, all events, sign-ins, sign ins, sign outs, sign-outs, exports, reads, bulk reads, deletions, role changes, account creations, provider changes |
| Group             | actor, actor id, actor kind, action, source, country, outcome, project, organization, target kind, minute, hour, day                                   |
| Time range        | Whole minutes, hours or days from one minute through 92 days                                                                                           |

Applying a question replaces the dates, action, outcome, grouping and time bucket. It keeps the actor kind filter, source and row limit. The time range includes the current minute and uses elapsed time. **From** and **Until** use local time. If a clock change makes the exact range ambiguous, set those fields manually.

Questions are limited to 160 characters. An unsupported question leaves the draft intact. Use the manual fields for combinations such as grouping by both actor and country. The question stays in the browser and clears on reload. Only a manual run sends the selected fields for counting.
