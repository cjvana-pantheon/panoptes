# Review a case and prepare a handoff

Open **Cases**, select a case and choose **Sections** and then **History and handoff**. Members and administrators can review the history and sign a conclusion in a web session. A worker, API token or investigation draft cannot sign.

## Move around the case

The **Sections** button beside **Back to cases** opens a list of destinations. Choose the summary, tasks, people, alerts, findings, analysis, notes, handoff or event timeline. Focus moves to that heading. Press Tab to continue through its controls. Escape closes the list and returns to **Sections**. On a wide page, **Tasks**, **Alerts**, **Notes** and **History** are also available directly.

Moving within the page preserves unfinished notes and tasks. It does not add a stop to browser history. **Back to cases** leaves the record and restores your previous queue when available. Save any drafts first.

## Check the evidence

- The summary counts linked alerts, distinct retained events, notes, completed tasks, accepted investigation runs and approvals. One event can occur in several alerts. Alerts may also count more activity than the retained sample. Use the separate event timeline on the same page to inspect that sample.
- **History filter** narrows the oldest-first list. Choose notes or tasks for their full local text. Use **Later entries** and **Earlier entries** to follow changes to a record. **Refresh history** returns to the first page of that filter.
- After you change an owner, add a note or update a checklist, the case and its history refresh in sequence. Wait for **Loading case history** to clear. The previous entries may stay visible. Filters, paging, signing and downloads resume when the new history arrives. Your selected filter stays in place and returns to its first page.
- Read the history from top to bottom. The connected icons identify the kind of change. The text gives the decision and its author when known. Check the event timeline separately for retained activity.
- Each change uses the time reported by its source. The app shows local time. The handoff uses UTC. A person is identified locally only where the original record establishes attribution. Earlier case authors are never assumed to have made later edits.
- **Reconstructed** marks history available when the ledger was installed. Dated facts keep their original timestamps. Previously mutable states without a known transition time are snapshots taken during the upgrade. Missing intermediate changes cannot be recovered.
- An accepted draft, a completed [checklist](playbooks.md) or a recorded proposal approval is distinct from a signed conclusion. Recorded approvals show what was decided at the time. Check **Response** for the current status and deadline.

## Sign a conclusion

Choose **Write conclusion**, select an assessment, and write up to 2,000 characters. Keep sensitive details out of the text. Review the case before choosing **Sign conclusion**. This stores your account, the server time, the assessment and your words as a permanent local entry. The action leaves case status, verdict, tasks and response decisions unchanged.

If another change arrives before you sign, use **Refresh history**. Review the new entries and choose **Continue conclusion**. An unfinished draft is held in the current page only. Cancel or leave the page to discard it. To correct a signed entry, sign a further conclusion. The latest one appears in the summary, along with a warning about later changes. Earlier entries remain under **Signed conclusions**.

## Download a redacted handoff

Choose **Download JSON** for structured data or **Download Markdown** for a readable report. Each file covers one case and every recorded change across all pages and filters. A handoff can be unsigned. The file marks that condition and includes the date and category of any signed assessment. It also includes totals, states, timestamps, actor types and reconstruction markers. Record numbers group related changes within that file. The case reference is a shortened hash of the case ID.

The report leaves out all operator text, names, account IDs, target identifiers, event records, network addresses, model text, provider fields and case titles. Dates and counts can still be sensitive. Review the file before sharing it. Nothing is sent automatically.

If the case changed, refresh and review before trying again. A history above 2,000 entries remains available in the app. Both downloads are disabled to avoid handing off an incomplete record.
