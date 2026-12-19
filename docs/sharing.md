# Developer handoff

Open a finding from [My work](workflow.md) or **Findings**. Choose **Developer handoff**. The desk prepares a draft and tracks references locally. It never signs in to a tracker, creates an issue or sends a message.

## Review and save a draft

The assigned person or an administrator can prepare an issue. Other signed-in teammates can view the ticket list and its history.

1. Choose **Issue draft** and select Markdown or JSON.
2. Review the preview. The generated title uses severity and a short internal identifier. The body includes status, first observation, a safe rule identifier and deadline when available. For an imported finding it can also include the latest reported repository, workspace, file path, line and commit. A newly received report may change these fields.
3. Use **Copy Markdown**, **Copy JSON** or **Save issue file**. The desk checks access and the revision again. If either changed, use **Refresh handoff** and review the current record. Clipboard access may require a secure browser context and permission. Saving the file also works without clipboard access.
4. Keep the file private. Repository names, file paths and commit IDs can be sensitive. Review the intended audience yourself before using any external tool.

Drafts omit the original report title, free-form description, remediation, evidence, comments, account identities and existing ticket references. The desk audits preparation with the requested format and action. It does not store a separate copy of the draft or verify what happens to the file or clipboard afterward.

## Track an existing ticket

Choose **Tickets** and **Link existing ticket**. Select the tracker, enter the existing key, choose a status and confirm.

| Tracker | Example         |
| ------- | --------------- |
| GitHub  | `demo/shop#407` |
| Jira    | `WEB-54`        |
| Linear  | `APP-81`        |

Use keys only. GitHub keys are saved in lowercase. Jira and Linear keys are saved in uppercase. No provider connection is required. The desk checks syntax and duplicate links locally. Confirm that the ticket exists in the intended tracker yourself. A finding can track up to 20 active references.

Use **Edit status** to record open, in progress, blocked or done. These are local tracking states. Marking a ticket done leaves the finding's status unchanged. Use [finding triage](workflow.md#review-a-report) to record the actual decision.

**Remove link** asks for confirmation and removes the reference from active tickets. **History** retains the ticket key, status, operator and timestamp for each addition, update and removal. Signed-in team members can read that history. It is included in [backups](recovery.md). Keep personal details out of ticket keys.

**Back to work** returns to the queue. See the [capability definitions](../packages/capabilities/src/sharing.ts) for the signed-in API contracts.
