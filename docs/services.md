# Service ownership

Open **Services** at `/services` to see which product each imported workspace supports. A service can group folders from different repositories. Each exact repository and folder pair has at most one current service. The match is case-sensitive, includes all branches, and treats `.` as the repository root. Assigning the root leaves child folders separate.

Use [Workspaces](workspaces.md) to follow one reported component across services.

## Set up the catalog

1. [Import a CI report](report-intake.md). Under **Unassigned workspaces**, choose **Assign workspace**. Select an existing service or **Register a new service** to assign the workspace during registration.
2. Choose a unique name of up to 80 characters and an active team account as the service owner. Set **Business criticality** and **Data sensitivity** to the product team's assessments. Choose **Unassessed** if a decision is still open.
3. Use **Add workspace** to include additional folders. For planning before the first import, **Register service** also works without a workspace.

Any signed-in member can browse. Only a signed-in administrator can change the catalog or open the owner directory. Naming an owner grants no new permissions. The service labels and owner are separate from the owners, severity and deadlines of individual findings.

## Review the evidence

Search by service, owner, repository or folder. **Needs review** includes inactive owners, unassessed labels, services without workspaces, evidence gaps and active findings with missing or inactive owners.

- **Active findings** counts distinct open, triaged or awaiting-promotion findings attached to receipts in the linked workspaces. Later imports that omit a finding leave its status unchanged. High or critical severity determines urgency. Past due uses [the current finding deadline](workflow.md).
- **Latest receipt** opens the most recently imported report. **View workspaces** shows the contributing folders, report branch, commit and receipt time. Use **View findings**, **View past due** or **CI history** to review that exact repository and workspace. The findings view can include historical statuses.
- Each evidence gap represents one workspace. A gap appears if there is no Issues v1, OpenGrep or SARIF receipt, or if the latest one skipped entries, contained no issues or arrived more than seven days ago. A newer CycloneDX receipt updates the latest receipt time and leaves issue evidence unchanged. A recent receipt is evidence for its own input. It cannot establish coverage of every tool, branch or commit.

## Change ownership

Use **Edit service** to replace an inactive owner before adding more workspaces. **Remove workspace** releases just one mapping for reassignment. **Archive** releases them all and reserves the service name. Imported reports, finding history and past mappings are retained. Choose **Archived** then **Restore service** to confirm an active owner. Explicitly add the desired workspaces again.

Changes are audited. Changes to an existing service require its current revision. If another administrator has already changed the service or assigned the workspace, cancel the dialog, refresh, review the current mapping and retry.

If your access changes while you're editing, the desk can refuse the save. The editor closes the owner directory and shows a single notice. Choose **Reload page** to refresh your permissions and see the saved catalog. The rejected change is discarded. **Cancel** closes the notice without reloading.
