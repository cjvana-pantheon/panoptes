# Workspaces and shared components

Start at **Workspaces** to see how a reported package connects to apps and teams. This view is built from [CI reports](report-intake.md). It does not require access to the repository.

## Follow a component to its owners

1. Import a [sample CycloneDX file](../examples/checkout.cyclonedx.json) for two different workspaces in a disposable desk. For example, use `apps/shop` and `apps/checkout` in `demo/shop` on `main`. Link one folder to a [service](services.md).
2. Open **Component index**. Search for part of a reported label or filter for shared components. Select a label to open the **Component map** for that exact item. A version is part of the label when supplied. Focus moves to the map. The desk keeps the view buttons and filters together above the map when space allows. On short screens, **Search** and **Clear** stay just above the map. Scroll up to change the other filters.
3. Each branch of the map shows a workspace, service, owner and business impact when assigned. Select the folder name to jump to its details. **Back to map** returns focus to the same folder. When two repositories share a folder name, check the repository on that branch. **Latest inventory** opens the newest matching receipt for that workspace. Follow the branch, channel and commit in the receipt to confirm the source. The map covers the current page. Use the page controls for additional matches.
4. Return to the index or clear the filter to see other workspaces. A folder's component list also links to the same map. The current history entry retains the search on refresh. A copied page URL may omit private filter values.

## Verify a package at a specific commit

A workspace can receive several kinds of reports. For example, a team might submit a package inventory on Monday and a code review on Friday. The workspace list will show Friday's commit. To verify which commit reported a package, open its **Component map**, choose **Latest inventory** for the folder and check the branch, channel and commit on the receipt.

When you [generate production inventories](report-intake.md#generate-inventories-with-pnpm), match each package name in the file metadata to its folder at that commit. Use `.` for the repository root. Check the preview before saving. A workspace that only uses development tools can have zero production packages.

Saving an empty inventory replaces the previous package list for that repository, folder, branch and channel. Its earlier receipts stay in history. If the zero count surprises you, check the manifest, lockfile and export options first. A failed export is a reason to keep the last good inventory.

## How to read the counts

The map summarizes the workspaces on this page. A service linked to two folders counts once. The warning counts folders with no active owner and folders with at least one old inventory. A folder can contribute to both. The component index counts across pages and can report several old inventories for one folder.

Each distinct repository and folder is one workspace. The repository root is `.`. The index uses the newest received CycloneDX inventory for each repository, workspace, branch and channel. A replacement inventory changes that stream only. A package listed in multiple streams of one workspace contributes one workspace. There is no inference about dependency depth, execution or production deployment.

- **Shared** means two or more workspaces report the same label.
- A missing owner means at least one matching workspace lacks an active service owner. Service ownership and the assignee of an individual finding are independent.
- A stale inventory was received more than seven days ago. Multiple branch or channel inventories can contribute to this count.
- **Unassigned work** includes active findings with no owner or a suspended owner. **Finding owners** lists active accounts only. **Trends** counts available cases as well as findings. Open [My work](workflow.md) and choose **Unassigned** to claim a ticket.
- [Active work](workflow.md) spans the workspace's receipts. It can include work outside the selected inventory and earlier findings that still need a decision.
- Any matching deployment commit is context to review. A receipt alone cannot show which components shipped. Use [release checks](releases.md) to review evidence for a specific commit.
