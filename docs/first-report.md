# Review your first CI report

[Operator guides](./README.md) / First report

Open **Rundown** and choose the **Trends** tab after [signing in](setup.md#sign-in-and-add-people) as an administrator on a fresh test installation of Panoptes. Use fictional data throughout. You can preview without saving. The remaining steps create shared records and a release policy. No external connection or ChatGPT plan is needed.

## Import the checkout example

Start at **Source**. During the import, use the step labels to distinguish a temporary **Preview** from a saved **Receipt**. The example alone leaves the workspace unchanged.

1. Under **Connect your first workspace**, choose **Import a report**. You can also open **Code**, then **CI reports**, or choose **Import report** on an empty **Rundown**.
2. Choose **Try an example** and **Issues v1**. Expect 2 issues, 0 duplicates and 0 skipped. This preview uses `orchard/storefront` and leaves the import form unchanged.
3. Select **Download example**, then **Back to import**. The same [checkout file](../examples/checkout.issues.json) ships in the repository.
4. Fill in the source below. Use **Choose a file** under **Report file** to select `checkout.issues.json`.

| Field                     | Value                                      |
| ------------------------- | ------------------------------------------ |
| Repository                | `demo/shop`                                |
| Workspace folder          | `apps/checkout`                            |
| Branch                    | `main`                                     |
| Report channel (optional) | Leave blank to use `Checkout review`       |
| Full commit SHA           | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |

Choose **Preview report**. Verify the counts and source, then **Import report** and **View saved receipt**. Check the workspace, full commit and channel. You can reopen the receipt from **Import history**. See [CI reports](report-intake.md) for other formats.

## Review and route one finding

1. In the receipt, open **Checkout review / order-retention**. Check the high severity and expand **Location**. The example points to `apps/checkout/src/orders.ts` at line 23.
2. Under **Triage**, choose **Triaged** for **New status**. Enter a **Reason** such as "Review the retention period with the checkout owner." Choose **Save status**. The finding stays active.
3. Open **My work**, then **Workflow rules** and **New rule**. Name it `Checkout review`. Set **Record type** to **Finding**, **Repository** to `demo/shop` and **Reported rule ID** to `ci:order-retention`. Use the ID shown under **Report details**, including the `ci:` prefix. Choose your account under **Assign owner**.
4. Choose **Preview rule**. Expect 1 active match. If the count differs, check the conditions before proceeding. Choose **Activate rule**. After the worker runs, select **Refresh** and look for **Applied 1 time**.
5. If the count stays at zero, [check the worker](setup.md#check-the-installation). Once the [rule](workflow.md#route-work) has applied, choose **Retire** and **Confirm retirement** to stop future matches. Under **Queue**, choose **Mine**. The assignment remains.

Open the ticket. Choose **Developer handoff**, then **Issue draft**. Select **Markdown** under **Issue format**, review the path, line and commit, then choose **Save issue file**. This saves a local draft. It sends nothing to a tracker. Keep the file private. See [developer handoff](sharing.md) for tracking an existing issue.

## Compare two commits

Use the same example twice to see the difference between missing evidence and unchanged findings.

1. Open **Release checks** and choose **New policy**. Use the same repository and folder. Set **Release branch** and **Baseline branch** to `main`. Paste the first hash above into **Baseline commit SHA**.
2. Set **Block new findings at or above** to `high`, **Format 1** to **Issues v1** and **Channel 1** to `Checkout review`. Choose **Preview policy** and **Activate version 1**.
3. Choose **Check commit**. Set **Candidate commit SHA** to `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` and choose **Run check**. Expect **Incomplete** because the candidate has no receipt.
4. Close the decision. Return to **CI reports** and import the same file with the original source values, changing only **Full commit SHA** to the candidate hash. Preview and save it.
5. Return to **Release checks**. Run **Check commit** again with the candidate hash. Open **Baseline receipt** and **Candidate receipt** to verify the two hashes.

Expect **Pass** with 2 existing findings and 0 new, blocking or omitted findings. Both findings remain active. This commit passed version 1 because it introduced no new finding that met the threshold. A [release check](releases.md) records a local decision and leaves deployment to your team.

[Review roles and permissions](access.md) or [return to the operator guides](./README.md).
