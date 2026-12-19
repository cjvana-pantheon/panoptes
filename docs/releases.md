# Release checks

Use **Release checks** at `/releases` to compare an exact candidate commit with an explicit baseline for one repository, workspace and release branch. Checks read [existing CI receipts](report-intake.md), including the inventory receipts the optional [repository scanner](scanning.md) files, when a policy names its channel `scanner` as a stream. They do not run a scanner, verify a Git commit, change findings, publish a status or deploy code. Trust the people and jobs allowed to supply reports. Source labels and hashes are assertions by the submitter.

## Set up a policy

1. Import the baseline reports with the full commit hash, baseline branch and intended workspace. Use `.` for the repository root. Keep a consistent channel for each job.
2. As a signed-in administrator, choose **New policy**. Set the exact repository, workspace and release branch, then specify the baseline branch and its 40 or 64 character commit hash. The baseline branch may differ from the release branch.
3. Select the lowest severity that should block a new finding. Require one to four distinct pairs of format and channel. Include at least one Issues v1, OpenGrep JSON or SARIF report. CycloneDX can require delivery of component inventory.
4. Select **Preview policy**. Matching is case-sensitive except that hashes are normalized to lowercase. If several reports match a commit and channel, the latest matching receipt wins. A missing report, skipped results, an entry count mismatch or an empty inventory prevents activation. Zero issues in a complete issue report is valid.
5. Select **Activate version**. The server rechecks the administrator, prior revision and baseline receipts before saving. The receipts are pinned by ID. A later upload for the baseline hash cannot silently change this revision.

Use **Revise** to change the report list, threshold or baseline. **Retire** stops new checks under that policy. Each activation and retirement advances the version. Update the version pinned in CI only after reviewing the change. A retired policy can be revised and activated again. Policy data remains local.

## Check a candidate

Import reports for a different full commit hash on the exact release branch. Select **Check commit**, enter its hash and select **Run check**. A member can evaluate and inspect decisions. Editing policies requires a signed-in administrator.

| Result     | Meaning                                                                                                                                  |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Pass       | All required reports are complete and no new finding blocks.                                                                             |
| Blocked    | All reports are complete and at least one new finding meets the threshold without a valid disposition.                                   |
| Incomplete | A report is missing, has skipped results, has inconsistent entries or is an empty component inventory. Counts cover complete pairs only. |

A new finding has an identity absent from the pinned issue reports. Checks count a finding once across required channels and use its highest reported severity per commit. Existing findings stay visible, including severity increases. They do not count as new. Omitted findings remain in the system. A clean report only describes the submitted evidence.

A recorded fix at or after the latest observation or a documented false positive can exclude a finding at the matching severity. A [timed exception](workflow.md) must be approved, unexpired and match the finding's severity, decision time and reason. The cutoff applies even before background expiry runs. Pending, expired or unmatched risk approvals cannot excuse a new finding. Open, triaged and awaiting-promotion findings remain eligible to block.

**Review this severity** means a false-positive decision cannot clear this finding at the severity on the receipt. Open the finding and compare **Reviewed severity** with the current level and the candidate. The queue status stays in place. If the evidence still supports the decision and the levels now under review match, select **False positive**, give a new reason and save. Otherwise choose an appropriate active status. Run a new check. A disposition at one level cannot clear a different level on another commit.

On upgrade, the desk uses only an original, unambiguous review recorded at the resolution time. Older reconstructed or unmatched records show **Not recorded** and require review before they can clear a blocking finding.

**View decision** shows the original counts, comparison, receipt links and finding links. **Refresh** reads current policy and evidence state. A changed revision, newer matching candidate report or changed disposition can mark an older decision **Stale**. The saved decision never changes. Run a fresh check immediately before release. Each evaluation records a new decision, including retries. If the response is interrupted, check history.

## Check a CI revision on the API host

Use the installed desk on the trusted API host. The [disposable runners](runners.md) only validate the product in an isolated environment. Their loopback addresses reach their own temporary services. Leave the real release token, reports and release history on the trusted host. A signed-in administrator can open **API tokens**, select **Create token** and set **Purpose** to **Check releases**. Use the exact repository, workspace and release branch from the policy and choose a short expiry. This token can only evaluate releases for that source.

Keep check and import jobs separate. Give each its own token via the protected `CI_REPORT_TOKEN` environment variable in that job. A release token cannot upload reports. Keep tokens out of command arguments, untrusted builds, shared runners, shell tracing and logs.

```sh
pnpm --silent release:check --repo demo/shop --workspace apps/site \
  --branch main --commit "$SOURCE_COMMIT" --version 1 --json
```

The command uses only `127.0.0.1` on port `58080`. Use `--port` for another local API port. Omit `--json` for a human-readable summary. Use `pnpm release:check --help` for usage. JSON output includes the decision ID, exact commit hashes, version, outcome, counts and required report positions in policy order. A failed request returns a short code. Read stdout separately from package manager diagnostics.

| Exit | Action                                                                           |
| ---- | -------------------------------------------------------------------------------- |
| 0    | The specified revision passed for this commit.                                   |
| 1    | Stop. Check arguments, local service, authorization or response.                 |
| 2    | Stop. Inspect the blocking findings.                                             |
| 3    | Stop. Supply complete evidence or review the missing, changed or retired policy. |

For the local command, set `SOURCE_COMMIT` to the full hash from the trusted build record. Confirm it matches the imported reports. Never substitute the current branch head for an earlier build. Require exit 0 for every applicable workspace. The local REST equivalent is `POST /api/v1/capabilities/releases.evaluate` with `repository`, `workspace`, `branch`, `commit_sha` and a numeric `version`. Read-only clients can use `releases.history` and `releases.get` with the decision ID in `id`.
