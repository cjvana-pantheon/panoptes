# Draft a case assessment with Codex

[Operator handbook](./README.md) / [Incident review](./incidents.md) / [Access and permissions](./access.md)

Your team can use Codex to prepare a draft for a human reviewer. Sign in to the private desk with your own account. Connecting your ChatGPT plan is optional. You can review cases and other people's drafts without connecting a plan.

**Before you enable drafts**, check that the team permits the case information below to go to OpenAI using your selected ChatGPT account and workspace. A connection can pick up any eligible open case in the team queue, including another person's case. The connected account supplies the Codex allowance. The person requesting the investigation may be different.

Members and administrators can connect their own plan, set personal limits, request a review and decide on a draft. Each desk account can have one active connection at a time. A new connection starts paused. Choosing **Pause drafts** stops new attempts on your account. A request already sent can still finish and use your allowance. Other operators control their own connections.

To reuse your current login, [pair your computer](#pair-your-own-computer). For a separate profile, [sign in on this installation](#sign-in-on-the-installation). To check an existing assessment, [review the case](#review-a-case).

## What a draft includes

The desk prepares a snapshot of one case. It uses activity linked through that case's alerts and retained event samples. It can include personal names, internal service names and the words of a reviewer. Check what your team puts in notes and titles before allowing drafts.

| Part                | What Codex can receive                                                                                                                                                                                    |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Case                | Title, severity, status, verdict, whether someone is assigned, counts and UTC times for opening, updates and the latest alert                                                                             |
| Services and actors | Up to 12 linked telemetry services with names and event counts, and up to 16 actors with their categories and available user display names and roles                                                      |
| Notes and timeline  | Up to 30 changes with times, states and selected human notes and signed conclusions. The desk gives priority to the latest 4 notes and 4 conclusions. Each text excerpt can contain up to 480 characters. |
| Alerts              | Up to 12 recent alerts with rule titles and versions, summaries, severity, state, time ranges and reported and retained counts                                                                            |
| Linked events       | Up to 48 recent supported events with UTC times, actions, outcomes, actor and target categories, recognized provider names and links within this snapshot                                                 |
| Signal groups       | Up to 50 rows of counts by relative minute, action, actor category and outcome. Citations refer to these rows.                                                                                            |

The desk uses numbers within the snapshot to connect records. It leaves out database IDs, raw event payloads, network address fields, authentication fields, unrelated cases and earlier model drafts. It filters text for recognized secrets and sign-in links. It can replace text with `[redacted]`, omit a label or shorten an excerpt. Missing records, unsupported actions and sampling can also limit the assessment.

**Redaction can miss private details.** Keep credentials, access links, raw logs and unnecessary personal information out of free text. If the remaining context is unsuitable for the selected account, leave drafts paused and review the case manually. For a team-wide stop, make sure every connected operator pauses drafts. Authentication, model selection and allowance checks also contact OpenAI. Check the applicable workspace settings and [Codex authentication guidance](https://developers.openai.com/codex/auth/).

## Choose where Codex runs

Open **My Codex usage** from the account menu or open **Investigations** and expand **Usage settings**. Save your changes or choose **Discard edits** before switching connections.

| Where you want the sign-in to stay             | Choose                                                         | What must keep running                                                          |
| ---------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| This trusted installation                      | **Sign in with ChatGPT**                                       | The API service. You can close the browser after setup.                         |
| Your computer with an existing Codex CLI login | **Use a local Codex CLI instead** or **Connect this computer** | The paired terminal and the desk. No ChatGPT profile needs to move to the desk. |

Use a ChatGPT account authorized for this work with access to Codex. Neither path needs an OpenAI API key. The desk's own sign-in and your Codex sign-in are separate. The optional [model provider](models.md) key is a separate installation credential, off by default, and personal Codex drafts never use it. See [Server-side drafts](#server-side-drafts) below when an administrator enables the installation model provider.

### Sign in on the installation

The installation uses its own private Codex profile for your desk account. The supplied Compose image includes the Codex CLI. A standalone API needs Codex installed and a private profile directory configured. Codex handles the ChatGPT sign-in and renewal through its [app server](https://developers.openai.com/codex/app-server/). This authorizes the installation to use your plan. Use this option only on a machine you trust.

1. Choose **Sign in with ChatGPT**. Leave the desk tab open. Complete the prompt before the displayed expiry, within 5 minutes.
2. Follow the prompt that appears.
   - **Local API on this computer.** Choose **Open ChatGPT**. Complete the sign-in in the new tab on this machine. Check the account and workspace before approving.
   - **Supplied Docker Compose installation.** Choose **Copy code**, then **Open device sign-in**. If copying fails, select the code manually. Enter it only on the OpenAI device page for a sign-in you started. Never send it to another person. Check the account and workspace, then approve.
3. Return to the original signed-in desk session. The desk checks completion automatically. When **Your ChatGPT plan is connected** appears, choose **Review limits**. Check the allowance and select a **Draft model** while drafts are paused. Models can use your allowance at different rates.
4. Set the [usage limits](#set-usage-limits) before enabling drafts. If you switched from a paired computer, a successful sign-in replaces that pairing. **Cancel sign-in** keeps the previous pairing.

If the selected model disappears, new drafts stop. **Drafts on hold** means you enabled drafts but the desk can’t start another one. If drafts were enabled, choose **Pause drafts** first. If **Draft model** is missing, choose **Retry connection** to see available models. This updates the list without switching models, even if the old model returns. Select a **Draft model**, check the allowance and choose **Enable drafts**. Refreshing, reopening the desk or restarting the service cannot clear this hold. The check uses no draft attempts.

If the device page refuses sign-in, check whether device code sign-in is allowed for your ChatGPT account or ask the workspace administrator about its policy. The [Codex sign-in guide](https://developers.openai.com/codex/auth/) explains these settings. You can also use a permitted existing CLI login.

### Pair your own computer

For a shared desk, use [the private forward and both origin settings](shared-access.md#connect-a-computer). Keep the same two addresses for pairing, status checks and continuous use. The direct sign-in option is available only on a local desk. A restore requires a new pairing and an explicit decision to resume drafts.

#### On a local installation

Use a trusted checkout with [development dependencies](../CONTRIBUTING.md) and Codex CLI installed. Sign in to the desk in the default browser on that computer. If the desk already manages your ChatGPT profile, first [sign out of that profile](#stop-or-switch-a-connection).

1. Open **Connect this computer**, **Use a local Codex CLI instead** or **Reconnect or move to another computer**. Copy the command shown for this installation. For the default local address, run the following from the project root.

   ```sh
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 pnpm investigator --connect
   ```

2. The terminal displays a 6-character confirmation label and opens the browser. Complete pairing within 5 minutes. Check that the browser shows the intended desk. Enter the label in **Confirmation label from this computer**, then choose **Sign in with ChatGPT**. If you did not start the command or the label does not match, choose **Cancel pairing**.
3. Codex reuses your existing ChatGPT login or opens its sign-in page. Pairing replaces your earlier connection and pauses new drafts. Leave the terminal open. The connect command already watches the queue.
4. Choose **Check connection** in the desk. Look for **Connected** and **Drafts paused**. Review your limits before enabling drafts.

Use the same installation address each time. The CLI accepts an HTTPS origin or local loopback HTTP. Use the address from the desk if your port differs. The confirmation label connects the computer to the desk. It does not belong on the OpenAI device page.

| Command option              | Effect                                                                                                                                           |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pnpm investigator --check` | Checks the local Codex ChatGPT login and attempts to read plan limits. It does not request a draft or confirm the desk pairing.                  |
| `pnpm investigator --watch` | Resumes a paired computer after the terminal closes. Use the same `PANOPTES_INVESTIGATOR_ORIGIN` as before.                                      |
| `pnpm investigator --once`  | Tries one eligible team case with the current pairing and limits. This can use your allowance.                                                   |
| `pnpm investigator --smoke` | Sends a synthetic example to OpenAI with the local login. It uses your allowance independently of the desk queue, pause setting and attempt cap. |

## Server-side drafts

An installation can also draft assessments for queued open cases through the optional [model provider](models.md) instead of a personal ChatGPT plan. This path is **off by default** and makes no outbound call until an administrator mounts an OpenRouter key file into the worker and enables model use with explicit daily and monthly spending caps.

- **Routing and caps:** Server-side investigations use the `investigation` profile, which defaults to pinned routing with a fallback model list and zero-data-retention provider settings. Administrators can flip it to `auto` or adjust its caps through `models.settings_set`. Every call is bounded and reserved in `model_calls` before leaving the worker.
- **Same evidence boundary:** Server runs prepare the exact same redacted case snapshot and framed untrusted data block as Codex drafts. They never auto-close cases, close findings or trigger response actions.
- **Provenance and human review:** `investigator.list` labels each run with `runner_kind` (`codex` or `model_provider`) and `model_call_id` (linked to the spend ledger for server runs). `investigator.status` shows whether the server investigator is ready, its effective routing and queue counts. Signed-in team members still accept or dismiss every draft with `investigator.review` (`Reviewed model draft` notes are excluded from future snapshots, just like `Reviewed Codex draft` notes).
- **Independent of personal limits:** Server runs do not consume personal 24-hour Codex attempt allowances, and personal Codex runners remain available alongside server runs.

## Set usage limits

Read the two measurements separately. The attempts bar fills as you use the saved 24-hour limit. If you lower the limit below the current count, the bar stays full and the text still shows every attempt. On a managed connection, **Reported Codex allowance** shows the percentage left. The striped part marks your saved reserve. **Allowance unavailable** replaces the meter when there is no reading.

- **Draft attempts per 24 hours** accepts a whole number from 1 to 100. The default is 5. Each reserved attempt counts, including failures, retries and interruptions. The window rolls forward from each start time and spans replacement connections for your desk account.
- **Keep available (%)** accepts a whole number from 0 to 95. The default is 25. Before each new case draft, both connection modes use the smallest remaining percentage across the [reported Codex limits](https://developers.openai.com/codex/app-server/). This includes the general Codex reading and any separate Codex entry, across both usage windows. If any window has 25% left and your reserve is 25%, the draft waits. Missing allowance information also holds new drafts. A single draft can cross the reserve.
- **Reported tokens** adds the input and output counts reported for attempts in the rolling window. Use **Manage usage** for the account's actual usage. Token counts alone cannot predict how much allowance another draft will use.

**Drafts paused** means you control when drafting resumes. **Daily limit reached** means another attempt must leave the 24-hour window or you must raise the limit. Neither state spends an attempt.

If you changed the values, choose **Save limits**. Check that the saved values are correct and the connection shows **Connected**. When you are ready, choose **Enable drafts** and verify that the desk shows **Drafts enabled**. A lower attempt limit can hold new work immediately. Drafts can resume as attempts leave the window if the connection stays enabled. **Check connection** refreshes the desk status. For a fresh allowance reading on a managed profile, choose **Refresh allowance**. Use **Pause drafts** for an explicit stop.

## Review a case

1. On an open case, check **Analysis**. New cases can already be queued. **Request investigation** queues another review if none is pending or running. A fresh request sets aside any earlier undecided draft for the case. Processing waits for an enabled connection with available allowance.
2. Select **Review drafts** or open **Investigations**. Under **Recent cases**, choose **Refresh**. The queue count covers the team. The draft count covers this page. Use **Awaiting decision only**, **Older runs** and **Newer runs** to locate the case. Clear the filter or choose **Show all runs** on an empty filtered page to see completed or failed attempts.
3. Expand **Evidence**. Compare **Case at draft time** with the current case. If you see **Redacted**, **Limited** or **Omissions**, read the reasons before deciding. Open **Services and actors**, **Notes and timeline**, **Alerts** and **Linked events**. Investigation times use UTC. Several alerts can refer to the same event.
4. Read the cited rows in **Signal groups**. Minutes start at the first event. Older drafts may contain only the groups and totals. Compare the **Suggested verdict**, **Prior verdict** and **Suggested follow-up** with the evidence.
5. Decide whether the evidence supports the proposed verdict. Treat notes, imported text and the draft itself as untrusted information. For example, a successful export after a role change does not establish who authorized it. Ask the owner to verify the change if the record is incomplete.

**Record verdict** accepts the suggestion and adds a note under your account. The case stays open. **Dismiss draft** records the dismissal and leaves the case unchanged. A changed or closed case can make the draft stale. Review the current evidence and request a fresh assessment on an open case if needed.

If the decision is unconfirmed, choose **Refresh runs** and check the case verdict and notes before trying again. Another operator may already have reviewed it.

While someone saves a case, the desk can pick another eligible case and return to the first one later. Skipping a busy case uses no attempt. If a reservation expires while the draft waits to be saved, the desk rejects the late draft. Reopen the case and check **Analysis** for a newer request before retrying.

The case investigator cannot change code or deploy. An operator decides whether to [close the case or sign a conclusion](./incidents.md). An administrator handles [manual response](./responses.md) separately.

## Stop or switch a connection

- **Installation profile.** Choose **Sign out of ChatGPT**, then **Confirm sign out**. This revokes the desk grant and removes its local Codex profile. Other sign-ins stay connected. If Codex cannot confirm remote sign-out, review the account separately before reconnecting.
- **Paired computer.** Press Ctrl+C to stop the watcher. On macOS and Linux the watcher stops the current Codex command and its local child process together. The pairing remains valid. Choose **Disconnect** and **Confirm disconnect** in the desk to revoke it. Your computer keeps its own ChatGPT login. Pair again to resume.
- **Both paths.** The API requires `enabled: false` when calling `investigator.configure` with `pair`. A request to pair and enable together fails without changing the existing connection. Enable drafts separately with the revision returned by pairing. The desk grant lasts 30 days unless revoked or replaced. Signing out of the desk or closing a tab leaves a configured connection in place. An administrator changing your role, suspending access or revoking sessions and tokens clears the pairing. A new connection starts paused. Stopping one connection cannot recall a request already sent.

## What the desk retains

The desk stores your limit settings, connection state, attempt history and reported usage. Successful drafts retain the proposed assessment and evidence snapshot for review. Dismissing a draft, signing out or reaching the end of the rolling usage window does not delete that history. Treat it as internal case data. Authorized signed-in reviewers can see the expanded evidence. A service token with read access can list drafts and aggregate evidence. The list omits the expanded case snapshot for that token. Only a signed-in operator can change personal settings, request a review or record a verdict. The investigator's grant permits only usage checks, reserving work and submitting the result.

The installation keeps each managed Codex profile, its model selection and the last allowance reading in private storage outside PostgreSQL. Compose mounts that storage only in the API service. Stopping Compose retains it. A paired computer keeps a separate desk grant per origin in its private local directory. Disconnecting revokes the grant without signing the CLI out of ChatGPT. The computer reports its availability to the desk and keeps the plan percentages local. Do not copy either store to another host. See [configuration](./configuration.md) for storage and origin settings.

The draft process uses a temporary working directory and read-only execution. It disables Codex history for the run and rejects results that use tools or fail the response checks. This does not remove the desk's stored draft or determine OpenAI's retention policy. Follow the policy for the selected workspace. [Database backups](./recovery.md) include investigation records and case evidence. The backup excludes active connections and personal draft preferences. After a restore, reconnect and review your limits before resuming drafts.

### Check a draft that is still running

If **My Codex usage** shows **Draft in progress** for a managed sign-in, keep the panel open to follow the attempt. You can still type or choose **Pause drafts** during a background check. Updates wait while you edit limits. Save or discard your edits to resume them. If a refresh fails, choose **Check connection**. This reads the local status without sending a case to Codex.

Codex can report a failed draft without giving a reason. In that case the desk uses the same managed profile to check its status once. The [Codex client](https://learn.chatgpt.com/docs/app-server) reads the account, available models and allowance. This check sends no case evidence, creates no draft and uses no additional attempt. A missing model takes priority over a low allowance. Pausing, changing the settings or disconnecting cancels the effect of a late answer.

If the check cannot confirm a reason, new managed drafts wait for you. Choose **Pause drafts** to make **Retry connection** available. Use it to check the current allowance and available models. This leaves drafts paused. Review the result before you enable drafts again. The remote sign-out warning applies only after the desk has disconnected the profile here. A paired computer uses its own client and does not run the extra check.

A connection check can wait briefly while the desk saves a result. If the desk is still busy, choose **Retry** or **Check connection**. This reads the local status. It does not ask Codex for a new draft.

While you edit a limit, a connection check keeps your changes if the saved settings stay the same. If the check loses its connection, the desk disables saving until a check succeeds. If another tab saves different settings, **Check connection** loads that newer version. Review the current limits before editing them again.

If a settings reply goes missing, the desk reads your saved settings once. It hides the earlier form and checks whether a newer version exists. **Saved settings** shows the latest values, which may include changes from a second tab. If the desk cannot confirm the change, it hides the state and limits. Choose **Check connection** before making another change. This checks the local profile and reloads your limits. The desk never repeats a write, starts a draft or sends case evidence to recover a setting.

While the desk saves a pairing request, **Check connection** waits for the reply. If the reply goes missing, check the computer as well. A saved preference cannot confirm that the local client finished connecting. If you leave the page before the reply arrives, the desk closes that request. A late reply won’t switch pages. Restart pairing from that computer if needed. A paused setting stops new work. A draft already sent can still finish.

If the desk saves your change but cannot display the new values, the message under **My Codex usage** confirms the save and tells you how to reload the limits. The old form closes. A connected ChatGPT plan shows **Reserve unavailable** until the desk can read the saved percentage.

Choose **Check connection** to reload both limits. If the values are still unavailable, you can use the same button again. **Check again** under a connection error does the same thing. Neither button submits another change or requests a draft. A new edit or check clears the previous confirmation. When two tabs make changes, use the latest saved settings to verify whether drafts are enabled.

If a background check loses access or sees a change of account, the desk hides the old settings. Choose **Check connection** after access returns. The desk needs both the current profile and its limits before showing the new account. If you signed out in another tab, verify that the desk shows **No ChatGPT plan connected** before connecting again.

When you start another edit, the previous confirmation clears. If the desk rejects **Save limits**, your edits stay in the form. Review the values and choose **Save limits** again or **Discard edits**.

If you sign out in another tab, the desk checks the local profile again when a newer limits read shows the account is disconnected. A failed check hides the outdated allowance and sign-out controls. Choose **Retry** or **Check connection**. If you are still connected, a failed check keeps the last confirmed draft hold visible.

If the provider reports a limit or a missing model while the profile is busy, the desk keeps the status in private local storage. The next connection check or worker pass applies it to the same profile. That update survives an API restart and does not send the case again. The failed attempt still counts toward your 24-hour limit. Ordinary queue retries follow the delay below. A missing model requires a new selection before drafts can resume.

## Recover from a problem

| What you see                                                | What to check                                                                                                                                                                                                                                                |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| No direct sign-in button                                    | The managed option needs the configured `http://127.0.0.1` origin and port, private profile storage and no client address header. Check [installation settings](./configuration.md) or pair an approved computer instead.                                    |
| Sign-in expires or checking stops                           | Use **Retry** if polling stopped. Choose **Cancel sign-in** and start again if the prompt expired. If the desk session ended, sign back in to the desk first.                                                                                                |
| Connection changed, busy or offline                         | Save or discard edits. Use **Check connection** to read the current state. For a paired computer, check that the terminal is running against the same origin. Reconnect after grant expiry or revocation.                                                    |
| Allowance unavailable, reserve reached or no eligible model | Use **Refresh allowance** or **Retry connection** for the managed profile. Check plan access, usage and workspace policy. Pause before changing the model. For a paired CLI, run `pnpm investigator --check`.                                                |
| Failed or expired run                                       | Check the service or paired terminal. A reservation expires after 4 minutes. A recorded failure delays the next attempt by 5 minutes. During this delay the case still counts as queued.                                                                     |
| Manual retry required                                       | After 3 failures or expired reservations on one request, automatic retries stop. Open the case, correct the problem and choose **Request investigation**. The new request respects pauses, personal limits and your usage reserve. Earlier runs still count. |
| No draft after a case changed                               | Refresh the case and existing runs. Changed evidence can return an open case to the queue. Check for a pending request before requesting a new review.                                                                                                       |
| Sign-in needs renewal                                       | Choose **Sign out of ChatGPT** and reconnect the managed profile. For a paired CLI, check your local Codex login before restarting the terminal.                                                                                                             |
| The desk cannot read its Codex profile                      | Ask the operator to check [private storage](./operations-runbook.md#resolve-common-symptoms). Other accounts can keep working while cleanup waits. Keep profile files, codes and links out of [support messages](../SECURITY.md).                            |
