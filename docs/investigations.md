# Draft a case assessment with your AI provider

[Operator handbook](./README.md) / [Incident review](./incidents.md) / [Access and permissions](./access.md) / [Model providers](./models.md)

Your team can draft read-only incident assessments for human reviewers using whichever AI provider fits your security posture:

- **Server-side team drafting (`/models`):** Configure **OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, **local Ollama**, **local llama.cpp**, or a **LiteLLM AI gateway** under **Settings -> Models & budget** with a transactional micro-dollar spend ledger and hard daily/monthly caps. No ChatGPT Codex account is required. See [Server-side drafts](#server-side-drafts).
- **Paired local workstation runner (`pnpm investigator`):** Run drafts from your own workstation using **OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, **local Ollama**, **local llama.cpp (`llama-server`)**, **LiteLLM AI gateways** (`--litellm-url`, optional `--api-key-helper`), or optional **ChatGPT Codex CLI** (`pnpm investigator --connect --provider <provider>`). Credentials stay on your workstation. See [Pair your own computer](#pair-your-own-computer).
- **ChatGPT Codex (optional):** On a trusted local installation, you can optionally sign in with a ChatGPT Codex plan directly on the desk. See [Sign in on the installation](#sign-in-on-the-installation).

Sign in to the private desk with your own account. Connecting any AI provider or ChatGPT plan is completely optional. You can investigate cases and review other people's drafts without connecting a provider.

**Before you enable drafts**, check that the team permits the redacted case snapshot below to go to your chosen AI provider (or use local Ollama or local llama.cpp for zero cloud egress). A personal runner connection can pick up any eligible open case in the team queue, including another person's case. The connected account supplies the personal runner quota or API key, while the person requesting the investigation may be different.

Members and administrators can connect a personal runner, set personal 24-hour attempt limits, request a review and decide on a draft. Each desk account can have one active personal connection at a time. A new connection starts paused. Choosing **Pause drafts** stops new attempts on your account. A request already sent can still finish. Other operators control their own connections.

To configure shared team providers on the server, see [Server-side drafts](#server-side-drafts). To run drafts from your own computer with any of the 7 supported providers, [pair your own computer](#pair-your-own-computer). For an optional local ChatGPT Codex profile on the installation, [sign in on the installation](#sign-in-on-the-installation). To check an existing assessment, [review the case](#review-a-case).

## Check server progress

Read `investigator.status` or `investigator.list` for the active `blocker` (mirroring `unavailable_reason`: `switched_off`, `zdr_not_enforced`, `key_missing`, `profile_held`, or `budget_exceeded`), separate queue counts (`ready_queued`, `delayed_retries`, `manual_retry_required`, `active_server_runs`, and `drafts_awaiting_review`, plus the backward-compatible `queued` sum), and recent sanitized `failure_breakdown` counts over up to 25 recent attempts. Each run correlates with `model_calls` via `model_call_id` to report sanitized `failure_category`, `model_call_outcome`, `model_latency_ms`, and `model_cost_micros` without ever storing or displaying raw provider prompts or responses. Inspect whether failures occurred on the wire (`wire_not_json`, `wire_schema`) versus local validation after a settled model call (`citation_out_of_range`, `verdict_unsupported`, `prose_redacted_empty`) before requesting another attempt.

Drafts should explain the strongest supported observation, a competing explanation and one check for a reviewer. Server normalization strips benign formatting quirks (light markdown emphasis, inline backticks around action or field names, headings, and leading bullet markers) into plain prose sentences before redaction while still failing closed on NUL bytes, credentials redacted to empty prose, out-of-range citations, and unsupported `true_positive` or `benign` verdicts with empty `evidence`. A server retry after an invalid result on unchanged evidence requests shorter, strictly formatted prose. It receives no rejected text. A case without signals can only receive a draft that needs more data.

To verify prompt framing, normalization, fail-closed guards, latency, and cost metrics completely offline at zero spend, run `pnpm eval:investigator`. For the broader 30-case labeled synthetic triage benchmark (`bench-01` through `bench-30`, separating deterministic zero-LLM fixture invariants from pluggable scripted model profiles tagged `live_model_verified: false` across true positives, benign operations, abstention, duplicate alerts, stale mid-run mutations, and adversarial fail-closed guards), run `pnpm benchmark:triage` (or `npx tsx scripts/benchmark-triage.ts --json`). Scripted profiles measure harness enforcement and benchmark sensitivity offline at zero spend; measuring real provider accuracy still requires an authorized live model evaluation run.

## Red-team drafts use a separate queue

[Red-team agent runs](redteam.md#probe-and-model-safety) use the worker's existing provider credentials, profile/ZDR rules, redaction, and global spend ledger, plus a workflow budget reserved against the exact prepared call. They are separate from case investigation attempts and personal workstation runners. Inspect their workflow in **Pentests -> Red team** and delegated activity in **Jobs**; case investigation counters do not describe that queue.

The worker publishes the redacted draft, evidence, reconciled workflow spend, and job completion together after checking its current lease. A lost lease cannot publish a late draft. If ledger settlement fails, durable billing metadata retains the charge for retry without repeating the model request. Drafts remain untrusted human-review material and never dispatch target requests or execute proposed actions themselves.

## What a draft includes

The desk prepares a snapshot of one case. It uses activity linked through that case's alerts and retained event samples. It can include personal names, internal service names and the words of a reviewer. Check what your team puts in notes and titles before allowing drafts.

| Part                | What the configured AI provider can receive                                                                                                                                                               |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Case                | Title, severity, status, verdict, whether someone is assigned, counts and UTC times for opening, updates and the latest alert                                                                             |
| Services and actors | Up to 12 linked telemetry services with names and event counts, and up to 16 actors with their categories and available user display names and roles                                                      |
| Notes and timeline  | Up to 30 changes with times, states and selected human notes and signed conclusions. The desk gives priority to the latest 4 notes and 4 conclusions. Each text excerpt can contain up to 480 characters. |
| Alerts              | Up to 12 recent alerts with rule titles and versions, summaries, severity, state, time ranges and reported and retained counts                                                                            |
| Linked events       | Up to 48 recent supported events with UTC times, actions, outcomes, actor and target categories, recognized provider names and links within this snapshot                                                 |
| Signal groups       | Up to 50 rows of counts by relative minute, action, actor category and outcome. Citations refer to these rows.                                                                                            |

The desk uses numbers within the snapshot to connect records. It leaves out database IDs, raw event payloads, network address fields, authentication fields, unrelated cases and earlier model drafts. It filters text for recognized secrets and sign-in links. It can replace text with `[redacted]`, omit a label or shorten an excerpt. Missing records, unsupported actions and sampling can also limit the assessment.

**Redaction can miss private details.** Keep credentials, access links, raw logs and unnecessary personal information out of free text. If the remaining context is unsuitable for an external provider, use local Ollama or local llama.cpp for zero egress or leave drafts paused and review the case manually. For a team-wide stop, disable server model use in **Settings -> Models & budget** and make sure every connected operator pauses personal drafts.

## Choose your AI drafting provider

Open **My draft usage** from the account menu or open **Investigations** and expand **Usage settings**. Save your changes or choose **Discard edits** before switching connections.

| Provider path                                                | Supported providers                                                                                 | Where credentials live                                                                                                                            | What must keep running                                  |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| **Server-side team drafting** (`/models`)                    | OpenRouter, Anthropic, OpenAI, Google Gemini, Ollama (local), llama.cpp (local), LiteLLM gateway    | Server-side `0400` key file or AES-256-GCM encrypted vault (`model_provider_secrets`), an OIDC broker for LiteLLM, or none for Ollama / llama.cpp | The Panoptes worker service. No workstation stays open. |
| **Paired local workstation runner** (`pnpm investigator`)    | OpenRouter, Anthropic, OpenAI, Google Gemini, Ollama (local), llama.cpp, LiteLLM gateway, Codex CLI | Your workstation (`PANOPTES_*_KEY_FILE`, local `*_API_KEY` env var, local Ollama, local llama-server, or Codex CLI)                               | The paired terminal and the desk.                       |
| **ChatGPT Codex (optional)** on a trusted local installation | ChatGPT Codex plan                                                                                  | Private local API storage outside PostgreSQL                                                                                                      | The API service. You can close the browser after setup. |

Every path sends the exact same redacted `CaseEvidence` snapshot, enforces `briefSchema` citation and prose validation (`redactBriefProse`), disables tool execution, and labels every output as a **Draft** for human review. The desk's own sign-in and your AI provider credentials are separate.

## Server-side drafts

An installation can draft assessments for queued open cases centrally through the optional [model provider](models.md) in **Settings -> Models & budget** (`/models`) instead of a personal workstation or ChatGPT plan. This path supports all 7 providers (**OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, **local Ollama**, **local llama.cpp**, and a **LiteLLM gateway**), starts **off by default**, and makes no outbound call until an administrator configures a provider (via a `0400` key file, the AES-256-GCM encrypted UI vault, or a local Ollama / llama.cpp endpoint) and enables model use with explicit daily and monthly spending caps.

- **Routing and caps:** Server-side investigations use the `investigation` profile, which defaults to pinned routing with zero-data-retention guardrails (`provider.zdr: true`, `provider.data_collection: "deny"`, OpenAI `store: false`, or local zero-egress Ollama / llama.cpp). Administrators can adjust providers, models, and caps in **Settings -> Models & budget** or through `models.settings_set`. Every call is bounded and reserved in `model_calls` before leaving the worker.
- **Same evidence boundary:** Server runs prepare the exact same redacted case snapshot and framed untrusted data block as local runner drafts. They never auto-close cases, close findings or trigger response actions.
- **Provenance and human review:** **Investigations** and **Cases** display **Server AI** for server-side runs (`runner_kind: 'model_provider'`) with `model_call_id` linked to the spend ledger, and **Local runner** for paired workstation or optional Codex runs (`runner_kind: 'codex'`). `investigator.status` shows whether the server investigator is ready, its effective routing and queue counts. Signed-in team members still accept or dismiss every draft with `investigator.review` (`Reviewed model draft` notes are excluded from future snapshots, just like `Reviewed Codex draft` notes).
- **Independent of personal limits:** Server runs do not consume personal 24-hour runner attempt caps, and paired local runners remain available alongside server runs. Server-side model keys are separate installation credentials, off by default, and personal workstation runners never use them.

### Pair your own computer

For a shared desk behind any [access gateway](access-gateways.md), use [the private forward and both origin settings](shared-access.md#connect-a-computer). Keep the same two addresses for pairing, status checks and continuous use. The direct ChatGPT Codex sign-in option is available only on a local desk. A restore requires a new pairing and an explicit decision to resume drafts.

#### On a local installation

Use a trusted checkout with [development dependencies](../CONTRIBUTING.md). Sign in to the desk in the default browser on that computer. If the desk already manages a local ChatGPT Codex profile, first [sign out of that profile](#stop-or-switch-a-connection).

1. Open **Connect this computer**, **Pair a local AI runner instead** or **Reconnect or move to another computer**.
2. Choose your **Personal draft provider** (`OpenRouter`, `Anthropic Claude`, `OpenAI`, `Google Gemini`, `Ollama (local)`, `llama.cpp (local)`, `LiteLLM (AI Gateway)`, or `ChatGPT Codex CLI`) and a **Model**. Only LiteLLM needs one, because a gateway has its own names. The desk updates the command live.
3. Supply your local provider credential on your workstation without persisting it to disk or logs:
   - **OpenRouter:** `PANOPTES_OPENROUTER_KEY_FILE` (`0400` file) or `OPENROUTER_API_KEY`
   - **Anthropic:** `PANOPTES_ANTHROPIC_KEY_FILE` (`0400` file) or `ANTHROPIC_API_KEY`
   - **OpenAI:** `PANOPTES_OPENAI_KEY_FILE` (`0400` file) or `OPENAI_API_KEY`
   - **Google Gemini:** `PANOPTES_GEMINI_KEY_FILE` (`0400` file) or `GEMINI_API_KEY`
   - **Ollama (local):** No API key required. Defaults to `http://127.0.0.1:11434` (override with `--ollama-url` or `PANOPTES_OLLAMA_BASE_URL`).
   - **llama.cpp (local `llama-server`):** No API key required by default. Defaults to `http://127.0.0.1:8080` (override with `--llamacpp-url` or `PANOPTES_LLAMACPP_BASE_URL`). When `llama-server --api-key` is enabled, set `PANOPTES_LLAMACPP_KEY_FILE` (`0400` file) or `LLAMACPP_API_KEY`.
   - **LiteLLM gateway:** `PANOPTES_LITELLM_KEY_FILE` (`0400` file), `--api-key-helper` or `LITELLM_API_KEY`, in that order. The gateway's host has to be in `PANOPTES_LITELLM_ALLOWED_HOSTS`, and a gateway with a private address also needs `PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true`.
   - **ChatGPT Codex CLI (optional):** Uses your local `codex` CLI ChatGPT login; no API key required.
4. Run the generated command from the project root. Examples for the default local address:

   ```sh
   # OpenRouter
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     pnpm investigator --connect --provider openrouter --model anthropic/claude-sonnet-5.5

   # Anthropic Claude
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     pnpm investigator --connect --provider anthropic --model anthropic/claude-sonnet-5.5

   # Local Ollama (zero cloud egress, no API key required)
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     pnpm investigator --connect --provider ollama --model ollama/llama3.2

   # Local llama.cpp llama-server (zero cloud egress, json_schema grammar, optional --api-key)
   llama-server -m /models/qwen2.5-coder-7b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8080
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     pnpm investigator --connect --provider llamacpp --llamacpp-url http://127.0.0.1:8080

   # LiteLLM gateway, with a program that prints a short-lived key
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     PANOPTES_LITELLM_ALLOWED_HOSTS=gateway.example.com \
     pnpm investigator --connect --provider litellm \
     --litellm-url https://gateway.example.com --model review-standard \
     --api-key-helper /usr/local/bin/gateway-key

   # Optional ChatGPT Codex CLI
   PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080 \
     pnpm investigator --connect --provider codex
   ```

5. The terminal displays a 6-character confirmation label and opens the browser. Complete pairing within 5 minutes. Check that the browser shows the intended desk. Enter the label in **Confirmation label from this computer**, then choose **Confirm pairing**. If you did not start the command or the label does not match, choose **Cancel pairing**.
6. The runner verifies your selected provider (or completes local ChatGPT Codex login when `--provider codex` is selected). Pairing replaces your earlier connection and pauses new drafts. Leave the terminal open. The connect command already watches the queue.
7. Choose **Check connection** in the desk. Look for **Connected** and **Drafts paused**. Review your limits before enabling drafts.

The zero data retention attestation in **Settings -> Models & budget** covers server calls only. Before you connect a LiteLLM gateway from your computer, check that it keeps no prompts. The runner prints a reminder.

Use the same installation address each time. The CLI accepts an HTTPS origin or local loopback HTTP. Use the address from the desk if your port differs. When `--provider` is omitted, the CLI checks `PANOPTES_INVESTIGATOR_PROVIDER` and defaults to `codex` for backwards compatibility with existing scripts.

| Command option                                            | Effect                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pnpm investigator --check --provider <id>`               | Verifies credentials and endpoint reachability for the selected provider without spending a draft attempt or confirming desk pairing.                                                                                                                                                                                                                  |
| `pnpm investigator --smoke --provider <id>`               | Sends a synthetic example through the selected provider and validates the returned brief against `briefSchema` and `redactBriefProse` independently of the desk queue.                                                                                                                                                                                 |
| `pnpm investigator --once --provider <id>`                | Tries one eligible team case with the current pairing and 24-hour attempt cap.                                                                                                                                                                                                                                                                         |
| `pnpm investigator --watch --provider <id>`               | Resumes a paired computer after the terminal closes. Use the same `PANOPTES_INVESTIGATOR_ORIGIN` (and `PANOPTES_INVESTIGATOR_BROWSER_ORIGIN` on a shared desk) as before.                                                                                                                                                                              |
| `--model <model-id>` / `PANOPTES_INVESTIGATOR_MODEL`      | Overrides the default model for `openrouter`, `anthropic`, `openai`, `gemini`, `ollama`, or `llamacpp`. Required for `litellm`, unless `PANOPTES_LITELLM_MODEL` is set.                                                                                                                                                                                |
| `--ollama-url <url>` / `PANOPTES_OLLAMA_BASE_URL`         | Sets the Ollama endpoint URL (loopback `http://127.0.0.1:11434` by default; private LAN or remote HTTPS require explicit opt-in flags).                                                                                                                                                                                                                |
| `--llamacpp-url <url>` / `PANOPTES_LLAMACPP_BASE_URL`     | Sets the llama.cpp (`llama-server`) endpoint URL (loopback `http://127.0.0.1:8080` by default; private LAN `PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK=true` or remote HTTPS `PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS=true` require explicit opt-in).                                                                                                        |
| `--litellm-url <url>` / `PANOPTES_LITELLM_BASE_URL`       | Sets the LiteLLM gateway address. The host has to be in `PANOPTES_LITELLM_ALLOWED_HOSTS`.                                                                                                                                                                                                                                                              |
| `--api-key-helper <path>` / `PANOPTES_LITELLM_KEY_HELPER` | Runs a program that prints the gateway key, for `litellm` only. The path is absolute and may be a link. The program has to belong to you or root, and nobody else may be able to write to it. It gets `HOME`, `PATH` and a few other basic variables, but no key or setting of this shell, and has 30 seconds. The key is kept in memory for a minute. |

### Sign in on the installation

On a trusted local installation, **ChatGPT Codex (optional)** lets you keep a separate private Codex profile on the API host instead of using server-side model providers or a paired workstation runner. The supplied Compose image includes the Codex CLI. A standalone API needs Codex installed and a private profile directory configured. Codex handles the ChatGPT sign-in and renewal through its [app server](https://developers.openai.com/codex/app-server/). This authorizes the installation to use your ChatGPT plan. Use this option only on a machine you trust.

1. In the **ChatGPT Codex (optional)** panel, choose **Sign in with ChatGPT**. Leave the desk tab open. Complete the prompt before the displayed expiry, within 5 minutes.
2. Follow the prompt that appears.
   - **Local API on this computer.** Choose **Open ChatGPT**. Complete the sign-in in the new tab on this machine. Check the account and workspace before approving.
   - **Supplied Docker Compose installation.** Choose **Copy code**, then **Open device sign-in**. If copying fails, select the code manually. Enter it only on the OpenAI device page for a sign-in you started. Never send it to another person. Check the account and workspace, then approve.
3. Return to the original signed-in desk session. The desk checks completion automatically. When **Your ChatGPT plan is connected** appears, choose **Review limits**. Check the allowance and select a **Draft model** while drafts are paused. Models can use your allowance at different rates.
4. Set the [usage limits](#set-usage-limits) before enabling drafts. If you switched from a paired computer, a successful sign-in replaces that pairing. **Cancel sign-in** keeps the previous pairing.

If the selected model disappears, new drafts stop. **Drafts on hold** means you enabled drafts but the desk cannot start another one. If drafts were enabled, choose **Pause drafts** first. If **Draft model** is missing, choose **Retry connection** to see available models. This updates the list without switching models, even if the old model returns. Select a **Draft model**, check the allowance and choose **Enable drafts**. Refreshing, reopening the desk or restarting the service cannot clear this hold. The check uses no draft attempts.

If the device page refuses sign-in, check whether device code sign-in is allowed for your ChatGPT account or ask the workspace administrator about its policy. The [Codex sign-in guide](https://developers.openai.com/codex/auth/) explains these settings. You can also configure any of the 7 providers in **Model providers** (`/models`) or pair a local workstation runner.

## Set usage limits

Read the two measurements separately. The attempts bar fills as you use the saved 24-hour limit. If you lower the limit below the current count, the bar stays full and the text still shows every attempt. On a managed ChatGPT Codex connection, **Reported Codex allowance** shows the percentage left. The striped part marks your saved reserve. **Allowance unavailable** replaces the meter when there is no reading.

- **Draft attempts per 24 hours** accepts a whole number from 1 to 100. The default is 5. Each reserved attempt counts, including failures, retries and interruptions. The window rolls forward from each start time and spans replacement connections for your desk account. This cap applies to every personal runner provider (`openrouter`, `anthropic`, `openai`, `gemini`, `ollama`, `llamacpp`, `litellm`, and `codex`).
- **Keep available (%)** accepts a whole number from 0 to 95. The default is 25. For ChatGPT Codex connections, both managed and local CLI modes check the smallest remaining percentage across the [reported Codex limits](https://developers.openai.com/codex/app-server/) before starting a draft. If any window is at or below your reserve, or allowance data is unavailable, the draft waits. API key, local Ollama, local llama.cpp, and LiteLLM runners honor your 24-hour attempt cap directly (and server-side `/models` drafts enforce the installation's micro-dollar daily/monthly caps).
- **Reported tokens** adds the input and output counts reported for attempts in the rolling window.

**Drafts paused** means you control when drafting resumes. **Daily limit reached** means another attempt must leave the 24-hour window or you must raise the limit. Neither state spends an attempt.

If you changed the values, choose **Save limits**. Check that the saved values are correct and the connection shows **Connected**. When you are ready, choose **Enable drafts** and verify that the desk shows **Drafts enabled**. A lower attempt limit can hold new work immediately. Drafts can resume as attempts leave the window if the connection stays enabled. **Check connection** refreshes the desk status. For a fresh allowance reading on a managed Codex profile, choose **Refresh allowance**. Use **Pause drafts** for an explicit stop.

## Review a case

For a case promoted from a behavioral insight, compare its opening note with the current **Evidence payload**. The worker can update an insight after promotion. Check the scored event count before attributing the entire window to a single device.

1. On an open case, check **Analysis**. New cases can already be queued. **Request investigation** queues another review if none is pending or running. A fresh request sets aside any earlier undecided draft for the case. Processing waits for an enabled server model provider or paired local runner.
2. Select **Review drafts** or open **Investigations**. Under **Recent cases**, choose **Refresh**. Each run displays a **Server AI** or **Local runner** pill alongside its outcome. The queue count covers the team. The draft count covers this page. Use **Awaiting decision only**, **Older runs** and **Newer runs** to locate the case. Clear the filter or choose **Show all runs** on an empty filtered page to see completed or failed attempts.
3. Expand **Evidence**. Compare **Case at draft time** with the current case. If you see **Redacted**, **Limited** or **Omissions**, read the reasons before deciding. Open **Services and actors**, **Notes and timeline**, **Alerts** and **Linked events**. Investigation times use UTC. Several alerts can refer to the same event.
4. Read the cited rows in **Signal groups**. Minutes start at the first event. Older drafts may contain only the groups and totals. Compare the **Suggested verdict**, **Prior verdict** and **Suggested follow-up** with the evidence.
5. Decide whether the evidence supports the proposed verdict. Treat notes, imported text and the draft itself as untrusted information. For example, a successful export after a role change does not establish who authorized it. Ask the owner to verify the change if the record is incomplete.

**Record verdict** accepts the suggestion and adds a note under your account. The case stays open. **Dismiss draft** records the dismissal and leaves the case unchanged. A changed or closed case can make the draft stale. Review the current evidence and request a fresh assessment on an open case if needed.

If the decision is unconfirmed, choose **Refresh runs** and check the case verdict and notes before trying again. Another operator may already have reviewed it.

While someone saves a case, the desk can pick another eligible case and return to the first one later. Skipping a busy case uses no attempt. If a reservation expires while the draft waits to be saved, the desk rejects the late draft. Reopen the case and check **Analysis** for a newer request before retrying.

The case investigator cannot change code or deploy. An operator decides whether to [close the case or sign a conclusion](./incidents.md). An administrator handles [manual response](./responses.md) separately.

## Stop or switch a connection

- **Server-side model providers (`/models`).** Disable model use in **Settings -> Models & budget** or switch the active provider between OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, and a LiteLLM gateway.
- **Paired computer.** Press Ctrl+C to stop the watcher. On macOS and Linux, stopping a Codex watcher also stops its child process together. The pairing remains valid. Choose **Disconnect** and **Confirm disconnect** in the desk to revoke it. Your local provider keys or ChatGPT login stay on your workstation. Pair again to resume.
- **Optional installation Codex profile.** Choose **Sign out of ChatGPT**, then **Confirm sign out**. This revokes the desk grant and removes its local Codex profile. Other sign-ins stay connected. If Codex cannot confirm remote sign-out, review the account separately before reconnecting.
- **Personal runner rules.** The API requires `enabled: false` when calling `investigator.configure` with `pair`. A request to pair and enable together fails without changing the existing connection. Enable drafts separately with the revision returned by pairing. The desk grant lasts 30 days unless revoked or replaced. Signing out of the desk or closing a tab leaves a configured connection in place. An administrator changing your role, suspending access or revoking sessions and tokens clears the pairing. A new connection starts paused. Stopping one connection cannot recall a request already sent.

## What the desk retains

The desk stores your limit settings, connection state, attempt history and reported usage. Successful drafts retain the proposed assessment and evidence snapshot for review. Dismissing a draft, signing out or reaching the end of the rolling usage window does not delete that history. Treat it as internal case data. Authorized signed-in reviewers can see the expanded evidence. A service token with read access can list drafts and aggregate evidence. The list omits the expanded case snapshot for that token. Only a signed-in operator can change personal settings, request a review or record a verdict. The investigator's grant permits only usage checks, reserving work and submitting the result.

A paired workstation runner never sends its local API key (`OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`) or key file to the desk, and never persists environment keys to disk or prints them to logs. It keeps a separate desk grant per origin in its private local directory (`~/.config/panoptes`). Disconnecting revokes the desk grant without altering workstation credentials. For an optional managed Codex profile, the installation keeps that profile, model selection and last allowance reading in private storage outside PostgreSQL. See [configuration](./configuration.md) for storage and origin settings.

Every runner path validates the returned JSON against `briefSchema`, scrubs prose through `redactBriefProse`, and rejects tool calls. For Codex CLI runs, the runner additionally uses a temporary working directory, read-only sandbox, and disabled history. [Database backups](./recovery.md) include investigation records and case evidence, while excluding active connections, personal draft preferences, and encrypted provider keys (`model_provider_secrets`). After a restore, reconnect and review your limits before resuming drafts.

### Check a draft that is still running

If **My draft usage** shows **Draft in progress** for a managed sign-in, keep the panel open to follow the attempt. You can still type or choose **Pause drafts** during a background check. Updates wait while you edit limits. Save or discard your edits to resume them. If a refresh fails, choose **Check connection**. This reads the local status without sending a case to the AI provider.

Codex can report a failed draft without giving a reason. In that case the desk uses the same managed profile to check its status once. The [Codex client](https://learn.chatgpt.com/docs/app-server) reads the account, available models and allowance. This check sends no case evidence, creates no draft and uses no additional attempt. A missing model takes priority over a low allowance. Pausing, changing the settings or disconnecting cancels the effect of a late answer.

If the check cannot confirm a reason, new managed drafts wait for you. Choose **Pause drafts** to make **Retry connection** available. Use it to check the current allowance and available models. This leaves drafts paused. Review the result before you enable drafts again. The remote sign-out warning applies only after the desk has disconnected the profile here. A paired computer uses its own provider client and does not run the extra check.

A connection check can wait briefly while the desk saves a result. If the desk is still busy, choose **Retry** or **Check connection**. This reads the local status. It does not ask any provider for a new draft.

While you edit a limit, a connection check keeps your changes if the saved settings stay the same. If the check loses its connection, the desk disables saving until a check succeeds. If another tab saves different settings, **Check connection** loads that newer version. Review the current limits before editing them again.

If a settings reply goes missing, the desk reads your saved settings once. It hides the earlier form and checks whether a newer version exists. **Saved settings** shows the latest values, which may include changes from a second tab. If the desk cannot confirm the change, it hides the state and limits. Choose **Check connection** before making another change. This checks the local profile and reloads your limits. The desk never repeats a write, starts a draft or sends case evidence to recover a setting.

While the desk saves a pairing request, **Check connection** waits for the reply. If the reply goes missing, check the computer as well. A saved preference cannot confirm that the local client finished connecting. If you leave the page before the reply arrives, the desk closes that request. A late reply will not switch pages. Restart pairing from that computer if needed. A paused setting stops new work. A draft already sent can still finish.

If the desk saves your change but cannot display the new values, the message under **My draft usage** confirms the save and tells you how to reload the limits. The old form closes. A connected ChatGPT plan shows **Reserve unavailable** until the desk can read the saved percentage.

Choose **Check connection** to reload both limits. If the values are still unavailable, you can use the same button again. **Check again** under a connection error does the same thing. Neither button submits another change or requests a draft. A new edit or check clears the previous confirmation. When two tabs make changes, use the latest saved settings to verify whether drafts are enabled.

If a background check loses access or sees a change of account, the desk hides the old settings. Choose **Check connection** after access returns. The desk needs both the current profile and its limits before showing the new account. If you signed out in another tab, verify that the desk shows **No ChatGPT plan connected** before connecting again.

When you start another edit, the previous confirmation clears. If the desk rejects **Save limits**, your edits stay in the form. Review the values and choose **Save limits** again or **Discard edits**.

If you sign out in another tab, the desk checks the local profile again when a newer limits read shows the account is disconnected. A failed check hides the outdated allowance and sign-out controls. Choose **Retry** or **Check connection**. If you are still connected, a failed check keeps the last confirmed draft hold visible.

If the provider reports a limit or a missing model while the profile is busy, the desk keeps the status in private local storage. The next connection check or worker pass applies it to the same profile. That update survives an API restart and does not send the case again. The failed attempt still counts toward your 24-hour limit. Ordinary queue retries follow the delay below. A missing model requires a new selection before drafts can resume.

## Recover from a problem

| What you see                                                | What to check                                                                                                                                                                                                                                                                                                |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Missing credentials or unreachable local provider           | Run `pnpm investigator --check --provider <id>`. Confirm `PANOPTES_<PROVIDER>_KEY_FILE` (mode `0400`) or workstation `*_API_KEY` env var is valid, or confirm Ollama is listening on `http://127.0.0.1:11434` (`--ollama-url`) or `llama-server` is listening on `http://127.0.0.1:8080` (`--llamacpp-url`). |
| No direct ChatGPT sign-in button                            | Optional direct Codex sign-in needs the configured `http://127.0.0.1` origin and port, private profile storage and no client address header. Use **Settings -> Models & budget** (`/models`) for server-side drafting or pair a local workstation runner instead.                                            |
| Sign-in expires or checking stops                           | Use **Retry** if polling stopped. Choose **Cancel sign-in** and start again if the prompt expired. If the desk session ended, sign back in to the desk first.                                                                                                                                                |
| Connection changed, busy or offline                         | Save or discard edits. Use **Check connection** to read the current state. For a paired computer, check that the terminal is running against the same origin. Reconnect after grant expiry or revocation.                                                                                                    |
| Allowance unavailable, reserve reached or no eligible model | For server drafts, inspect **Settings -> Models & budget** (`/models`). For a managed Codex profile, use **Refresh allowance** or **Retry connection**. For a paired runner, run `pnpm investigator --check --provider <id>`.                                                                                |
| Failed or expired run                                       | Check the worker or paired terminal. A reservation expires after 4 minutes. A recorded failure delays the next attempt by 5 minutes. During this delay the case still counts as queued.                                                                                                                      |
| Manual retry required                                       | After 3 failures or expired reservations on one request, automatic retries stop. Open the case, correct the problem and choose **Request investigation**. The new request respects pauses, personal limits and your usage reserve. Earlier runs still count.                                                 |
| No draft after a case changed                               | Refresh the case and existing runs. Changed evidence can return an open case to the queue. Check for a pending request before requesting a new review.                                                                                                                                                       |
| Sign-in needs renewal                                       | For optional Codex profiles, choose **Sign out of ChatGPT** and reconnect. For API providers, rotate the key file or env var and restart the local runner.                                                                                                                                                   |
| The desk cannot read its Codex profile                      | Ask the operator to check [private storage](./operations-runbook.md#resolve-common-symptoms). Other accounts can keep working while cleanup waits. Keep profile files, codes and links out of [support messages](../SECURITY.md).                                                                            |
