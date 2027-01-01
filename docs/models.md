# Model provider

[Documentation](./README.md) / [Configuration](./configuration.md) / [Agent guide](./agents.md)

The installation can call language models across **7 supported providers** -- **[OpenRouter](https://openrouter.ai)**, **Anthropic** (direct Claude API), **OpenAI** (direct API with `store: false`), **Google Gemini** (direct API), **local/self-hosted Ollama** (zero cloud egress, no API key required), **local/self-hosted llama.cpp (`llama-server`)** (OpenAI-compatible with GBNF `json_schema` output, zero cloud egress, optional `--api-key`), and **LiteLLM AI Gateways** (self-hosted OpenAI/Anthropic proxy with virtual keys, `/model/info` discovery, `/key/info` spend telemetry, OIDC token broker support, host allowlists, and operator ZDR attestation) -- with hard daily and monthly spending caps enforced by the desk. Model use is **off by default**. When enabled by an administrator with a provider configured either through a `0400` mounted secret file (`PANOPTES_OPENROUTER_KEY_FILE`, `PANOPTES_ANTHROPIC_KEY_FILE`, `PANOPTES_OPENAI_KEY_FILE`, `PANOPTES_GEMINI_KEY_FILE`, `PANOPTES_OLLAMA_BASE_URL` / optional `PANOPTES_OLLAMA_KEY_FILE`, `PANOPTES_LLAMACPP_BASE_URL` / optional `PANOPTES_LLAMACPP_KEY_FILE`, `PANOPTES_LITELLM_BASE_URL` / `PANOPTES_LITELLM_KEY_FILE`) or encrypted UI storage in **Settings -> Models & budget**, four features use the active provider through the spend ledger:

- **Server-side case investigations** (`investigation` profile, pinned with a fallback list by default): the worker drafts read-only assessments for queued open cases. Human analysts still review and decide every draft through [Investigations](./investigations.md#server-side-drafts).
- **Plain-language security search** (`search` profile, Auto router with allow-list by default): signed-in users ask a question with `search.ask` and read grounded results with `search.get`. The model receives only closed desk vocabulary metadata and the redacted question, never secrets or case bodies, and returns a strictly validated filter plan (never raw SQL). When model use is off, unconfigured, held or over budget, `search.ask` degrades immediately to a deterministic keyword fallback without calling any model. The fallback works as follows:
  - It searches the record types the question names, within the ones ticked, and lists the rest as not searched. If none of those is ticked, it searches the ticked ones and says which types the question points to. If the question names none, it uses the filters it recognized and looks up any keywords in findings, cases and assets.
  - It drops question words such as `do we have` and reads severities, finding statuses, finding sources and asset kinds as filters. Statuses, sources and asset kinds can be written as words or plurals (`false positives`, `cloud posture`, `edge functions`).
  - `not`, `non-`, `except`, `without` or `exclude` before a severity, finding status or asset kind leaves that value out. So do `!=`, `w/o`, and a `-` or `!` directly before the value (`status != fixed`, `-low`). When the reading is uncertain (`are there no critical findings`) or the filter cannot leave a value out, no filter is set and the explanation lists it under `Not applied`. Before any other word, a negation is matched as text and excludes nothing.
  - A status the question says is still to be reached is left out the same way: `still need to be fixed`, `should be triaged` and `yet to be closed` return the records that are not there yet. `but false positives` works like `except`, while `but critical only` asks for critical. Wording that can be read both ways sets no status filter and is listed under `Not applied`. Examples are `should have been fixed`, `found to be fixed`, `might be false positives`, `want all findings fixed` and `do not need to be fixed`.
  - `not fixed and open` asks for the open ones. After `except` or `exclude`, a value of another kind behind `and`, or `open`, is not left out but listed under `Not applied`: `except low and fixed` leaves out only low.
  - It uses only the first six remaining keywords and ignores any after them. Every one it uses must match, in any order: a finding by title, rule or asset key, a case by title, and an asset by name or key. Events have no keyword filter. Plans from the model match keywords the same way, and can also match a case by its full ID.
  - Time ranges such as `today`, `this week` or `last 30 days` count back from now, up to 92 days. A week is 7 days, a month is 30, and `yesterday` means the last 48 hours. They filter events only.
  - The explanation names the required keywords, exclusions, record types that were not searched, and every recognized value that reached no filter, such as `critical` in a search of assets. Sign-in words, event actions and outcomes filter events only, and it says so when other record types are searched too. Long lists show the first four entries and count the rest. Read it before you treat an empty result as clean.
- **Deep security audits** (`audit_review` profile, pinned by default): optional administrator-launched [deep security audits](./deep-audit.md) run budgeted, source-redacted unit and PR diff reviews through the active server model provider (enforcing Zero Data Retention on remote providers) when both `model_settings.enabled` and `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED` are turned on.
- **Authorized red-team agents** (`redteam.agent_queue`, `investigation` profile by default; an existing profile can be selected): an administrator queues recon, hunt, or verify work on a local or cloud provider. The scanner delegates each run to the worker through a durable, deduplicated handoff. The worker sends redacted, untrusted context through the same ZDR, redaction, and spend-ledger controls using provider credentials resolved by the worker. Red-team agents need no scanner provider mount; Helm mounts provider keys and gateway identity into the scanner only for its separately enabled deep-audit engine. The agent has no tool loop, cannot send target traffic, and returns only a redacted draft for human review through `sanitizeRedteamAgentOutput`. See [Authorized internal red-team workflows](./redteam.md) and [What leaves the installation](#what-leaves-the-installation).

This server-side path is separate from [personal workstation draft runners](./investigations.md) (`pnpm investigator --provider <openrouter|anthropic|openai|gemini|ollama|llamacpp|litellm|codex>`) and optional direct ChatGPT Codex sign-in. Personal workstation runners use the operator's own credentials and never read the installation credentials described here.

## Investigation retries

[Investigation status](investigations.md#check-server-progress) reports the effective `blocker` (`unavailable_reason`), separated ready vs delayed vs manual-retry queue counts, recent server outcomes, and a sanitized `failure_breakdown` correlated with `model_calls` by `model_call_id` (distinguishing wire refusals from local validation rejections without ever storing raw provider text). Retry guidance changes only the existing scheduled attempt. The same routing, cost limits and human review apply.

## What leaves the installation

[Hourly behavioral analysis](behavioral-edr-siem.md#capabilities-and-console-views) runs locally even with all model providers disabled. It requires no provider key and incurs no provider spend.

Nothing leaves until an administrator turns model use on and configures a provider (key file, encrypted UI key, OIDC broker, local Ollama endpoint, or local llama.cpp endpoint). Neither is true after setup. When **local Ollama** (`http://127.0.0.1:11434`) or **local llama.cpp** (`http://127.0.0.1:8080`) is selected on loopback, zero cloud egress occurs. When a cloud provider or a LiteLLM gateway is active, the worker checks key status every 15 minutes and sends model requests only when an enabled feature (server investigations, plain-language search, an administrator-launched [deep audit](./deep-audit.md), or a queued [red-team agent](./redteam.md)) asks for a call. Two administrator actions contact a gateway before model use is on: **Discover models** and **Test connection**. They send the key and no case or code data. If an OIDC broker is configured, they also make the worker ask it for that key.

Each cloud provider talks exclusively to its fixed HTTPS origin: `https://openrouter.ai/api/v1/chat/completions`, `https://api.anthropic.com/v1/messages`, `https://api.openai.com/v1/chat/completions` (`store: false`), or `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent` (`x-goog-api-key` header, never in URL query strings). Local Ollama calls `<PANOPTES_OLLAMA_BASE_URL>/v1/chat/completions` and local llama.cpp calls `<PANOPTES_LLAMACPP_BASE_URL>/v1/chat/completions` (with grammar-constrained `response_format: { type: "json_schema" }` structured output, plus `/health` and `/v1/models` readiness probes) behind strict SSRF and DNS-pinning guards. A LiteLLM gateway gets `<PANOPTES_LITELLM_BASE_URL>/v1/chat/completions` or `/v1/messages`, plus `/key/info`, `/team/info`, `/model/info` and `/v1/models`, and passes requests on to the models it routes to. An OIDC broker gets the identity token of the worker or scanner and an empty JSON object. Every request holds:

- The messages for that call, after redaction. What redaction does depends on how the feature passes each piece of text. Text marked as coming from outside the desk passes through the same redaction as case drafts, which withholds credential clauses, structured fragments, long opaque values and anything over 20,000 characters. Repository code sent by [deep audit](./deep-audit.md) uses `untrustedSource`, which passes through `redactSourceForAudit` to preserve source readability while deterministically scrubbing private keys, JWTs, API keys, hardcoded passwords, database URL credentials and webhook URLs. Text the feature passes as its own is scrubbed for key-shaped strings. Redaction can miss private details. Choose what a feature sends as if redaction did not exist.
- The model or router, the profile's model list and price ceilings, an output limit and, when a feature asks for structured output, a JSON Schema. The schema is sent as written.
- The key, as a bearer header (`x-api-key` on the Anthropic wire).

The request carries no site address, end-user identifier or session identifier, and no application name except in two places. Every request to a LiteLLM gateway has the user agent `panoptes-models/1`. On its OpenAI wire the body also holds `metadata: {"app": "panoptes", "profile": "<profile>"}`. Two gateway settings add more: `PANOPTES_LITELLM_TAGS` sends your tags in `x-litellm-tags` and in that metadata, and `PANOPTES_LITELLM_SEND_SESSION_ID=true` sends `x-litellm-session-id: panoptes/<profile>/<purpose>`, where the purpose holds a case, search or job id.

Every request to OpenRouter asks it to route only to endpoints that do not retain or train on data (`provider.data_collection: "deny"` and `provider.zdr: true`), to skip endpoints above the profile's prices (`provider.max_price`) and to use only endpoints that support every parameter the request sends (`provider.require_parameters: true`), so that the output limit is honoured and a schema, when one is sent, is enforced. OpenRouter and the chosen provider still process the content, and OpenRouter records usage and cost for the account that owns the key. Read OpenRouter's [zero data retention guide](https://openrouter.ai/docs/guides/features/zdr) for what the two retention tiers cover; an account set to "ZDR only" excludes the looser tier.

Every 15 minutes, while model use is on, a key is present and OpenRouter is active, the worker also sends `GET https://openrouter.ai/api/v1/key` with the key. The answer holds the key's limit and usage. The desk stores those figures and never reads or stores the key label.

The desk stores no prompt and no answer in the ledger. It stores the profile, a purpose reference such as a job id, the router, the requested and serving model, token counts, cost, the provider's request id and an error class.

## Profiles

A profile names a kind of work and fixes how its calls are routed and priced. Amounts are whole micro-dollars: 1,000,000 is one US dollar. A price is a ceiling in micro-dollars per million tokens, so `2000000` means 2 dollars per million tokens.

| Profile         | Router | Models, in order                                                              | Cost tier | Input ceiling | Output ceiling | Cap per call |
| --------------- | ------ | ----------------------------------------------------------------------------- | --------- | ------------- | -------------- | ------------ |
| `triage`        | Auto   | `anthropic/claude-haiku-5.5`, `openai/gpt-6-luna`, `google/gemini-4-hydrogen` | low       | 2 dollars     | 8 dollars      | 0.05 dollars |
| `search`        | Auto   | `anthropic/claude-haiku-5.5`, `openai/gpt-6-luna`, `google/gemini-4-hydrogen` | low       | 2 dollars     | 8 dollars      | 0.05 dollars |
| `unit_rank`     | Pinned | `anthropic/claude-haiku-5.5`, `openai/gpt-6-luna`                             | low       | 0.50 dollars  | 2 dollars      | 0.10 dollars |
| `investigation` | Pinned | `anthropic/claude-sonnet-5.5`, `openai/gpt-6.1-sol`                           | medium    | 5 dollars     | 25 dollars     | 0.50 dollars |
| `audit_review`  | Pinned | `anthropic/claude-opus-5.5`, `openai/gpt-6.1-sol`                             | high      | 5 dollars     | 25 dollars     | 1 dollar     |

The model ids and their list prices were read from OpenRouter's [public model list](https://openrouter.ai/api/v1/models) on 2026-12-17, and each had an endpoint in the [zero-retention list](https://openrouter.ai/api/v1/endpoints/zdr) that day. Providers change prices and retire models. Review the table when you turn model use on, and replace a profile through `models.settings_set` when it no longer matches. A profile accepts 1 to 8 exact model ids. Wildcards, aliases and router names are refused, because the desk checks the serving model of every answer against this list. The default model of a LiteLLM gateway may be an alias. It applies before the profile's list.

A stored override replaces a whole profile. `models.settings_get` returns the effective profiles and names the ones that have a stored override, also when the override equals the default. Sending `"profiles": {}` restores every default.

## The two routers

**Pinned** sends the first model as `model` and the rest as the `models` fallback list. OpenRouter tries them in order and bills the one that answered ([model fallbacks](https://openrouter.ai/docs/guides/routing/model-fallbacks)).

**Auto** sends `openrouter/auto` (or `openrouter/auto-code` for `audit_review`) with the `auto-router` plugin. The profile's model list becomes `allowed_models` and its cost tier becomes `cost_tier`. OpenRouter then picks a model from that list for each request ([Auto Router](https://openrouter.ai/docs/guides/routing/routers/auto-router), [Auto Code](https://openrouter.ai/docs/guides/routing/routers/auto-code)). Auto has no additional fee, and the request is billed at the chosen model's rate.

Auto has a caveat that decides the defaults. To pick a model, OpenRouter runs its own decision model over the request. OpenRouter's Auto Router page says:

> "Your guardrails and provider settings narrow the pool, not the decision model: the default decision model runs on OpenRouter's own key, outside those settings."

So under Auto, the request content is read by a model that the `data_collection`, `zdr` and allow-list settings do not govern. That page does not state a retention policy for the decision model. For that reason only `triage` and `search`, which are meant for short, already redacted text, default to Auto. The profiles that will carry source code or incident evidence are pinned. Switch a profile to Auto only after deciding that its content may be read on those terms. The page also says Auto runs in OpenRouter's global data region only.

## Caps and refusals

The desk enforces three limits before any request leaves, all in whole micro-dollars:

| Limit        | Default                   | Rule                                                                                                          |
| ------------ | ------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Monthly cap  | `100000000` (100 dollars) | Spend in the current UTC month plus the new call's bound may not pass it. It cannot be set above `100000000`. |
| Daily cap    | `10000000` (10 dollars)   | The same for the current UTC day. It cannot exceed the monthly cap.                                           |
| Cap per call | Per profile               | A call whose bound passes it is refused unsent.                                                               |

One hundred dollars a month is the ceiling in this release. `models.settings_set` refuses a higher cap and so does the database, so raising the ceiling takes a schema migration, not a setting.

The **bound** of a call is the most it can cost: every byte of the request counted as one input token at 1.25 times the profile's input ceiling, plus the output limit at the output ceiling. It overstates real cost several times over, on purpose. The 1.25 factor covers providers that bill automatic cache writes above the input price ([prompt caching](https://openrouter.ai/docs/guides/best-practices/prompt-caching)).

Before sending, the worker reserves the bound in the ledger under a lock, so concurrent calls cannot pass a cap together. **Spend** is the recorded cost of settled calls plus the full bound of every call still in flight. After the answer, the call settles at the cost OpenRouter reported and the rest of the bound is freed. Windows start at 00:00 UTC. A cap of `0` refuses every call. Lowering a cap below current spend refuses new calls and lets calls in flight finish and record their cost.

Each call ends in one ledger state:

| State      | Meaning                                                                                                                                                         | Counts as spend   |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| `reserved` | In flight. A process that stopped mid-call leaves this state until the worker gives the reservation up, 15 minutes after it was made.                           | The bound         |
| `settled`  | Answered, sent with an unknown fate, or given up by the worker (`abandoned`). `cost_source` is `reported` for OpenRouter's figure or `bound` when none arrived. | The recorded cost |
| `failed`   | OpenRouter refused before any model ran: it answered with a status other than 200, 408 or 5xx, such as 400, 401, 402, 403, 404 or 429.                          | Nothing           |
| `released` | The request never left, for example because the key file was missing.                                                                                           | Nothing           |
| `refused`  | The desk refused it: `budget_exceeded` or `per_call_cap`.                                                                                                       | Nothing           |

A request that left but ended in a timeout, a dropped connection, an unreadable body, an answer without usage, or a 408 or 5xx status is settled at its full bound, because a provider may have started work and charged for it. The same holds for a reservation the worker gave up. Its process stopped mid-call, or its outcome could not be written after one retry, and the request may have been billed. It is settled at its full bound, marked `abandoned`, and keeps counting in its day and month. During a provider outage, or after a restart in the middle of calls, this overstates spend and can use up the day's budget. That is the safe direction. An answer that arrives after the worker gave a reservation up replaces the bound with the cost OpenRouter reported, or keeps the bound and records `unexpected_model` or `cost_over_bound` when no cost was reported so the profile is still held. The database lets a ledger entry record its outcome once and accepts only that one late update.

A caller sees one of these typed refusals instead of an answer. None contains provider text or the key.

| Refusal           | When                                                                                                                                                                                                           |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `disabled`        | Model use is off (`switched_off`), zero data retention is not enforced for the provider or not attested for the gateway address (`zdr_not_enforced`), or the profile is held (`profile_held`).                 |
| `budget_exceeded` | The call would pass the daily cap (`day`) or monthly cap (`month`), or the provider's own figure for the key has reached the monthly or the daily cap, or a gateway key has spent its own budget (`provider`). |
| `per_call_cap`    | The bound passes the profile's cap per call.                                                                                                                                                                   |
| `key_missing`     | The key file is absent, unreadable or not exactly one key.                                                                                                                                                     |
| `provider_error`  | OpenRouter or the network failed. The class says how: `limit_reached`, `payment_required`, `rate_limited`, `no_allowed_model`, `unavailable`, `timeout` and others.                                            |
| `invalid_output`  | The answer was empty, cut off, filtered, not JSON or did not match the requested schema. Its cost is still recorded.                                                                                           |

Two checks guard what OpenRouter's documentation leaves open. The desk compares the serving model of every outcome that names one with the profile's list: a usable answer, an answer that was empty, cut off or did not match the schema, and a generation that failed part way. A usable answer that names no exact model id fails this check too. The desk also compares every reported cost with the call's bound. If the model is not on the list, or the cost is above the bound, the desk records the real cost, marks the call `unexpected_model` or `cost_over_bound` and **holds that profile**: its next calls are refused with `disabled`. A refusal that reports no usage names no model and is not checked. `models.status_get` and `models.usage_summary` name held profiles.

A hold ends only when an administrator names the profile: `models.settings_set` with `"release_holds": ["triage"]`. Changing a cap, a profile or the switch does not release a hold. Each release is in the audit log with the profiles it named. Read the ledger entry before you release a hold. Calls of that profile that were in flight when the hold began still finish and record their cost.

The desk never retries a model call by itself, with one exception: when a gateway refuses a brokered key, it gets a new key and sends the call once more. The refused call never reached a model.

## Create a key with a hard limit

The desk's caps are the first limit. The key's own limit at OpenRouter is the second, and it holds even if the desk is wrong.

1. In OpenRouter, create an API key for this installation alone. Set its **credit limit** to the monthly amount you approve, for example 100 dollars, and set the limit to **reset monthly**. OpenRouter resets at midnight UTC, which matches the desk's month ([capping keys](https://openrouter.ai/docs/guides/best-practices/capping-shared-agent-keys), [limits](https://openrouter.ai/docs/api_reference/limits)).
2. In the account's privacy settings, turn on the zero-data-retention requirement if your organization wants the strict tier for every request.
3. Copy the key once, straight into a file on the host, without it passing through a command line, a shell history, a chat or a transcript. In bash or zsh on the host, run the single line below. It prints nothing and waits. Paste the key and press Return.

```sh
( umask 077; IFS= read -rs key && printf '%s\n' "$key" > "$HOME/openrouter.key" )
```

The line takes the paste as input before it writes anything, so the key is never part of a command and a failed write cannot leave it at a shell prompt. Do not type or paste the key at a prompt in any other way. The file holds exactly the key and a final line break, readable by you alone. A key is `sk-or-v1-` followed by 64 lowercase hexadecimal characters. Never put the key in `.env`, in a Compose file or in an environment variable. Check the file without printing it:

```sh
wc -c "$HOME/openrouter.key"
```

The count is 74.

The containers run as the unprivileged `node` user (uid 1000). A Compose secret from a file is a read-only bind mount that keeps the host file's owner and mode, so on a Linux host the file must be readable by uid 1000. Move it to a root-owned directory with that owner:

```sh
sudo install -d -m 0755 /etc/panoptes
sudo install -m 0400 -o 1000 -g 1000 "$HOME/openrouter.key" /etc/panoptes/openrouter.key
rm "$HOME/openrouter.key"
```

These three lines were not run while this feature was built. Their result was checked on one Linux host with Docker: a file with mode `0400` owned by uid 1000, mounted read-only as a Compose secret, was readable and not writable by the `node` user of the worker image. After the next section, confirm with `models.status_get` that `key_present` is `true`. On Docker Desktop for macOS a file in your home directory with mode `0400` is readable in the container as it is.

## Turn it on

1. Set the host path in `.env`. The value is a path, never the key:

   ```sh
   PANOPTES_OPENROUTER_KEY_FILE=/etc/panoptes/openrouter.key
   ```

2. Add the overlay to every Compose command for this installation, together with any other overlay it already uses, and recreate the worker:

   ```sh
   docker compose -f compose.yaml -f compose.models.yaml up -d --wait worker
   ```

   The overlay mounts the file into the worker alone at `/run/secrets/openrouter_key` and tells the worker that path. The API service never receives the key. Without the overlay the setting has no effect.

3. Within a minute, read `models.status_get` with a `read` token. `key_present` is `true` once the worker has read a well-formed key. The worker writes this reading only when it changes, so `key_seen_at` is the time of the last change, not of the last look, and a stopped worker leaves its last reading in place. This boolean is all the desk ever reports about the key.
4. As a signed-in administrator, call `models.settings_set` with the revision you read, `"enabled": true` and both caps. Turning model use on always requires both caps in the same request, so the amount is a decision made at that moment. A token cannot make this change, whatever its scope.
5. `models.status_get` then shows `key_check: "ok"` with the key's limit and usage. The first check runs on the worker's next pass, within about a minute, unless a check already ran in the last 15 minutes, for example because model use was turned off and on again. In that case the earlier result stays until 15 minutes after that check. Later checks, and the retry after a failed check, come 15 minutes apart. Check that `key_limit_micros` matches the limit you set at OpenRouter. `null` means the key has no limit: stop and fix the key.

Use **Settings -> Models & budget** (`/models`) to select the active provider (**OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, **Ollama**, **llama.cpp**, or **LiteLLM**), add, rotate or remove encrypted UI-managed API keys or configure a local Ollama, llama.cpp, or LiteLLM gateway endpoint, test provider connectivity, discover gateway models, inspect monthly spend, profile routing (`auto` vs `pinned`) and holds, or enable model use and save daily and monthly caps as a signed-in administrator. The compact spend meter in the top bar links directly to this screen.

### LiteLLM / OpenAI-compatible AI gateway setup

A LiteLLM gateway (`litellm`) routes calls to the models behind it. Panoptes needs its address, a key, an administrator's attestation about data retention, and usually a model name. The API service checks the address and stores the attestation. The worker, and the scanner for [deep audits](./deep-audit.md), make the calls.

#### 1. Set the address for every service

Set these in the environment of the API, worker and scanner. The values must be the same in all three.

```sh
PANOPTES_LITELLM_BASE_URL=https://gateway.example.com
PANOPTES_LITELLM_ALLOWED_HOSTS=gateway.example.com
```

| Installation     | Where the settings go                                                                                                                                                                                                                                                                                                       |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Compose          | `.env`. `compose.yaml` and `docker-compose.yml` pass every `PANOPTES_LITELLM_` setting to the API and worker, and the scanner gets them too. Recreate the services with `docker compose up -d --wait`.                                                                                                                      |
| Docker installer | `sh install.sh --ai-provider litellm --litellm-url https://gateway.example.com` writes them to `.env` in the installation directory. Add other settings, such as those for a broker, to that file yourself. Add `--ai-key-file <path>` for a key file and `--litellm-private-network` for a gateway with a private address. |
| Helm             | `secrets.modelProviders.litellm` in the chart values. The chart also needs a rule that lets the pods reach the gateway. See [Kubernetes](./kubernetes.md#litellm-ai-gateway).                                                                                                                                               |
| Bare metal       | The `.env` file that all three processes load.                                                                                                                                                                                                                                                                              |

The address may have a path, such as `https://gateway.example.com/proxy/v1`. A host outside loopback needs HTTPS and a place in `PANOPTES_LITELLM_ALLOWED_HOSTS`. A gateway whose name resolves to a private or cluster address also needs `PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true`. Cloud metadata and link-local addresses, path traversal and redirects are always refused, and connections go to the address that was checked. [Configuration](./configuration.md#model-provider-settings) lists every setting.

#### 2. Give it a key

Use one of these. If there are several, a key file wins over a key saved in the UI, and a saved key wins over a broker.

- **A key pasted in the UI.** It is encrypted with the host key file, so `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` has to be set for the API and worker, and for a scanner running red-team authenticated probes or deep audits. Helm omits this scanner mount while both engines are disabled. See [Manage provider keys from the UI](#manage-provider-keys-from-the-ui). A pasted key can have up to 512 characters.
- **A key file for the worker.** The file has mode `0400`, holds one key of up to 4 KiB (a JWT works) and is read again for each call, so a sidecar can rotate it.
  - Compose: set `PANOPTES_LITELLM_KEY_FILE` in `.env` to the host path and add `compose.litellm.yaml` to the Compose files, for example `docker compose -f compose.yaml -f compose.litellm.yaml up -d --wait`. No OpenRouter key is needed. The file needs an owner the container can read, as described in [Create a key with a hard limit](#create-a-key-with-a-hard-limit).
  - Helm: set `secrets.modelProviders.litellm.existingSecret`. The worker mounts it; the scanner mounts it only when `scanner.engines.deepAudit=true`.
  - Bare metal: set `PANOPTES_LITELLM_KEY_FILE` to the path.
- **An OIDC broker.** The worker exchanges its own identity for a short-lived key and keeps that key in memory only. See [Get keys from an OIDC broker](#get-keys-from-an-oidc-broker).

The API service never receives a key file. It says that the key is kept outside the API, and shows what the worker reports about it.

#### 3. Attest, choose a model and turn it on

1. As a signed-in administrator, open **Settings -> Models & budget** (`/models`) and choose **LiteLLM (AI Gateway)**.
2. Leave the address empty to use the one from the environment, or enter another one the server allows. Paste the key if you use one.
3. Check that the gateway sets `store_prompts_in_spend_logs: false` and routes only to upstreams with zero data retention. Then tick the attestation and choose **Save gateway**. Panoptes can't check this over the wire, so every call is refused with `zdr_not_enforced` until an administrator attests it.
4. Choose **Discover models** and pick one, or type the name the gateway uses, and save again. When only the worker has the key, or only the worker can reach the gateway, the first click asks the worker for the list. Choose **Discover models** again about a minute later.
5. Choose **Use LiteLLM (AI Gateway) as active provider**, then enable model use with both caps under **Routing & spend controls**.

**Test connection** asks the worker to check the gateway, which it does on its next pass even while model use is off. The worker then also reads the model list again. The result appears on the page after a refresh.

Editing the address or key clears the model list. Save those changes before testing the connection or choosing **Discover models** again. A different key can make different models available at the same address.

The **Default model** field shows a saved override even when it matches `PANOPTES_LITELLM_MODEL`. To follow the server setting again, clear the field and choose **Save gateway**. The server setting then appears as a placeholder.

The page says which server setting is missing when the address in `PANOPTES_LITELLM_BASE_URL` is not allowed or `PANOPTES_LITELLM_MODEL` is not a model name.

A setting saved on this page wins over the environment. A control left on **Server environment** or **Default** stores nothing, so later changes to the environment apply. Changing the address needs the attestation again, and the key again if one is saved, in the same save. An attestation and a saved key cover one address. If the environment moves to another gateway, calls stop and the saved key is not sent there, until an administrator attests the new address and enters its key. A save from a page that still shows the earlier address is refused. A mounted or brokered key goes only to the address from the environment, to loopback, or to a host in `PANOPTES_LITELLM_ALLOWED_HOSTS`. **Remove key** removes the key and keeps the address, attestation and other settings.

#### Models and protocols

- **Model names.** A flat alias is written `litellm/<alias>` and sent as `<alias>`. A name with a slash is sent as it is, such as `vertex_ai/gemini-4-neon`. Names keep their case and may contain `@`, `:` and more than one slash. Wildcards are not models. The default model applies to every profile. Without one, each profile asks the gateway for the first model on its own list, such as `anthropic/claude-sonnet-5.5`, which works only if the gateway knows that name. A default that is not a model name refuses the call instead of sending another model.
- **Wire protocol.** `openai` (`/v1/chat/completions`, the default) or `anthropic` (`/v1/messages`, with a forced tool call for structured output).
- **Reasoning effort.** On the OpenAI wire, calls that ask for JSON send `reasoning_effort: "none"`, so that extended thinking can't use up the output limit. Choose `default` to send no value, for a model that refuses the parameter.
- **Which model answered.** The desk accepts the alias it asked for when the gateway repeats it in `x-litellm-model-group`. It can't see which model the gateway used behind that alias.

#### Get keys from an OIDC broker

A broker accepts a signed identity token as a bearer token on a `POST` and answers with JSON that holds a gateway key. Panoptes reads the key from `litellm_api_key`, `api_key` or `key`, and its end from `litellm_expires_at`, `expires_at`, `expires` or `expires_in`. A time is an ISO 8601 string or seconds since 1970, and a time without a zone is UTC. `expires_in` is in seconds.

```sh
PANOPTES_LITELLM_OIDC_BROKER_URL=https://broker.example.com/token
PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS=broker.example.com
PANOPTES_LITELLM_OIDC_SOURCE=gcp_metadata
PANOPTES_LITELLM_OIDC_AUDIENCE=panoptes-gateway
```

| Source              | Identity token                                                                                                  | Works on                                                                                                                                                                                               |
| ------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `k8s_sa_token_file` | The file in `PANOPTES_LITELLM_OIDC_TOKEN_FILE`, read again for each exchange. There is no default file.         | Helm, where the chart mounts a token of the pod's service account for the broker's audience. Compose and bare metal, when another agent writes a token file and you mount it into the worker yourself. |
| `gcp_metadata`      | The Google identity of the machine or pod, from its metadata server.                                            | Compose and bare metal on a Compute Engine machine, and Helm on GKE with Workload Identity.                                                                                                            |
| `github_oidc`       | The identity of a GitHub Actions job, from `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`. | A process started inside that job, such as the [workstation runner](./investigations.md#pair-your-own-computer). Compose and the chart do not pass those two values on.                                |

A token whose audience is not `PANOPTES_LITELLM_OIDC_AUDIENCE` (the broker URL by default) is not sent, so the token of a cluster's own API never reaches the broker.

- **Give each process its own identity.** Many brokers revoke the previous key of an identity on each exchange. The API therefore never exchanges. If the worker and the scanner share one identity, they take each other's keys away and only one of them has a working key at a time. Give the scanner its own identity or a key file before you turn deep audit on. On one Compose host `gcp_metadata` gives both the same identity, so there the scanner needs a key file.
- **How often it asks.** The worker asks for its first key when the gateway is the active provider and model use is on, or when an administrator asks for a check. After that it asks for a new one 15 minutes before the old one ends, or in the last quarter of a shorter life. If the broker names no end, it assumes 30 minutes. If the end has passed or is not a time, the key is used for one call and the page says so.
- **When the gateway refuses the key.** The worker asks for another key and sends the call once more. It does this at most once in 10 minutes, and not while it already asked three times in the last hour. With keys that last longer than an hour, two processes on one identity then ask at most six times in any hour. Until the wait is over calls are refused with `key_missing`. When a 401 may come from the provider behind one model instead, the worker first tries the key on `/v1/models` and keeps it if that works.
- **When the broker fails.** The worker waits a minute before it asks again, or 10 minutes after a 429, or as long as the broker says in `Retry-After` (at most an hour). A key that has not ended stays in use.

#### Cost, limits and what the gateway is trusted for

- The desk records the cost in `x-litellm-response-cost`, or `usage.cost` from the body. Without one, the call settles at its full bound.
- A cost of zero also settles at the bound, because a gateway reports zero for a model it has no price for. Set `PANOPTES_LITELLM_ALLOW_ZERO_COST=true` only if the gateway's models are free.
- The worker reads `GET /key/info` every 15 minutes, and `GET /team/info` when the key has no budget of its own. If that budget is spent, calls stop until a check shows room again. The page shows month or day usage only for a key whose budget has that window.
- The gateway reports both the cost and the model. The desk can't verify either, so also set a budget on the key at the gateway.
- AI remediation briefs (`findings.remediation_brief`) run in the API service, which has no key file and never asks a broker. They need a key saved in the UI, or on bare metal a key file the API can read.

### Local llama.cpp (`llama-server`) setup

Panoptes supports `llama.cpp`'s OpenAI-compatible `llama-server` as a first-class zero-egress local provider (`llamacpp`) at `$0.00` spend with grammar-constrained `json_schema` structured outputs for case briefs and remediation briefs:

```sh
# Keyless loopback llama-server (default endpoint http://127.0.0.1:8080)
llama-server -m /models/qwen2.5-coder-7b-instruct-q4_k_m.gguf \
  --host 127.0.0.1 --port 8080 --alias default

# Optional Bearer API key authentication (--api-key)
llama-server -m /models/qwen2.5-coder-7b-instruct-q4_k_m.gguf \
  --host 127.0.0.1 --port 8080 --api-key "<local-token>"
```

- **Default endpoint & model:** `PANOPTES_LLAMACPP_BASE_URL` defaults to `http://127.0.0.1:8080` (`/v1` suffixes are normalized cleanly) and the default model alias is `llamacpp/default` (override via `PANOPTES_LLAMACPP_MODEL` or per-provider `default_model`).
- **Optional authentication:** Works keyless on loopback (`local-no-auth`). When `llama-server --api-key` is configured, supply the bearer token via a mode-`0400` file in `PANOPTES_LLAMACPP_KEY_FILE`, encrypted UI storage in **Settings -> Models & budget**, or `PANOPTES_LLAMACPP_API_KEY` (workstation/process env).
- **SSRF & network opt-in:** Loopback (`127.0.0.1`, `localhost`, `[::1]`) is allowed by default. Private RFC1918/ULA LAN hosts require `PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK=true`. Public remote hosts require `https://` AND `PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS=true`. Cloud metadata (`169.254.169.254`, `fd00:ec2::254`), link-local (`fe80::`), query strings, fragments, and arbitrary paths are always blocked with DNS-pinned sockets.

### Manage provider keys from the UI

When `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` points to a readable 32-byte server-side host key file (32 raw bytes, 64 hex characters or 44 canonical base64 characters, mode `0400`, never passed directly as an environment value) inside `api`, `worker` and optional `scanner`, the encrypted UI vault covers **all 7 supported providers** (OpenRouter, Anthropic, OpenAI, Google Gemini, optional authenticated Ollama, optional authenticated llama.cpp, and LiteLLM):

1. Signed-in administrators can select the active provider (`models.provider_select`), paste, rotate or remove provider keys (`models.provider_key_set` / `models.provider_key_clear`, plus backwards-compatible `models.key_set` / `models.key_clear` for OpenRouter), and run live key checks (`models.provider_test`) directly in **Settings -> Models & budget** (admin account sessions only, never exposed over MCP).
2. The API encrypts each key with AES-256-GCM using a fresh 96-bit IV and context-bound AAD (`panoptes:model_provider_secret:v1:<provider>`), storing only ciphertext, IV, auth tag, masked preview (`sk-or-v1-...xxxx`, `sk-ant-...xxxx`, `sk-...xxxx`, `AIza...xxxx`, `ollama-...xxxx`, `llamacpp-...xxxx`, or `local-no-auth`) and scrypt fingerprint in `model_provider_secrets`. Plaintext keys are never returned, logged, written to `audit_log` or included in backups.
3. If both a mounted secret file (`PANOPTES_OPENROUTER_KEY_FILE`, `PANOPTES_ANTHROPIC_KEY_FILE`, `PANOPTES_OPENAI_KEY_FILE`, `PANOPTES_GEMINI_KEY_FILE`, `PANOPTES_OLLAMA_KEY_FILE`, `PANOPTES_LLAMACPP_KEY_FILE`, or `PANOPTES_LITELLM_KEY_FILE`) and an encrypted UI key exist for a provider, the mounted secret file always takes precedence.
4. For cloud API keys, always also set a monthly hard spending limit with the provider as an independent guard alongside the desk's caps. Local Ollama and local llama.cpp incur `$0.00` cloud spend while still tracking token counts in the ledger.

Administrators can also run the same signed-in request from the browser console:

```js
const call = async (name, input = {}) => {
  const response = await fetch('/api/v1/capabilities/' + name, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  return { status: response.status, ...(await response.json()) };
};
const current = await call('models.settings_get');
await call('models.settings_set', {
  revision: current.result.revision,
  enabled: true,
  monthly_cap_micros: 100000000,
  daily_cap_micros: 10000000,
});
```

To turn model use off, send `{ revision: current.result.revision, enabled: false }` the same way. To release a held profile, send `{ revision: current.result.revision, release_holds: ['triage'] }`. See the [operation index](./operations.md) for every field.

## Operations for server investigations and security search

| Operation             | Scope  | Account only | Effect                                                                                                                                                              |
| --------------------- | ------ | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `investigator.status` | `read` | No           | Reports server investigator readiness, effective `investigation` router and models, queued cases, manual-retry count, active server runs and drafts awaiting review |
| `search.ask`          | `read` | Yes          | Starts a plain-language search (`state: "queued"` when the worker will plan it) or returns immediate grounded deterministic fallback results when models are off    |
| `search.get`          | `read` | Yes          | Reads one search owned by the caller, executes the validated read-only plan live against findings, cases, assets and events, and returns model call provenance      |
| `search.list`         | `read` | Yes          | Lists recent plain-language searches for the signed-in caller                                                                                                       |

## Watch spend

| Operation                     | Returns                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `models.status_get`           | Active provider, on or off state, key presence and source (`secret_file`, `ui_encrypted`, `oidc_broker`, `none`), safe masked metadata, last key check, and held profiles.                                                                                                                                                                                                                                                                                                           |
| `models.providers_list`       | Masked configuration, key source, endpoint URL, ZDR flag, gateway metadata, the gateway settings from the environment, the worker's last check, and default model across all 7 providers (OpenRouter, Anthropic, OpenAI, Google Gemini, Ollama, llama.cpp, LiteLLM).                                                                                                                                                                                                                 |
| `models.provider_select`      | Admin account-only (`mcp: false`). Switches the active server model provider.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `models.provider_key_set`     | Admin account-only (`mcp: false`). Encrypts and stores a provider API key or local/gateway endpoint and metadata settings in `model_provider_secrets` and returns masked metadata only. A field left out keeps its stored value, for every provider, and `null` removes it. A gateway can be saved without a key. A gateway key or attestation names the address it is for in `expected_endpoint_url` or `endpoint_url`, and the save fails with a conflict when calls go elsewhere. |
| `models.provider_key_clear`   | Admin account-only (`mcp: false`). Deletes a UI-stored provider key and refreshes key presence. A gateway keeps its address, attestation, default model and metadata.                                                                                                                                                                                                                                                                                                                |
| `models.provider_test`        | Admin account-only (`mcp: false`). Checks that the credential can be read and the endpoint is allowed, without contacting the provider. For a gateway it also asks the worker for a real check, and answers `not_tested` when only the worker has the key. `detail` names a key that may not go to the address.                                                                                                                                                                      |
| `models.provider_models_list` | Admin account-only (`mcp: false`). Lists the models of the LiteLLM gateway (`/model/info` with fallback to `/v1/models`) with context limits and prices. Returns the list the worker last read when this process has no key or can't reach the gateway. `ask_worker` is `true` when there is no such list yet.                                                                                                                                                                       |
| `models.key_set`              | Admin account-only (`mcp: false`). Backwards-compatible OpenRouter key setter; returns masked metadata only.                                                                                                                                                                                                                                                                                                                                                                         |
| `models.key_clear`            | Admin account-only (`mcp: false`). Backwards-compatible OpenRouter key remover.                                                                                                                                                                                                                                                                                                                                                                                                      |
| `models.usage_summary`        | Spend, in-flight amount, cap and remaining budget for the UTC day and month, with counts and tokens per profile.                                                                                                                                                                                                                                                                                                                                                                     |
| `models.usage_list`           | The ledger, newest first, filtered by state or profile.                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `models.scorecard`            | Live per-`(provider, model)` accuracy and cost scorecard over the last N days: acceptance %, deep-audit confirmation %, invalid %, latency, cost per accepted draft (`$0` local), and noisy-model warnings.                                                                                                                                                                                                                                                                          |
| `models.settings_get`         | The switch, active provider, caps, effective profiles and who last changed them.                                                                                                                                                                                                                                                                                                                                                                                                     |

The six read operations (`models.status_get`, `models.providers_list`, `models.usage_summary`, `models.usage_list`, `models.scorecard`, and `models.settings_get`) require `read`. The seven provider and key management operations (`models.provider_select`, `models.provider_key_set`, `models.provider_key_clear`, `models.provider_test`, `models.provider_models_list`, `models.key_set`, and `models.key_clear`) require an active signed-in `admin` account (`account_only: true`, never exposed over MCP). Each change of the key check's outcome, and each time OpenRouter's usage figure crosses the monthly or the daily cap, leaves a `models.key_check` entry in the audit log. Every settings change is audited with the administrator's account.

If OpenRouter's usage figure for the key reaches the desk's cap, for the current UTC month or the current UTC day ([limits](https://openrouter.ai/docs/api_reference/limits)), the desk stops reserving calls even when its own ledger shows less. That covers spend the ledger could not see, such as the same key used elsewhere. Do not share the key with another system. The figure is as old as the last successful key check: at most 15 minutes while checks succeed, and older while they fail. A reading at or over a cap keeps refusing, also into the next day or month, until a check succeeds. An old reading below the cap stops nothing.

## Turn it off

Any one of these stops model calls. Use the first for a quick stop and all three to retire the feature.

1. As an administrator, call `models.settings_set` with `"enabled": false` (or turn model use off in **Settings -> Models & budget**). No caps are needed. Calls stop at the next reservation.
2. Clear any UI-stored encrypted provider key in **Settings -> Models & budget** (or call `models.provider_key_clear` / `models.key_clear`), remove `compose.models.yaml` and `compose.litellm.yaml` from the Compose command, clear any `PANOPTES_*_KEY_FILE` (or `PANOPTES_OLLAMA_BASE_URL` / `PANOPTES_LLAMACPP_BASE_URL` / `PANOPTES_LITELLM_BASE_URL` and the `PANOPTES_LITELLM_OIDC_` settings) in `.env`, and recreate the API, worker and optional scanner.
3. Revoke or delete the API key at your configured provider (OpenRouter, Anthropic, OpenAI, Google Gemini, LiteLLM gateway, authenticated Ollama proxy, or authenticated llama.cpp server) and remove the key file from the host.

A [restored](./recovery.md) installation starts with model use off, the default caps and an empty `model_provider_secrets` table (backups never include encrypted provider keys). The spend ledger is restored. An administrator states the caps again (and re-enters any UI-managed key) to turn it back on. Hold releases are settings and are not restored, so every profile with an `unexpected_model` or `cost_over_bound` entry in the restored ledger is held again until an administrator releases it.

## Local rehearsal

`PANOPTES_OPENROUTER_BASE_URL`, `PANOPTES_ANTHROPIC_BASE_URL`, `PANOPTES_OPENAI_BASE_URL`, and `PANOPTES_GEMINI_BASE_URL` exist for tests and local rehearsal against a stand-in. Each adapter accepts them only for plain HTTP on `127.0.0.1` or `[::1]`; any other value refuses every call and records `invalid_setting`. Compose never forwards them into a container. For local Ollama, `PANOPTES_OLLAMA_BASE_URL` defaults to `http://127.0.0.1:11434`. For local llama.cpp (`llama-server`), `PANOPTES_LLAMACPP_BASE_URL` defaults to `http://127.0.0.1:8080`.

## Limits to know

- **The bound covers the request the desk sends, not everything a provider can bill.** Counting every byte as a token bounds the tokens of the request body. It does not cover tokens a provider adds on its side, such as a chat template or a preamble for structured output, a fee per request, or a higher price tier above a context size. The 1.25 factor and the price ceilings leave room, and one call that costs more than its bound holds its profile.
- **Provider keys on the OpenRouter account are not counted.** When an account routes through its own provider key, the provider bills the inference and OpenRouter charges only its fee ([provider keys with batches](https://openrouter.ai/docs/guides/features/batch-api/byok)). The desk reads `usage.cost`, which is the amount charged to the OpenRouter account ([usage accounting](https://openrouter.ai/docs/cookbook/administration/usage-accounting)), and the key's `usage_monthly` and `usage_daily`, which count credit spend only ([analytics and cost control](https://openrouter.ai/docs/cookbook/administration/analytics-cost-control)). Do not add provider keys to the account that owns this key.
- **A settings change applies from the next reservation.** The profile is read before a call reserves its bound. The switch, the holds and the caps are read at the reservation. A change saved after a call's reservation does not stop that call.
- **The key reading can be old.** `key_present` is the worker's last reported reading. A stopped worker cannot correct it. Each call reads the key file itself, so a missing key still refuses the call with `key_missing`.
- **OpenRouter's usage figure can be old**, in both directions, as described under [Watch spend](#watch-spend).

## What is not verified

No request has been sent to OpenRouter from this code, because the build had no key. The client was tested against a local stand-in that follows the documented shapes. These points rest on documentation alone, and the code fails safe on each:

| Open point                                                                                                                                                                                                                                              | What the desk does                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Whether `zdr`, `data_collection`, `require_parameters` and `max_price` can all be combined, with and without the Auto router. Each is documented alone in [provider selection](https://openrouter.ai/docs/guides/routing/provider-selection).           | It sends all four on every request. If no endpoint qualifies, for example because none supports the output limit of a text call, OpenRouter answers 404 and the call fails as `no_allowed_model` at no cost.                                            |
| The type of `max_price.prompt` and `max_price.completion`. The routing guide shows numbers; the [OpenAPI document](https://openrouter.ai/openapi.json) declares strings.                                                                                | It sends decimal strings, following the OpenAPI document. A rejected request fails as `bad_request` at no cost.                                                                                                                                         |
| Whether `usage.cost` is always present. The [API overview](https://openrouter.ai/docs/api_reference/overview) marks it optional; [usage accounting](https://openrouter.ai/docs/cookbook/administration/usage-accounting) says usage is always included. | A missing cost settles the call at its full bound and marks it `bound`.                                                                                                                                                                                 |
| Whether the response's `model` is always one of the requested ids, or can be a dated revision of one.                                                                                                                                                   | Any other id holds the profile after one call.                                                                                                                                                                                                          |
| Which status a spent limit returns. The [errors page](https://openrouter.ai/docs/api_reference/errors-and-debugging) documents 403 and the [limits page](https://openrouter.ai/docs/api_reference/limits) also lists 402.                               | It classifies by `error.metadata.limit_source` first and treats both statuses as refusals at no cost.                                                                                                                                                   |
| The shape of `tool_calls`. The overview documents `{id, type: "function", function}` on the message.                                                                                                                                                    | No tools are sent in this release. A tool call in an answer has no text, so the call fails as `invalid_output`.                                                                                                                                         |
| Whether a provider charges for a request that OpenRouter answered with an error status. The errors page says prompt processing can be charged "in some cases".                                                                                          | A 408 or 5xx status settles at the full bound. Any other status than 200 counts as no spend, on the reading that no model ran. The 15-minute key check reads OpenRouter's own usage figure and stops work when it reaches the monthly or the daily cap. |
| The retention policy of the Auto router's decision model.                                                                                                                                                                                               | Auto is the default only for the two profiles meant for short, redacted text.                                                                                                                                                                           |
| Whether uid 1000 can read a Compose file secret on your host. It was checked on one Linux host with Docker, as described above. Rootless Docker, user namespaces or a host security module can differ.                                                  | An unreadable file shows as `key_present: false` and every call is refused with `key_missing`.                                                                                                                                                          |

No request has been sent to a real LiteLLM gateway or broker either. Those paths were tested against local stand-ins, and these points are open:

| Open point                                                                                                                | What the desk does                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Whether every model behind a gateway accepts `reasoning_effort: "none"`.                                                  | It sends the value on structured calls. A model that refuses it answers 400 and the call fails as `bad_request` at no cost. Choose `default` to leave the value out.          |
| Whether `/v1/messages` answers carry `x-litellm-response-cost`.                                                           | A missing cost settles the call at its full bound.                                                                                                                            |
| Which status and error type each gateway version gives for an expired key, a spent budget or a model the key may not use. | It reads the gateway's `error.type` first. A spent budget is `limit_reached` and a denied model is `no_allowed_model`. Neither makes the worker ask a broker for another key. |
| Whether the metadata server addresses in the chart's network policy fit every GKE network setup.                          | The policy allows the documented addresses. A blocked one shows as an identity token the worker can't get.                                                                    |

Before turning model use on in production, make one test call per profile with a real key and compare the ledger with OpenRouter's activity page.
