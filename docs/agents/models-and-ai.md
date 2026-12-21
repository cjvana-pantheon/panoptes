# Models, multi-LLM routing, and AI safety

[Agent handbook](README.md) / [Architecture](architecture.md) / [Operator model guide](../models.md)

Panoptes is **deterministic-first**. Every scanner engine, rulepack, attack-path graph query, CIEM/DSPM check, compliance rollup, release policy check, and keyword search functions 100% without any language model enabled. Optional LLM features start **off** by default, require explicit signed-in administrator configuration, run strictly through a transactional micro-dollar spend ledger, and produce labeled **Draft** outputs that never replace human decisions.

## Invalid draft recovery, sanitized diagnostics, and offline evaluation

On the next permitted server attempt, check the most recent run on the same item against the current evidence hash. Only an invalid server result on that snapshot adds concise retry instructions. Never include the rejected output. Keep the existing lease, delay, attempt ceiling, spend reservation and review checks. The server schema permits only `needs_more_data` when no signals exist.

- **Sanitized failure taxonomy (`packages/db/migrations/0071_investigation_diagnostics.sql`, `packages/core/src/investigator.ts`):** Every failed, expired, or stale run records a closed-allowlist `failure_category` (`wire_*`, `citation_out_of_range`, `verdict_unsupported`, `prose_redacted_empty`, `prose_format_invalid`, `prose_too_long`, `schema_invalid`, `provider_*`, `stale_evidence`, `lease_expired`, `interrupted`) -- never storing or returning raw provider text, prompts, or responses.
- **Call-ID correlation (`investigator.list`, `investigator.status`):** Left-joins `investigator_runs.model_call_id` to `model_calls.id` to expose sanitized `model_call_outcome`, `model_latency_ms`, `model_cost_micros`, and recent `failure_breakdown` (grouped by `category`, `stage`, and `model_call_outcome`) alongside separated `blocker`, `ready_queued`, `delayed_retries`, `manual_retry_required`, `active_server_runs`, and `drafts_awaiting_review` counts. This immediately separates wire refusals (`stage: 'wire'`, `model_call_outcome: 'invalid_output'`) from local normalization/validation rejections after a settled wire call (`stage: 'local_validation'`, `model_call_outcome: 'succeeded'`).
- **Benign formatting normalization (`flattenBenignBriefProse`, `normalizeServerBriefDetailed`):** Flattens light markdown emphasis, ATX headings, inline backticks around action/field names, leading bullet hyphens, and citation colons into plain prose BEFORE `redactBriefProse` while strictly failing closed on NUL bytes, lone surrogates, PEM markers, redacted-to-empty prose, out-of-range citations, and unsupported `true_positive`/`benign` verdicts with empty `evidence`.
- **Zero-cost synthetic evaluation (`pnpm eval:investigator`, `packages/capabilities/src/investigator-eval.ts`):** Offline deterministic harness exercising `caseModelMessages`, `serverBriefWireSchemaFor`, `normalizeServerBriefDetailed`, and `parseCaseBrief` across synthetic cases (true positive, benign, zero-signal, conflicting evidence, formatting quirks, prompt injection, and fail-closed replies) and reporting `valid_draft_rate`, `evidence_support_rate`, `reviewer_acceptance_rate`, `avg_latency_ms` / `p95_latency_ms`, and `cost_micros_per_accepted_draft` with zero network calls and zero spend.
- **30-case labeled synthetic triage benchmark (`pnpm benchmark:triage`, `packages/capabilities/src/triage-benchmark.ts`, `scripts/benchmark-triage.ts`):** Repeatable offline 30-case benchmark (`bench-01`..`bench-30`) covering genuine true positives (10), benign operations (5), abstention/`needs_more_data` (5), duplicate/correlated alerts (3), stale mid-run evidence mutations (3), and adversarial fail-closed guards (4). Strictly separates deterministic zero-LLM `fixture_invariants` (`fail_closed_rate`, `stale_input_rejection_rate`, `prompt_injection_contained`, `redaction_intact`, `citation_bounds_enforced`, `duplicate_correlation_rate`) from pluggable scripted `model_performance` profiles (`reference_accurate`, `over_dismisser`, `noisy_formatter`, `cautious_abstainer`, all explicitly tagged `live_model_verified: false`) measuring `wrong_dismissal_rate`, `abstention_accuracy`, `duplicate_handling_rate`, `evidence_support_rate`, `reviewer_acceptance_rate`, latency, and cost per accepted draft.

## Multi-LLM provider architecture

Model adapters live in `packages/models/src/` behind a unified structured-output and usage-accounting interface. Supported providers:

| Provider           | Transport and endpoint                                                                     | Primary use case                                                                                             | Guardrails                                                                                                                                                                         |
| ------------------ | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **OpenRouter**     | `https://openrouter.ai/api/v1/chat/completions` + `/api/v1/key`                            | Multi-vendor ZDR routing (`anthropic/*`, `openai/*`, `google/*`) with unified billing and key-limit polling. | Enforces `provider.data_collection: "deny"`, `provider.zdr: true`, `provider.require_parameters: true`, and `provider.max_price`; checks serving model against explicit allowlist. |
| **Anthropic**      | `https://api.anthropic.com/v1/messages`                                                    | Direct Claude inference without aggregator hop.                                                              | Strict exact model ID allowlist, server-enforced output token ceiling, zero-retention commercial API terms.                                                                        |
| **OpenAI**         | `https://api.openai.com/v1/responses` or `/chat/completions`                               | Direct GPT/reasoning inference with JSON Schema structured outputs.                                          | Strict exact model ID allowlist, `store: false`, bounded max output tokens.                                                                                                        |
| **Google Gemini**  | `https://generativelanguage.googleapis.com/v1beta/models/*`                                | Direct Gemini inference with JSON response schema.                                                           | Strict exact model ID allowlist, no model-training free-tier defaults on production keys.                                                                                          |
| **Ollama (Local)** | Local loopback (`http://127.0.0.1:11434` / `[::1]`) or explicitly allowlisted private host | Air-gapped or zero-egress on-premise inference.                                                              | Zero cloud egress; SSRF guard refuses arbitrary external URLs unless explicitly allowlisted; spend ledger still tracks tokens, latency, and local concurrency bounds.              |

Never send an application referer, site URL, end-user identifier, or session cookie to any cloud LLM provider.

## Provider-agnostic personal workstation runner (`scripts/investigator.ts`)

Personal case drafting never requires ChatGPT Codex. `scripts/investigator.ts` supports `--provider <openrouter|anthropic|openai|gemini|ollama|codex>` (or `PANOPTES_INVESTIGATOR_PROVIDER`, defaulting to `codex` for backwards compatibility with existing scripts), `--model` (`PANOPTES_INVESTIGATOR_MODEL`), and `--ollama-url` (`PANOPTES_OLLAMA_BASE_URL`):

- **Unified adapter dispatch:** For `openrouter`, `anthropic`, `openai`, `gemini`, and `ollama`, `scripts/investigator.ts` dispatches through `createModelProvider()` in `packages/models/src/router.ts` using the exact same redacted `CaseEvidence` snapshot (`caseModelMessages`), bounded `briefSchema` + `parseCaseBrief` (`redactBriefProse`), zero tool execution, and server-enforced 24-hour operator draft attempt caps (`investigator.take` / `investigator.finish`).
- **Workstation credential hygiene:** Resolves keys from mounted/configured `PANOPTES_*_KEY_FILE` paths first (failing closed if an explicit key file path is unreadable or malformed), falling back to local workstation env vars (`OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, or optional `OLLAMA_API_KEY`) validated against `isValidProviderKey()`. Keys are never persisted to disk or logged. Local Ollama defaults to `http://127.0.0.1:11434` with no key required and inherits `ollamaProvider` SSRF/DNS guards.
- **UI parity without DB migration:** **Investigations** and **Cases** display `Server AI` (`runner_kind: 'model_provider'`) and `Local runner` (`runner_kind: 'codex'`), keeping the PostgreSQL `runner_kind` enum 100% backwards compatible. **My draft usage** exposes a live **Personal draft provider** selector and links prominently to **Model providers** (`/models`), while framing direct ChatGPT sign-in clearly as **ChatGPT Codex (optional)**.

## AES-256-GCM UI secret vault (`model_provider_secrets`)

Administrators may supply provider API keys either via a read-only mounted secret file (e.g., `PANOPTES_OPENROUTER_KEY_FILE` mounted via Compose secret at mode `0400`) OR via the encrypted UI vault in **Settings -> Models & budget**.

Strict cryptographic and storage invariants in `packages/models/src/secret-box.ts` and `packages/models/src/key-file.ts`:

1. **Server-side host master key file:** Encryption requires `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` pointing to a readable 32-byte host file (32 raw bytes, 64 hex chars, or 44 canonical base64 chars, mode `0400`). **Never read the master encryption key or a provider API key directly from a raw environment variable.**
2. **Authenticated encryption:** Encrypts each key with **AES-256-GCM**, a fresh cryptographically random **96-bit IV**, and context-bound AAD (`panoptes:model_provider_secret:v1:<provider>`). Stores only ciphertext, IV, auth tag, masked preview (e.g., `sk-or-v1-...demo`), and scrypt fingerprint in `model_provider_secrets`.
3. **Precedence and access control:** Mounted secret files always take precedence over UI-encrypted keys when both are configured. `models.key_set`, `models.key_clear`, `models.provider_select`, `models.provider_key_set`, `models.provider_key_clear`, and `models.provider_test` are strictly `admin` + `account_only: true` + `mcp: false` (`models.providers_list` returns masked metadata only). No capability ever returns a plaintext key.
4. **Audit and backup exclusion:** Audit middleware deterministically strips `api_key`, `provider_key`, `openrouter_key`, and key-shaped tokens (`sk-*`, `AIza*`, etc.) from audit payloads. Database backups (`scripts/backup.mjs`) exclude `model_provider_secrets`, `model_settings` enablement, caps, and hold releases completely so restored installations always boot with AI **off**.

## ZDR pinning and router defaults

Every LLM call runs under a named profile (`triage`, `search`, `unit_rank`, `investigation`, `audit_review`) with exact model IDs (1 to 8 models; wildcards and aliases are rejected):

- **Pinned router (mandatory default for `unit_rank`, `investigation`, `audit_review`):** Sends the primary model plus ordered fallback models with strict ZDR and `data_collection: "deny"`. Source code and incident case payloads MUST default to Pinned routing so no external decision router inspects sensitive text outside ZDR guardrails.
- **Auto router (allowed default only for short redacted `triage` and `search`):** Uses OpenRouter Auto Router constrained by `allowed_models` and `cost_tier`. Document clearly that the Auto Router decision step runs outside endpoint ZDR filters.
- **Deterministic fallback:** When models are off, unconfigured, held, or over budget, `search.ask` degrades immediately to deterministic keyword search without throwing an error or calling any provider.

## Transactional hard spend ledger

Every model invocation MUST go through `runModelCall` in `packages/capabilities/src/models.ts`. Never call a provider SDK directly from a route, capability, or worker loop.

- **Micro-dollar accounting:** `1,000,000` micro-dollars = `$1.00 USD`. Defaults: monthly cap `$100` (`100000000`, hard DB ceiling unless changed by migration), daily cap `$10` (`10000000`, cannot exceed monthly cap), plus per-profile per-call caps.
- **Conservative upper-bound reservation:** Before sending any HTTP request, Panoptes computes a worst-case bound (`bytes * 1.25 * input_ceiling + max_output_tokens * output_ceiling`) and locks + reserves that full bound inside PostgreSQL so concurrent workers cannot race past a cap.
- **Ledger state machine:**
  - `reserved` -- In flight (counts at full bound). Reaped as `abandoned` and settled at full bound after `15 min` if a worker crashes mid-call.
  - `settled` -- Answered (`cost_source = 'reported'`), or timed out/5xx/408/missing-usage (`cost_source = 'bound'`, failing safe in the over-counting direction).
  - `failed` -- Provider refused before running inference (`400`, `401`, `402`, `403`, `404`, `429` with zero usage); counts `$0`.
  - `released` -- Request never left host (e.g., key file missing); counts `$0`.
  - `refused` -- Local cap refusal (`budget_exceeded` or `per_call_cap`); counts `$0`.
- **Automatic profile holds:** If a provider returns a serving model outside the profile's exact allowlist (`unexpected_model`) OR reports a cost exceeding the reserved bound (`cost_over_bound`), Panoptes records the real cost and **holds the entire profile** immediately. Subsequent calls fail closed with `disabled` (`profile_held`) until a signed-in administrator audits the ledger entry and explicitly passes `release_holds: ["<profile>"]` in `models.settings_set`.
- **Zero automatic retries:** `runModelCall` never retries failed LLM requests automatically.

## Prompt-injection boundaries, defensive threat modeling, and bounded citations

Panoptes AI workflows are **100% defensive**: models assist with case investigation briefs, plain-language search planning, budgeted deep code audits, and defensive **STRIDE threat-model / purple-team tabletop briefs** (plus **OWASP LLM Top 10 and MCP guardrail auditing**). Never add prompts, tools, or workflows that generate offensive exploit payloads, automated attack scripts, or unauthorized active exploitation steps.

All text fed into an LLM (repository source, commit diffs, SARIF findings, case notes, provider events) is attacker-controlled **untrusted data**:

1. **Strict untrusted framing:** Keep system instructions strictly separated from untrusted evidence payloads. Mark every model response as untrusted when stored, rendered in UI, returned over MCP, or passed to downstream processing. Never execute shell commands, SQL, or write capabilities proposed by a model without human approval.
2. **Dynamic per-case citation bounds (`packages/core/src/case-prompt.ts`, `packages/capabilities/src/investigator-server.ts`):**
   - `prepareCaseEvidence` interpolates the exact valid 1-based signal range `1..${signals.length}` into the prompt and explicitly forbids citing indices from `context.events`, `alerts`, or `timeline`. When `signals.length === 0`, the prompt requires `evidence: []` and `verdict: "needs_more_data"`.
   - `serverBriefWireSchemaFor(signalCount)` dynamically constructs the Zod + JSON Schema passed to the provider (`z.array(z.int().min(1).max(signalCount)).max(Math.min(50, signalCount))` when `signalCount > 0`, and `z.array(z.int().min(1).max(1)).max(0)` when `signalCount === 0` so `z.toJSONSchema(..., { io: 'input' })` emits clean `maxItems: 0` without invalid `not: {}` schemas).
   - `normalizeServerBrief` enforces out-of-range citation rejection a second time as defense-in-depth.
3. **Defensive threat-model and purple-team briefs:** STRIDE threat-model summaries, attack-path blast-radius narratives, and MITRE ATT&CK detection-coverage gap briefs ALWAYS start from deterministic graph, rule, and telemetry facts first; optional ZDR-pinned LLM synthesis cites only verified node/rule IDs, stays labeled `Draft`, and never replaces manual threat-model sign-off.

## Fail-closed redaction: `redactCaseText` vs `redactBriefProse`

Panoptes deliberately maintains two complementary redactors in `packages/core/src/investigator.ts` (plus `redactSourceForAudit` in `packages/models/src/redact.ts` for deep-audit code snippets):

- **`redactCaseText` (untrusted DB/user inputs BEFORE sending to models):** Ultra-strict fail-closed redactor used in `caseContextSchema`, `case-context.ts`, and `packages/models/src/redact.ts`. Strips PEM blocks, bidi/control characters, URLs, emails, IPs, opaque tokens, key-value fragments, unknown headers, credential clauses, and caps length at `20,000` chars. **Never weaken `redactCaseText`.**
- **`redactBriefProse` (model-generated `summary` and `rationale` ONLY):** Idempotent, fail-closed prose redactor wired into `parseCaseBrief`, `normalizeServerBrief`, and `investigator.finish`. Because model inputs were already scrubbed by `redactCaseText` + `scrubKeyShapes`, `redactBriefProse` MUST:
  - Still strictly redact/reject PEM blocks, bidi controls, URLs, emails, IPv4/IPv6 addresses, high-entropy opaque tokens, prefixed keys (`panoptes_`, `sk-`, `ghp_`, `xox`, `eyJ`, `AKIA`), `key=value` assignments, unlisted hyphenated headers (`X-Custom-Header:`), and credential-value clauses (`Bearer <val>`, `Token <val>`, `Password: <val>`, `Password is <val>`, `Secret: <val>`, `API key: <val>`).
  - Preserve legitimate English security prose (words like `unauthenticated`, `authorization`, `token`, `tokens`, `webhook`, `credentials`, `password`, `signature`, `key`, `session`, timestamps, and benign section headings like `Observations:`, `Limits:`, `Limitations:`, `Evidence:`) with **0% truncation** when not followed by a secret value or delimiter.

## Local testing and verification

- Use `PANOPTES_OPENROUTER_BASE_URL`, `PANOPTES_ANTHROPIC_BASE_URL`, `PANOPTES_OPENAI_BASE_URL`, `PANOPTES_GEMINI_BASE_URL`, or `--ollama-url` (plain HTTP on `127.0.0.1` or `[::1]` only; refused for any other host and never forwarded by Compose) to test full spend-ledger reservation, settlement, abandonment, profile hold, citation-bound, and local investigator runner paths against loopback stand-ins.
- Run `pnpm --filter @panoptes/core test`, `pnpm --filter @panoptes/models test`, `pnpm --filter @panoptes/capabilities exec vitest run src/investigator src/case-context`, and `pnpm exec vitest run scripts/investigator.test.ts scripts/investigator-recovery.test.ts` after any AI or redaction change.
- Update this guide (`docs/agents/models-and-ai.md`), [docs/models.md](../models.md), [docs/investigations.md](../investigations.md), and [docs/deep-audit.md](../deep-audit.md) in the same PR.
