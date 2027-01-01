# Deep security audit

[Documentation](./README.md) / [Repository scanning](./scanning.md) / [Model provider](./models.md) / [Configuration](./configuration.md)

The optional deep audit engine runs budgeted, model-assisted code reviews and pull-request diff reviews on watched repositories using a pinned, vendored copy of `cloudflare/security-audit-skill` (MIT). It is **off by default** and makes no model call until both `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED=true` and `model_settings.enabled=true` are switched on.

## Case review boundary

The worker performs [behavioral analysis](behavioral-edr-siem.md#capabilities-and-console-views) locally. An hourly run consumes no deep audit budget and supplies no PR review verdict.

The [recent server attempts](investigations.md#check-server-progress) count case investigations only. They exclude deep audit calls. Use the audit run history for review progress.

## Vendored method and integrity

Prompts, attack classes, framework defaults and schemas are vendored at commit `ff8913ca900023b4b50b7d0db54fb9c321d7d29f` (`ff8913c`) under `vendor/cloudflare-security-audit-skill/` with its MIT [LICENSE](../vendor/cloudflare-security-audit-skill/LICENSE), [manifest.json](../vendor/cloudflare-security-audit-skill/manifest.json) and attribution in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Nothing is fetched from upstream at run time.

Before rendering any prompt, the scanner checks the commit SHA, `skillVersion` (`095116d14429`) and the SHA-256 digest and byte size of every vendored file against `manifest.json`. Any mismatch stops the run before a model call is sent. To verify locally with zero network calls:

```sh
node scripts/vendor-audit-skill.mjs --check
```

Updating to a newer upstream commit is a deliberate human-reviewed change using `node scripts/vendor-audit-skill.mjs --update <local-clone> --commit <40-hex>`.

## Deterministic planning, risk ranking and budget control

A full unbudgeted review of a large repository can span more than a thousand units. To keep reviews inside the installation's 100-dollar monthly ceiling, deep audit splits planning and ranking (zero model calls) from budgeted model execution:

1. **Deterministic unit planning**: Groups auditable source and configuration files into bounded packets (`max_files` default `12`, `max_bytes` default `64,000`) with stable unit IDs (`u001..uNNN`) and SHA-256 `blob_hash` digests. Excludes vendored trees, generated/minified artifacts, binaries, lockfiles, tests and ordinary documentation while keeping security-steering files (`.github/`, `AGENTS.md`, `CLAUDE.md`, `supabase/functions/`, `migrations/`, auth, billing, export and sharing code).
2. **Stale-only baseline skipping**: With `stale_only: true` (the default), units whose `blob_hash` matches a previously reviewed unit of the same repository, branch and `skillVersion` are marked `skipped_unchanged` and spend zero model budget.
3. **Platform risk ranking**: Scores units deterministically by platform security signals so the highest-risk code runs first:
   - `verify_jwt = false` in `supabase/config.toml` or function configuration (`+50`)
   - Public edge functions under `supabase/functions/` or `netlify/functions/` (`+40`)
   - Auth, session, token, capability, RBAC or middleware code (`+35`)
   - SQL migrations, RLS policies and `SECURITY DEFINER` routines (`+35`)
   - Webhooks, billing, Stripe, exports and public share tokens (`+30`)
   - CI workflows, container files and `AGENTS.md` / `CLAUDE.md` (`+25`)
   - Open high or critical findings on unit files (`+45` critical / `+30` high, capped at `+90`)
   - Recent PR diff churn (`+25`) and never-reviewed age (`+10`)
4. **Verification reserve and hard budget cap**: Before launching each unit review call, the engine reserves budget for second-pass verification sessions (`verify` calls, 1 session per 10 candidate findings, minimum 1 session). If the next unit bound plus the verification reserve would exceed `budget_micros` (or the global daily/monthly cap in `model_calls`), unit reviews stop cleanly, remaining units are marked `skipped_budget`, and the reserved budget verifies all candidate findings already collected.

## Privacy, redaction and prompt-injection safety

- **Source-aware redaction**: All repository code and diffs sent to the active server model provider (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, or LiteLLM AI gateway) pass through `redactSourceForAudit` via `untrustedSource(...)` inside `@panoptes/models`. Unlike case redaction (which withholds code-like text above 20,000 characters), source-aware redaction preserves code structure and line numbers while deterministically scrubbing private key blocks, JWTs, API keys, hardcoded passwords/secrets, database URL credentials, webhook URLs and secret query parameters.
- **Model routing and retention**: Every call routes through `@panoptes/capabilities`'s spend ledger (`model_calls`) using the active server provider and the `audit_review` profile, enforcing Zero Data Retention (`zdr_enforced`) on remote providers. When using OpenRouter, `audit_review` is pinned by default (`anthropic/claude-opus-5.5` with `openai/gpt-6.1-sol` fallback) so source code does not pass through OpenRouter's Auto decision model, and every request sends `provider.data_collection: "deny"`, `provider.zdr: true`, `provider.require_parameters: true` and `provider.max_price`; an administrator can override the profile via `models.settings_set`. Local loopback Ollama and llama.cpp run with zero cloud egress.
- **Prompt-injection and schema enforcement**: Packets carry Cloudflare's `DATA_RULE` and `SECRET_RULE` with explicit data framing markers (`=== REVIEW DATA ===`, `=== CHANGE DATA ===`, `=== CHECK DATA ===`). Responses are treated as `UntrustedText` and parsed strictly with Zod against Cloudflare's `FINDING`, `review-schema.json` and `verify` contracts. Malformed JSON, prose, unknown fields or out-of-unit paths fail the unit cleanly (`status: failed`) and are never reported as "no findings".

## Second-pass verification and provenance

Every candidate finding undergoes a separate second-pass verification call (`deep_audit:verify`) that inspects the claim against source excerpts and records one verdict:

| Verdict        | Stored in `deep_audit_findings` | Filed in `findings`                                    |
| -------------- | ------------------------------- | ------------------------------------------------------ |
| `confirmed`    | Yes                             | Yes (`source: deep_analysis`, `deep_audit:<category>`) |
| `primitive`    | Yes                             | Yes (`source: deep_analysis`, `deep_audit:<category>`) |
| `refuted`      | Yes (never deleted)             | No                                                     |
| `not_security` | Yes (never deleted)             | No                                                     |
| `unclear`      | Yes (never deleted)             | No                                                     |

- **Refuted findings stay recorded**: `deep_audit_runs`, `deep_audit_units` and `deep_audit_findings` grant no `DELETE` privilege to `panoptes_app`. Every refuted, non-security or unclear verdict keeps its reason and evidence for human review.
- **Full provenance**: Filed findings carry `model_call_id`, `verify_call_id`, serving model IDs, `unit_id`, `blob_hash`, `commit`, `skill_commit`, `skill_version`, `verdict`, `confidence` and `no_code_ran: true`. Rule names starting with `deep_audit:` under `deep_analysis` are reserved for the system actor in `findings.file`.
- **No automatic closure**: Deep audits never close findings in `findings`. Absence from a later run is not proof of a fix; humans own triage and resolution.

## Operations

See the [operation index](./operations.md) for full request and response schemas.

| Operation             | Access                 | Purpose                                                                                                |
| --------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------ |
| `deep_audit.plan`     | `read`                 | Deterministic dry-run preview of ranked units, stale vs unchanged counts and estimated cost (0 calls). |
| `deep_audit.launch`   | `admin` (account only) | Queues a budgeted unit review (`mode: unit`) or PR diff review (`mode: diff`) for a watched repo.      |
| `deep_audit.runs`     | `read`                 | Lists audit runs with spend, unit status counts and verdict counts.                                    |
| `deep_audit.findings` | `read`                 | Lists all candidate findings across every verdict with full model and verification provenance.         |

## Scanner credentials and build isolation

Deep audits still execute model calls in the scanner. Helm therefore mounts provider key files and gateway identity there only when `scanner.engines.deepAudit=true`; its host vault key is mounted only for `deepAudit` or `redteam`. Keep the matching Compose mounts when running deep audits. Red-team model drafts instead delegate to the worker and require no scanner provider-key mount.

A deep audit does not execute audited repository code. The separate [repository-build action](redteam.md#offensive-actions) requires fresh administrator acknowledgement, Linux Bubblewrap isolation, and verified delegated cgroup limits. Its isolated runner exposes no scanner secret mounts, parent processes, or network access; default hardened Compose and Helm deployments block builds without a dedicated delegated runner. Enabling deep audit or installing its credentials does not authorize that action.

## Enabling deep audit

1. Configure and turn on the active [model provider](./models.md) (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, or a LiteLLM gateway) with an approved monthly cap (at most 100 dollars) and mount either the matching `0400` provider key file (`PANOPTES_*_KEY_FILE`) or `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` (for UI-managed keys) read-only into the scanner process. For a LiteLLM key file on Compose, add this to `compose.local.yaml` beside `compose.litellm.yaml`:

   ```yaml
   services:
     scanner:
       environment:
         PANOPTES_LITELLM_KEY_FILE: /run/secrets/litellm_key
       secrets:
         - source: litellm_key
           target: /run/secrets/litellm_key
   ```

   With an [OIDC broker](./models.md#get-keys-from-an-oidc-broker), the scanner needs an identity of its own, because a broker can revoke the worker's key when the scanner asks for one.

2. Set `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED=true` in `.env` and recreate the scanner service.
3. Run `deep_audit.plan` first to preview unit ranking and estimated spend (zero model calls).
4. As a signed-in administrator, launch a bounded run with `deep_audit.launch` and an explicit `budget_micros`.

## Coverage limits

- Units ranked below the budget cut (`skipped_budget`) are not read by the model.
- No code from audited repositories is executed; findings are static leads verified against source excerpts.
- Single-pass packet review and incremental `stale_only` runs can miss defects that span multiple units or unchanged files affected by a change elsewhere.
- `deep_audit.launch` sets `max_attempts: 1` so paid model runs are never retried automatically.
