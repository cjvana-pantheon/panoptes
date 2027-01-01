# Authorized internal red-team workflows

[Documentation](./README.md) / [Pentests and retests](./README.md) / [Agent guide](./agents.md)

Panoptes can run an authorized internal red-team workflow beside an existing PTaaS engagement. The workflow maps attack surface, derives a risk-ordered coverage ledger, runs safe probes, and optionally asks local or cloud-hosted model agents for draft analysis. A person reviews agent output and findings before they become confirmed records.

The default `scans`, `agents`, and `hybrid` modes are defensive and non-destructive. The `offensive` mode adds explicitly acknowledged, admin-only exploit chains, controlled credential variations or credential stuffing, and allowlisted repository build scripts. Automatic probes remain GET/HEAD-only, and agents still return drafts rather than sending target traffic themselves. The optional scanner service must be running to execute queued work. Set `PANOPTES_SCANNER_REDTEAM_ENABLED=true` to register the red-team handlers; it is off by default, like the other scanner engines.

## Before you start

1. Create or choose a PTaaS engagement. A red-team workflow links to it and can file accepted findings into the existing finding lifecycle.
2. Sign in as an active administrator for execution and execution-rule changes. Draft reads and non-secret surface mapping can use the narrower triage role.
3. Configure the scanner with `PANOPTES_SCANNER_REDTEAM_ENABLED=true` and, only if you want model agents, the existing model provider settings. Local Ollama and llama.cpp and cloud providers use the same ZDR, redaction, key, and spend controls as other Panoptes model calls.
4. Configure `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE` before storing a principal authorization value. The key is a server-side 32-byte secret file, not an environment-variable secret. The API, worker, and scanner must be able to read this file when they decrypt stored secrets: the API seals stored authorization values, the worker opens provider credentials for agents, and the scanner opens principal authorization for authenticated probes. If the scanner cannot read the file, each probe for that principal is blocked with "A principal authorization could not be decrypted; no request was sent for that principal." Keep the long-lived key out of the default scanner. Mount it read-only only when authenticated probes or separately enabled deep audits need it. Repository builds run in the isolated Linux runner below, which does not expose scanner secret mounts.
5. Write down the authorization for every target. A workflow with no include rule cannot send network traffic.

The Pentests screen has a **Red team** view. It uses synthetic examples such as `demo/api-service` and `example.test`; do not paste real credentials into documentation, screenshots, or shared fixtures.

## Create a workflow

Choose an engagement, a name, a mode (`internal` or `bounty`), and an environment (`local`, `staging`, or `prod`). You can provide a watched source repository and branch, a base URL, a per-host request rate, a model budget, and an execution mode:

- `scans`: deterministic mapping and safe probes.
- `agents`: model-backed draft work; automatic safe-probe jobs are not queued.
- `hybrid`: both safe probes and model agents.
- `offensive`: safe probes and model agents, plus separately acknowledged offensive action jobs.

`auto_advance` queues safe probes for `scans`, `hybrid`, or `offensive`, and one recon draft for `agents`, `hybrid`, or `offensive`. Later review and closure steps remain explicit human actions. You can always queue safe probes or a recon, hunt, or verify agent manually; manual safe probes also work in `agents` mode. Offensive actions always require a separate administrator action and acknowledgement, even in `offensive` mode. The default agent profile is `investigation`; another existing profile can be selected for a run. A blank provider selection uses the active provider.

### Scope rules

Enter one rule per line in the workflow form:

```text
include example.test
include https://example.test/api/*
include 10.20.0.0/16:8000-8100
include [::1]:8080
exclude example.test/admin/*
```

The parser supports hostnames, wildcard subdomains, explicit ports and port ranges, IPv4 and IPv6 CIDRs, bracketed IPv6 hosts (including host/path rules), URL/path rules, and path globs. Host-only rules allow ports 80 and 443; an explicit port or range narrows them. Includes must be explicit. Excludes win over includes. Encoded and normalized path variants are checked so an encoded dot segment cannot escape an include or enter an exclude. Scope URLs cannot contain credentials, queries, or fragments; a target query is input data and does not change the authorized path. Malformed stored rules, malformed percent encoding, and excessively nested encoding fail closed rather than becoming an allow.

A `local /absolute/path` rule describes a local file or process surface. It does not authorize an HTTP request. Invalid rules never become implicit allows. Changing scope rules requires an active administrator and a signed-in browser session.

### Test principals

When credentials are needed, use the workflow form's **Principals** section. Each principal has separate **Principal name**, **Role**, **Tenant**, and optional **Authorization** fields.

For example, fill the first principal with name `user-a`, role `user`, tenant `tenant-a`, and authorization `Authorization header value for user A`. Select **Add principal** to add another principal, then fill the new principal's fields with `user-b`, `user`, `tenant-b`, and `Authorization header value for user B`. Principal names must be distinct after trimming surrounding whitespace. Authorization is optional. Use two distinct tenants for object-level checks and two distinct roles for role-level checks. Checks requiring one, two, or roles principals use sealed authorization for every selected principal; anonymous requests are used only for checks that explicitly require no principal.

Use sealed principal authorization values for credentials in HTTP actions. Request paths and body templates may reference only the exact supported `{{authorization}}`, `{{principal}}`, `{{role}}`, and `{{tenant}}` placeholders for that metadata. Known literal credential patterns are refused before durable action enqueue; arbitrary request text must still contain no secrets. The action audit keeps identifiers, action enums, and counts rather than raw templates or paths, including invalid or denied attempts. This pattern check is not proof that arbitrary text contains no secret.

Authorization values are encrypted with AES-256-GCM, a fresh 96-bit IV, and workflow/principal-bound additional authenticated data. API responses contain only a fixed **Configured** authorization status and fingerprint, never plaintext or authorization fragments. The existing audit redactor also removes `authorization` fields. Principal writes are account-only and are not MCP tools.

## Start, map, and review

The lifecycle is `intake`, `mapping`, `planned`, `testing`, `review`, `closing`, `reported`, or `failed`.

1. **Start:** the administrator explicitly acknowledges active testing. At least one non-local include rule and the acknowledgement are required. Start queues `redteam.map`.
2. **Map:** the scanner fetches a bounded tree from an enabled watched repository and branch without executing it, imports supported source surfaces and OpenAPI JSON/YAML documents, and can also use a base URL or manually added surfaces. A pinned `source_commit` must match the fetched branch tip; otherwise mapping stops. The fetched commit and any truncation or skipped input are recorded. It derives checks by surface kind, method, reachability, parameters, and tags. Existing pass, finding, and blocked outcomes are not overwritten by a replan.
3. **Test or agent:** automatic work follows the execution mode. Manual **Safe probes**, **Offensive action**, and agent actions are also available. A route with a relative location needs a base URL before it can be probed. The scanner delegates agent runs to the worker; the worker owns provider credentials and model execution. In `offensive` mode, agents can propose structured `offensive_actions`; review the full proposal and accept the draft first. An administrator then selects **Review and queue action** to inspect the prefilled action dialog, supplies a new acknowledgement, and queues it explicitly. Opening that dialog does not execute the action.
4. **Review:** accept or reject agent-suggested surfaces, review check outcomes, and accept or reject agent drafts. A confirmed agent assessment requires a finding draft. Accepted findings are filed into PTaaS; rejected drafts do not create findings.
5. **Artifacts and report:** record any test artifact with a nonblank description and explicit nonblank cleanup instructions, mark cleanup complete after verification, then generate a Markdown report with scope, findings, surface coverage, blocked and not-done checks, and artifact cleanup. The report is SHA-256 digest-stamped. Multiline reproduction, impact, remediation, and cleanup text is rendered inside literal text blocks so embedded Markdown headings or fences cannot create report sections. Single-line report labels escape Markdown and HTML markup rather than interpreting it. The detail screen loads bounded pages and offers independent **Previous page** and **Next page** controls for surfaces, checks, evidence, findings, artifacts, and agent runs. Follow each list cursor until it is exhausted to review the complete ledger. The report is a coverage summary, not the full record: it omits evidence, agent details, and check-to-surface associations, so it cannot restore those details after truncation.

An administrator can select **Revoke execution consent** to persist `write_acknowledged=false`. It blocks future dispatches and build starts; an in-flight request or build may finish. It does not delete queued jobs or recall work already sent. Start, safe probes, offensive actions, and hunt/verify agents remain disabled until the administrator records acknowledgement again. Recon drafts remain available without active-testing consent.

## Probe and model safety

Automatic HTTP probes use GET, or HEAD only when the mapped surface explicitly declares HEAD. POST, PUT, PATCH, DELETE, and other write methods are blocked for manual review rather than sent automatically, including on non-route surfaces. Redirects are not followed. DNS answers are pinned to the validated addresses used for the connection. TLS probes require an HTTPS target. The shared per-workflow, per-host ledger enforces a rolling one-second request cap across scanner replicas.

A hostname that resolves to a private, loopback, link-local, metadata, or reserved address is refused unless the target is an explicit IP/CIDR scope or an explicit local loopback scope. This prevents a hostname from silently becoming an internal-network target. Every request is checked against scope again immediately before it is sent. The final admission check also verifies current environment, request rate, forbidden methods and classes, surface review, check review, and selected principal fingerprints; concurrent changes block the stale attempt. A shared per-workflow, per-host slot ledger enforces the configured request rate across scanner replicas.

Scope and workflow authorization are read again after DNS and immediately before reservation/send, so a concurrent scope replacement cannot authorize a stale request. Evidence stores the check, target path, selected response headers with sensitive URL components removed, status, byte count, truncation flag, and body SHA-256. It does not store response bodies or authorization headers. A transport or exposure observation can be marked as an observed pass with a limited note. Authentication, authorization, injection, and other checks remain `todo` until a person or an agent reviews the evidence; one HTTP status is not a pass verdict.

Model agents have no tool loop and cannot send target requests themselves. They receive fixed instructions plus untrusted, redacted context. `sanitizeRedteamAgentOutput` applies credential-pattern and prose redaction to model prose, source-like fields, and offensive action drafts before storage or human review. Reviewers must still treat that output as untrusted; pattern redaction is not proof that arbitrary text contains no secret. The scanner delegates each run to the worker through a durable, deduplicated handoff. The worker resolves provider credentials and uses the shared ZDR, redaction, output-validation, and global micro-dollar ledger; red-team agents require no provider key files in the scanner. Helm mounts provider files and gateway identity there only for the separately enabled deep-audit engine (`scanner.engines.deepAudit=true`); repository builds still use an isolated Linux runner. The workflow also reserves its own exact bound before a call and reconciles it afterward. A failed shared-ledger settlement retains a durable retry record; retrying settlement does not call the model again. Stale reservations from interrupted runs are recovered once. If durable pending settlement metadata exists, recovery first retries that exact charge. Otherwise a reserved or settled model call remains counted, with an unresolved reservation settled at its bound; only a call that never reserved is released. A profile change before dispatch refuses the stale prepared call. Draft publication, evidence, spending, and worker queue completion commit together after the current job lease is verified. Restore applies the same rule and marks interrupted model runs failed without accepting their output.

### Offensive actions

`redteam.offensive_queue` supports four explicit action types:

- `exploit_chain`: up to eight scoped HTTP steps with explicit methods, paths, and optional body templates.
- `brute_force` (**Credential variations** in the console): a configured maximum of one to one hundred attempts across the selected sealed principals, visited in selection order. A blocked or failed dispatch ends the action early. Each principal's first request uses its original authorization value. Subsequent rounds append `:1`, `:2`, and so on to the entire value, including any authorization scheme prefix. That varied value is sent in the `Authorization` header and replaces `{{authorization}}` in body templates. This action does not search a password list or dictionary.
- `credential_stuffing`: one attempt for each selected sealed principal, with distinct tenant or role metadata retained in the workflow.
- `repository_build`: `pnpm build`, `npm run build`, or `yarn build` in a disposable checkout of the watched repository and branch. A pinned `source_commit` must match the fetched tip.

Every action requires an active signed-in administrator, the workflow's active-testing acknowledgement, and a new action acknowledgement. For HTTP actions, the scanner checks the current workflow, surface identity, location, method, review state, forbidden methods, scope, DNS/private-address policy, and shared rate limit again before sending. Policy changes restart DNS validation and reservation; another change blocks the request. For repository builds, it checks write acknowledgement and the source repository, branch, and commit again after fetch and before execution. Aborted builds are marked unsuccessful and their process groups are killed. Offensive jobs have one attempt so a retry cannot repeat write requests or a build. Evidence contains target paths, methods, principal fingerprints, response metadata, and hashes, never request bodies, response bodies, or authorization values.

Repository build scripts are arbitrary code. They require Linux with the bundled Bubblewrap runner, working user, PID, mount, and network namespaces, and a dedicated delegated cgroup-v2 subtree configured through `PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP`. Each build must receive a fresh cgroup that enforces 512 MiB memory, zero swap, one CPU, and 64 tasks. An unavailable runner or namespace failure blocks the build; there is no host-process fallback. The runner reads the fetched Git objects through a read-only mount and creates the checkout inside a private tmpfs capped at the smaller of the configured checkout limit and 512 MiB. That tmpfs and the process share the memory limit, so usable source and build space is smaller. The build receives a cleared environment, read-only system tools, its own process namespace, no scanner secret mounts, no shared scratch writes, and no network access. The standard scanner image includes npm and pinned pnpm. Yarn requires a custom trusted toolchain. The requested package manager and build dependencies must already be available in the authorized source or read-only system toolchain; dependency installation over the network is unavailable. Output and runtime are bounded, and completion, timeout, and abort remove the process group. macOS cannot run this build action directly. The default hardened Compose and Helm scanner deployments do not delegate cgroups and therefore block repository builds. Provision a dedicated delegated runner before using this action; keep the default container capabilities and host isolation intact. HTTP actions, mapping, probes, and model drafts do not require this build runner. Agent-proposed actions remain drafts until a person accepts the draft and an administrator queues them; model output never executes a shell command or write request by itself.

If a provider is disabled, unconfigured, held, over budget, or returns an invalid answer, the agent run fails with a sanitized reason. It never turns that failure into a pass or a confirmed finding.

## Coverage status

| Status    | Meaning                                                                                                    |
| --------- | ---------------------------------------------------------------------------------------------------------- |
| `todo`    | Planned or evidence gathered, but no reviewed outcome yet.                                                 |
| `pass`    | A limited deterministic observation or human-reviewed outcome. Read the note.                              |
| `finding` | A linked finding exists.                                                                                   |
| `blocked` | A scope, principal, method, network, rate, or provider precondition stopped the work. No pass is inferred. |
| `na`      | Excluded by the engagement rules or rejected surface.                                                      |

Agent output is always a draft until human review. `not_run`, `blocked`, and `todo` are never displayed as `pass` or as zero findings.

## API and MCP boundaries

The capability registry includes `redteam.workflow_create`, `redteam.workflow_update`, `redteam.workflow_scopes_set`, `redteam.principal_upsert`, `redteam.workflow_start`, `redteam.workflow_test`, `redteam.offensive_queue`, `redteam.agent_queue`, `redteam.surface_create`, `redteam.surface_review`, `redteam.check_update`, `redteam.finding_create`, `redteam.agent_review`, `redteam.artifact_create`, `redteam.artifact_update`, `redteam.workflow_report`, `redteam.workflow_get`, and `redteam.workflow_list`.

Read operations are available with `read` scope. `redteam.workflow_get` accepts separate `surface_limit` / `surface_cursor`, `check_limit` / `check_cursor`, `evidence_limit` / `evidence_cursor`, `finding_limit` / `finding_cursor`, and `artifact_limit` / `artifact_cursor` inputs. Return each corresponding `surfaces_next_cursor`, `checks_next_cursor`, `evidence_next_cursor`, `findings_next_cursor`, or `artifacts_next_cursor` unchanged on the next page; a null cursor means that list is exhausted. Agent runs retain their own pagination. A first page is never the full ledger unless every cursor is null. Draft surface creation and report generation use `triage`. Workflow creation and execution-rule updates, execution start, safe-probe, offensive-action, and agent queue operations require an active signed-in administrator and are account-only. Principal-secret writes, surface/check decisions, finding creation, agent review, and artifact creation/cleanup are account-only and excluded from MCP; a signed-in member can perform the human review actions with `triage`. Use the signed-in Pentests screen for the review actions it provides. Principal-secret writes require the account-only `redteam.principal_upsert` capability; see Backup and recovery. Do not put principal authorization values in logs or shell history.

## Backup and recovery

Durable workflow, scope, principal metadata, surface, check, evidence, agent, finding, and artifact rows are included in backups. Ephemeral `redteam_request_slots` rows are omitted. Principal authorization remains encrypted; if the original host key is not restored, the Pentests screen cannot edit an existing principal's authorization. An active, signed-in administrator must use the account-only `redteam.principal_upsert` capability to re-enter each value, supplying `workflow_id`, `name`, `role`, `tenant`, and the new `authorization`. Enter the authorization through a protected input, and never write it to logs or shell history. Restore replays durable pending settlement before reconciling interrupted model calls with the shared ledger, settles an unresolved reserved call at its bound, releases only a call that never reserved, and marks running agent calls failed instead of continuing them on a different host. Reports separate draft findings from confirmed findings and record whether each finding was rechecked.

Run the recovery drill after changing this migration or the backup/restore policy:

```sh
PANOPTES_TEST_RECOVERY=1 pnpm exec vitest run scripts/recovery.test.ts
```
