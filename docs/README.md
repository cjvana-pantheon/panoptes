# Panoptes handbook

Use this desk to trace a CI report to a service owner, coordinate an incident and document a release decision. Start with a fictional report in a local installation. Keep work records inside approved systems.

## Review urgent work

Use [behavioral severity and evidence](behavioral-edr-siem.md#how-to-prioritize-insights) to prioritize unusual activity. Check **Jobs** for the hourly run when the insight list is empty.

For a scheduled or interactive read-only review, follow [Review urgent work](agents.md#review-urgent-work). A model provider is optional. Review the [investigator status](investigations.md#check-server-progress) before requesting another draft.

## Start here

| You need to                     | Start with                                                                                                                                 | Verify                                                                            |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| Open a new workspace            | [Setup](setup.md) and [access](access.md)                                                                                                  | Sign in with a new link and confirm the role in your account menu.                |
| Read what to do next            | [Rundown, trends and reports](reports.md) and [work queues](workflow.md)                                                                   | Check the selected UTC day against the daily totals.                              |
| Try a report                    | [First report](first-report.md)                                                                                                            | Match the receipt to the workspace, branch and commit.                            |
| Read team notices               | [Inbox](inbox.md)                                                                                                                          | Check the unread count on this page before marking the page read.                 |
| Review an incident              | [Incident guide](incidents.md) and [behavioral ML, WAF, EDR and SIEM](behavioral-edr-siem.md)                                              | Confirm the case, owner, evidence window, behavioral signals, and current status. |
| Follow a shared package         | [Workspace inventory](workspaces.md) and [services](services.md)                                                                           | Check the latest inventory for each workspace.                                    |
| Run or support the installation | [Operator runbook](operations-runbook.md) and [Operator CLI](cli.md)                                                                       | Check the API, worker, backups, `panoptes doctor` and required feeds.             |
| Connect AI agents with MCP      | [Connect AI agents with MCP](mcp.md) and [agent guide](agents.md)                                                                          | Run `panoptes mcp test` with a read-only token from `/tokens`.                    |
| Connect a REST client           | [Integration guide](api.md) and [OpenAPI 3.1.0 specification](openapi.json)                                                                | Read the operations available to the caller before making a request.              |
| Change this product             | [Development](../CONTRIBUTING.md), [AGENTS.md](../AGENTS.md), [CLAUDE.md](../CLAUDE.md) and [agent engineering handbook](agents/README.md) | Update both human and agent references and exercise the change.                   |

## Work by responsibility

### Review changes

1. Preview [CI reports](report-intake.md) and inbound OpenVEX v0.2.0 / CycloneDX 1.4-1.6 VEX statements (`panoptes vex import`, [Operator CLI](cli.md)) and check the source coordinates before import.
2. Review affected packages and static reachability in [Workspaces](workspaces.md) and [scanning](scanning.md). Use [Services](services.md) to check team ownership.
3. [Review one vulnerability against the stored inventory](exploitability.md), record exploitability ratings, and prepare the wording of a public advisory. Changed vulnerabilities are reviewed on a schedule.
4. Assign [work, dual-clock deadlines, temporary WAF mitigations paired with root-cause remediation follow-ups, and time-boxed formal risk exceptions](workflow.md) (1-90d / critical `<= 30d` with compensating controls, early revocation, renewal chains, and automatic expiry; temporary WAF rules never close findings or pause SLAs). Make a [handoff](sharing.md) when another team owns the change.
5. Check the [release decision](releases.md) for the exact commit. Review the evidence if the check is incomplete.

### Handle incidents

- Start with [Alerts and Cases](incidents.md) and [Behavioral ML, Smart WAF Mitigations, eBPF EDR, and Partitioned SIEM](behavioral-edr-siem.md). Verify the source and the state of the [timeline](timeline.md).
- Inspect [activity](activity.md), the partitioned **SIEM** workspace on `/events`, the opt-in **Runtime EDR (eBPF)** workspace on `/cloud-posture`, ask [event questions](event-questions.md) and reuse [saved views](views.md).
- Coordinate [playbooks](playbooks.md), [response approvals](responses.md) and [notifications](inbox.md).
- Choose an [AI drafting provider and personal limits](investigations.md) (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, a LiteLLM gateway, or optional ChatGPT Codex) before requesting a draft. If a settings reply goes missing, [check the saved values](investigations.md#check-a-draft-that-is-still-running) before editing again. A reviewer owns the conclusion.

### Operate the service

- [Universal access gateways](access-gateways.md) covering all seven setup wizard access modes: localhost, Tailscale Serve, Cloudflare Access, reverse proxies (Caddy, Nginx, Traefik, Pangolin, HAProxy + Authelia/Authentik/oauth2-proxy/Custom), OIDC SSO, Gateway JWT (Pomerium, Google Cloud IAP, AWS ALB), and private WireGuard/VPN/LAN.
- [Sign in with OIDC SSO](oidc-sso.md) using PKCE (`S256`), JWKS key rotation, configurable trust modes (`allowlist`, `existing_accounts`, `idp_groups`, `issuer`), `allowed_groups` / `admin_groups` mapping, and live UI setup under `/providers`.
- [Sign in to the shared desk](shared-access.md) behind any supported access gateway (Tailscale Serve, Authelia, Authentik, oauth2-proxy, Pomerium, Google Cloud IAP, AWS ALB, OIDC SSO, reverse proxy, VPN/LAN, or Cloudflare Access), verify accounts, connect private clients, and recover a service.
- Seed a disposable local database with synthetic `Northwind Ledger` (`acme.example`) fixtures using `PANOPTES_DEMO_SEED=true pnpm demo` to explore every screen before connecting production repositories or cloud accounts.

- [Check a request in the API log](operations-runbook.md#inspect-a-failure-privately) to distinguish a canceled read from a failed service call.
- [Recreate both Compose services](operations-runbook.md#change-usage-sharing) after changing analytics settings. Open **Usage sharing** in the account menu to read the browser status. When an API request carries several measurements, count each one. Review [usage sharing](usage.md), the installation settings, [delivery limits](usage.md#delivery-limits-and-verification) and [internal dashboards](usage.md#read-the-dashboards).
- Manage [access and permissions](access.md), [configuration](configuration.md), [upgrades](setup.md), [Operator CLI (`panoptes`)](cli.md), [Kubernetes Helm chart](kubernetes.md), [automatic GHCR updates](auto-updates.md), [routine checks](operations-runbook.md) and [recovery](recovery.md).
- [Read Netlify publications and saved Dependabot alerts](provider-sync.md) with the Mac reader. Check the account, repository, status and timestamp before acting.
- Read [Model provider](models.md) and **Settings -> Models & budget** before letting the installation call a language model (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp `llama-server`, or a LiteLLM gateway) with its own key or local endpoint. It is off by default, capped per day and month up to 100 dollars, shown in the top-bar spend meter, and can be turned off in one click.
- [Add the optional repository scanner](scanning.md) (including deterministic zero-LLM static package reachability across JS/TS, Python, Go, and Rust with Composite Risk Score integration, [Agent Guard](agent-supply-chain-scanner.md) for AI agent instruction files, MCP servers, and IDE hooks, and the [HNDL PQC lifespan urgency scanner](hndl-pqc-scanner.md)) and review **Inventory** (Assets, Repositories & scans, Domains & hosts, Images, Attack paths) and **Code** (Pull requests, Advisories & supply, Licenses, Deep audit) to inspect scanned codebases, graph paths, SBOMs and advisories. See the [Zero-Day Supply-Chain Intent-Drift Scanner](intent-drift-scanner.md) for pre-CVE lockfile, capability, and typosquat analysis. Every scanner engine starts off.
- Read [Deep security audit](deep-audit.md) before enabling budgeted model-assisted code and PR diff reviews powered by the vendored `cloudflare/security-audit-skill`. It stays off until both `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED` and `model_settings.enabled` are turned on.
- Connect [read-only providers](providers.md), [OpenTelemetry, streaming SIEM, and eBPF EDR telemetry](telemetry.md), or the opt-in Linux eBPF CO-RE sensor ([behavioral ML, WAF, EDR, and SIEM](behavioral-edr-siem.md)). Check optional destinations and [data handling](../SECURITY.md).
- Review [governance](governance.md) (periodic human access reviews and data classes, clearly flagging unconfigured `0 selected` scope and disabled export reasons), [control evidence](controls.md) (automated technical coverage across all 7 compliance frameworks: SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM, and CNSA 2.0 PQC, plus severity SLAs and JSON/CSV/Markdown/OSCAL exports tagged with installation identity), [Static Customer Security and Trust Center](trust-center.md), **AI posture**, **Access & data** (CIEM and DSPM), **Hosted drift & sources**, plain-language **Search**, and [reports](reports.md). Record the scope and limitations of evidence before circulating it.

### Build and automate

- See [GitHub Action and SARIF 2.1.0 PR gate](github-action.md) to run multi-engine scans with PR diff scoping (`diff-base`, `panoptes scan --diff` / `--staged`, `--format pr-markdown`), deterministic fix hints, opt-in sticky PR comments, and pull request gating in CI.
- See [Connect AI agents with MCP](mcp.md) for stateless Streamable HTTP `POST /mcp` setup, strictly opt-in proxied HTTPS `/mcp` (`PANOPTES_PUBLIC_MCP_ENABLED=true` and Helm `config.publicMcp.enabled`), OS secret stores, and `panoptes mcp test`.
- See [Deterministic remediation recipes](remediation-recipes.md) (`panoptes fix-preview`) and [temporary WAF mitigation preview](cli.md#temporary-waf-mitigation-preview-panoptes-waf-suggest) (`panoptes waf-suggest`) to generate offline, read-only remediation playbooks, temporary edge rules paired with root-cause follow-ups, sanitized upgrade commands, shared-fix batches, and before/after patch previews from SARIF 2.1.0 or findings JSON reports without LLM calls.
- See [Defensive security dogfooding](security-dogfooding.md) (`pnpm dogfood` / `.agents/skills/panoptes-dogfood/SKILL.md`) to map repository and OpenAPI surfaces statically, enforce dual-principal authorization checks in a coverage ledger, and export honest Markdown, SARIF 2.1.0, and PTaaS intake reports.
- See [Authorized internal red-team workflows](redteam.md) to create a scope-first PTaaS-linked engagement, run safe probes and local or cloud model draft agents, review evidence, and export a digest-stamped coverage report from **Pentests -> Red team**.
- See [self-hosted Actions runners](runners.md) for optional KVM image builds, verification, Dependabot, rotation and recovery. The [development guide](../CONTRIBUTING.md) explains browser test setup and how to repeat a phone check.
- Read [Connect AI agents with MCP](mcp.md), the [agent operating guide](agents.md), [REST and MCP contracts](api.md), and the [OpenAPI 3.1.0 specification](openapi.json). The [operation index](operations.md) summarizes scope and access. The [machine reference](operations.json) describes inputs and outputs.
- Use the [brand and copy guide](BRAND_GUIDE.md) for wording and identity and the [design guide](DESIGN_GUIDE.md) for the console and accessibility.
- See the [repository overview](../README.md) for setup commands and the [MIT License](../LICENSE) for licensing terms.
