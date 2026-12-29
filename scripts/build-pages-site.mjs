/**
 * Builds the static Panoptes documentation portal into `dist/pages/` for GitHub Pages.
 * Follows docs/BRAND_GUIDE.md and docs/DESIGN_GUIDE.md: dark ink ground (#0a0a0b),
 * warm paper light theme (#f5f4f0), self-hosted WOFF2 fonts, brand.css tokens,
 * embedded offline Brand/Design guides, Design Tokens JSON, OpenAPI 3.1.0 spec,
 * static search index (Cmd+K / /), copy-code buttons, interactive API & MCP explorer,
 * and sanitized Markdown guides with strict CSP and zero inline scripts or CDNs.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, posix, resolve } from 'node:path';
import { marked } from 'marked';
import { isCommand } from './entrypoint.mjs';

const REPO_WEB_BASE = 'https://github.com/eventools-io/panoptes/blob/main/';
const REPO_URL = 'https://github.com/eventools-io/panoptes';

export const PORTAL_GUIDES = [
  // Start here and deployment
  {
    source: 'README.md',
    output: 'overview.html',
    title: 'Overview',
    section: 'Start here',
    group: 'Start here and deployment',
    summary:
      'What makes Panoptes different, comparison matrix, 5-minute GHCR quickstart, and strictly defensive scope.',
  },
  {
    source: 'docs/README.md',
    output: 'docs/index.html',
    title: 'Operator handbook',
    section: 'Start here',
    group: 'Start here and deployment',
    summary: 'Task-oriented index across intake, workspaces, incidents, and operations.',
  },
  {
    source: 'docs/setup.md',
    output: 'docs/setup.html',
    title: 'Setup and upgrades',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Install with internal-only Compose PostgreSQL 17 (opt-in compose.db-loopback.yaml), container-first admin bootstrap, and safe upgrades.',
  },
  {
    source: 'docs/configuration.md',
    output: 'docs/configuration.html',
    title: 'Configuration reference',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Environment variables, secret file paths, listener separation, opt-in public /mcp, OIDC trust modes, Compose overlays, and scanner toggles.',
  },
  {
    source: 'docs/access-gateways.md',
    output: 'docs/access-gateways.html',
    title: 'Universal access gateways',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Configure Localhost, Tailscale Serve, Cloudflare Access, reverse proxies (including Pangolin), OIDC SSO, Gateway JWT, or VPN/LAN.',
  },
  {
    source: 'docs/oidc-sso.md',
    output: 'docs/oidc-sso.html',
    title: 'OIDC single sign-on (SSO)',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'OIDC PKCE S256 and JWKS with configurable trust modes (allowlist, existing_accounts, idp_groups, issuer), allowed_groups, Authentik mapping, and live UI setup.',
  },
  {
    source: 'docs/shared-access.md',
    output: 'docs/shared-access.html',
    title: 'Shared desk access',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Operate a shared team desk behind an external access gateway, verify accounts, and recover access.',
  },
  {
    source: 'docs/access.md',
    output: 'docs/access.html',
    title: 'Access and permissions',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Manage team roles, local passwords and passkeys, expiring API tokens, revocation, and keyboard recovery.',
  },
  {
    source: 'docs/kubernetes.md',
    output: 'docs/kubernetes.html',
    title: 'Kubernetes Helm chart',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Deploy hardened non-root workloads with CloudNativePG, ExternalSecrets, opt-in public /mcp (config.publicMcp.enabled + MCP Ingress), and NetworkPolicies.',
  },
  {
    source: 'docs/auto-updates.md',
    output: 'docs/auto-updates.html',
    title: 'Automatic GHCR updates',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Signed container updates with pre-upgrade backups, /healthz gating, and automatic rollback.',
  },

  // API, MCP, and AI agents
  {
    source: 'docs/mcp.md',
    output: 'docs/mcp.html',
    title: 'MCP server and AI client setup',
    section: 'API and MCP',
    group: 'API, MCP, and AI agents',
    summary:
      'Stateless Streamable HTTP POST /mcp setup: OS secret stores, 5 topologies including opt-in PANOPTES_PUBLIC_MCP_ENABLED HTTPS, client snippets, and read-only probes.',
  },
  {
    source: 'docs/api.md',
    output: 'docs/api.html',
    title: 'API access and permissions',
    section: 'API and MCP',
    group: 'API, MCP, and AI agents',
    summary:
      'Bearer and cookie authentication, REST capability requests, OpenAPI 3.1 contract, and listener separation.',
  },
  {
    source: 'docs/agents.md',
    output: 'docs/agents.html',
    title: 'Agent operating guide',
    section: 'AI agents',
    group: 'API, MCP, and AI agents',
    summary:
      'Runtime workflows for autonomous agents: urgent ticket review, token scoping, readback verification, and human approval boundaries.',
  },
  {
    source: 'docs/operations.md',
    output: 'docs/operations.html',
    title: 'Capability operations reference',
    section: 'API and MCP',
    group: 'API, MCP, and AI agents',
    summary:
      'Generated reference for REST and Streamable HTTP MCP scopes, access rules, and audit behavior.',
  },
  {
    source: 'docs/cli.md',
    output: 'docs/cli.html',
    title: 'Operator CLI (panoptes)',
    section: 'Operations',
    group: 'API, MCP, and AI agents',
    summary:
      'Unified panoptes doctor, status, mcp test/config, PR diff scans (--diff/--staged, pr-markdown), vex import/list, and offline fix-preview.',
  },
  {
    source: 'docs/models.md',
    output: 'docs/models.html',
    title: 'Model providers and spend caps',
    section: 'AI drafting',
    group: 'API, MCP, and AI agents',
    summary:
      'Optional 7-provider multi-LLM configuration (OpenRouter, Anthropic, OpenAI, Gemini, Ollama, llama.cpp, LiteLLM) with AES-256-GCM vault, ZDR guards, and hard spend caps.',
  },
  {
    source: 'docs/investigations.md',
    output: 'docs/investigations.html',
    title: 'AI case investigations',
    section: 'AI drafting',
    group: 'API, MCP, and AI agents',
    summary:
      'Draft case assessments with server or workstation providers, inspect queue progress, and keep reviewers in charge of conclusions.',
  },
  {
    source: 'docs/deep-audit.md',
    output: 'docs/deep-audit.html',
    title: 'Deep security audit',
    section: 'AI drafting',
    group: 'API, MCP, and AI agents',
    summary:
      'Opt-in, spend-capped, source-redacted code and PR diff reviews with draft-only human review.',
  },
  {
    source: 'docs/event-questions.md',
    output: 'docs/event-questions.html',
    title: 'Plain-language event questions',
    section: 'AI drafting',
    group: 'API, MCP, and AI agents',
    summary:
      'Translate natural-language questions into explicit, reviewable event filters with deterministic keyword fallback.',
  },

  // Defensive scanners and dogfooding
  {
    source: 'docs/scanning.md',
    output: 'docs/scanning.html',
    title: 'Repository scanning',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Optional read-only multi-engine scanner with zero-LLM static package reachability (JS/TS, Python, Go, Rust), code, secrets, SBOMs, IaC, cloud posture, and pull requests.',
  },
  {
    source: 'docs/auth-parity-scanner.md',
    output: 'docs/auth-parity-scanner.html',
    title: 'Auth-parity and route-outlier matrix',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Cross-layer route matrix across 14 frameworks (JS/TS, Python, Go, Rust, Supabase Edge) and 5 proxies catching auth outliers and BOLA.',
  },
  {
    source: 'docs/attack-path-delta-scanner.md',
    output: 'docs/attack-path-delta-scanner.html',
    title: 'Pre-merge attack-path delta gate',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Deterministic blast-radius graph diffing across IaC, K8s, Compose, GHA, IAM, CORS, and RLS with 7 toxic combinations.',
  },
  {
    source: 'docs/intent-drift-scanner.md',
    output: 'docs/intent-drift-scanner.html',
    title: 'Zero-day intent-drift scanner',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Pre-CVE supply-chain behavioral diffing, hash mutations, obfuscation, and typosquatting across pnpm, npm, Cargo, PyPI, and GHA.',
  },
  {
    source: 'docs/hndl-pqc-scanner.md',
    output: 'docs/hndl-pqc-scanner.html',
    title: 'HNDL PQC lifespan scanner',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Mosca (X + Y > Z) cryptographic urgency combining CycloneDX 1.7 CBOMs, TLS 1.3 X25519MLKEM768 probes, and data shelf life.',
  },
  {
    source: 'docs/agent-supply-chain-scanner.md',
    output: 'docs/agent-supply-chain-scanner.html',
    title: 'Agent and MCP supply-chain guard',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      '27 deterministic rules for Unicode Tag smuggling, BiDi overrides, prompt smuggling, MCP rug-pull lockfiles, and IDE hooks.',
  },
  {
    source: 'docs/security-dogfooding.md',
    output: 'docs/security-dogfooding.html',
    title: 'Defensive security dogfooding',
    section: 'Defensive workflows',
    group: 'Defensive scanners and dogfooding',
    summary:
      '12 static surface kinds, risk-ordered review plans, dual-principal authz sign-off, and Not Checked coverage ledgers.',
  },
  {
    source: 'docs/redteam.md',
    output: 'docs/redteam.html',
    title: 'Authorized internal red team',
    section: 'Defensive workflows',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Scope-first PTaaS-linked mapping, safe GET/HEAD probes, encrypted principals, local/cloud draft agents, human review, and recovery.',
  },
  {
    source: 'docs/remediation-recipes.md',
    output: 'docs/remediation-recipes.html',
    title: 'Deterministic remediation recipes',
    section: 'Defensive workflows',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Offline, zero-LLM remediation playbooks, shared-fix batches, and sanitized patch previews via panoptes fix-preview.',
  },
  {
    source: 'docs/github-action.md',
    output: 'docs/github-action.html',
    title: 'GitHub Action and SARIF gate',
    section: 'CI and automation',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Run multi-engine scans in CI with diff-base scoping, redacted SARIF 2.1.0, deterministic fix hints, and opt-in sticky PR comments.',
  },
  {
    source: 'docs/runners.md',
    output: 'docs/runners.html',
    title: 'Self-hosted Actions runners',
    section: 'CI and automation',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Optional single-use KVM GitHub Actions runner pools, image rotation, verification, and drain procedures.',
  },

  // Triage, intake, and incidents
  {
    source: 'docs/first-report.md',
    output: 'docs/first-report.html',
    title: 'First CI report walkthrough',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Preview and import a fictional CI report, verify the receipt, and trace it to a service.',
  },
  {
    source: 'docs/exploitability.md',
    output: 'docs/exploitability.html',
    title: 'Vulnerability reviews and advisories',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Review a CVE or GHSA against the stored inventory, record exploitability ratings, and approve the wording of a public advisory.',
  },
  {
    source: 'docs/report-intake.md',
    output: 'docs/report-intake.html',
    title: 'Import CI reports',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Preview and apply SARIF, OpenGrep JSON, CycloneDX, pentest reports, and inbound OpenVEX v0.2.0 / CycloneDX 1.4-1.6 VEX provenance.',
  },
  {
    source: 'docs/workspaces.md',
    output: 'docs/workspaces.html',
    title: 'Workspaces and shared components',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Trace reported packages across workspaces, inspect component maps, and verify commit-level inventories.',
  },
  {
    source: 'docs/services.md',
    output: 'docs/services.html',
    title: 'Service ownership',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Group repository folders into named services and map clear engineering ownership for triage and handoffs.',
  },
  {
    source: 'docs/workflow.md',
    output: 'docs/workflow.html',
    title: 'Findings and work queues',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Manage My work, dual-clock SLAs, reviewed bulk triage, and the formal Risk Exception Register (1-90d / critical <= 30d, compensating controls, revocation, renewals, auto-expiry).',
  },
  {
    source: 'docs/sharing.md',
    output: 'docs/sharing.html',
    title: 'Developer handoff',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Prepare structured finding handoff drafts and track external ticket references locally.',
  },
  {
    source: 'docs/releases.md',
    output: 'docs/releases.html',
    title: 'Release checks',
    section: 'Intake and triage',
    group: 'Triage, intake, and incidents',
    summary:
      'Compare exact candidate commits against pinned baselines and review pass, block, or incomplete release decisions.',
  },
  {
    source: 'docs/incidents.md',
    output: 'docs/incidents.html',
    title: 'Alerts and cases',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Triage alerts into cases, coordinate owners and evidence windows, and track incident closure.',
  },
  {
    source: 'docs/behavioral-edr-siem.md',
    output: 'docs/behavioral-edr-siem.html',
    title: 'Behavioral ML, WAF mitigations, eBPF EDR, and SIEM',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Local zero-egress behavioral ML (panoptes-behavioral-v2.0.0), temporary WAF mitigations with paired root-cause follow-ups, opt-in Linux eBPF CO-RE EDR, and partitioned PostgreSQL 17 SIEM.',
  },
  {
    source: 'docs/timeline.md',
    output: 'docs/timeline.html',
    title: 'Case timeline and handoff',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Review linked events, notes, and checklists in case history, export audited timelines, and sign conclusions.',
  },
  {
    source: 'docs/playbooks.md',
    output: 'docs/playbooks.html',
    title: 'Activity rules and playbooks',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Inspect MITRE ATT&CK detection rules, alert-triggered playbooks, and structured case review checklists.',
  },
  {
    source: 'docs/responses.md',
    output: 'docs/responses.html',
    title: 'Manual incident response',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Propose, approve, and record audited manual response actions without automated destructive execution.',
  },
  {
    source: 'docs/activity.md',
    output: 'docs/activity.html',
    title: 'Recorded activity and hunts',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Search stored telemetry events, run historical hunts with 90-day retention, and attach cited samples to cases.',
  },
  {
    source: 'docs/views.md',
    output: 'docs/views.html',
    title: 'Saved event views',
    section: 'Incident response',
    group: 'Triage, intake, and incidents',
    summary:
      'Save and reuse recurring event search and hunt filter presets without duplicating result records.',
  },

  // Operations, compliance, and governance
  {
    source: 'docs/controls.md',
    output: 'docs/controls.html',
    title: 'Control evidence and compliance',
    section: 'Compliance and GRC',
    group: 'Operations, compliance, and governance',
    summary:
      'Map 7 frameworks (SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM, CNSA 2.0 PQC), SLAs, drills, and OSCAL/CSV/JSON exports.',
  },
  {
    source: 'docs/governance.md',
    output: 'docs/governance.html',
    title: 'Access review and data classification',
    section: 'Compliance and GRC',
    group: 'Operations, compliance, and governance',
    summary:
      'Track imported identity grants, CIEM exposures, DSPM data classes, and periodic human access reviews.',
  },
  {
    source: 'docs/trust-center.md',
    output: 'docs/trust-center.html',
    title: 'Static customer trust center',
    section: 'Compliance and GRC',
    group: 'Operations, compliance, and governance',
    summary:
      'Generate a self-hosted, zero-tracking public Security and Trust Center (trust-center.html and trust-summary.json) from compliance snapshots.',
  },
  {
    source: 'docs/reports.md',
    output: 'docs/reports.html',
    title: 'Operations reports and trends',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Use Rundown, Trends, and posture reports with UTC daily windows and explicit gap accounting.',
  },
  {
    source: 'docs/inbox.md',
    output: 'docs/inbox.html',
    title: 'Inbox and team delivery',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Configure read-receipt notifications and outbound alert/ticketing sinks for Discord, Slack, PagerDuty, Linear, Jira, and Webhooks.',
  },
  {
    source: 'docs/providers.md',
    output: 'docs/providers.html',
    title: 'Activity feeds and providers',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Connect 16 read-only cloud, SCM, identity, and observability collectors and monitor worker polling freshness.',
  },
  {
    source: 'docs/provider-sync.md',
    output: 'docs/provider-sync.html',
    title: 'macOS provider reader',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Run the optional launchd Mac reader to forward Netlify publications and saved Dependabot alerts.',
  },
  {
    source: 'docs/telemetry.md',
    output: 'docs/telemetry.html',
    title: 'OpenTelemetry activity intake',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Forward structured logs to POST /v1/logs using service-scoped collector tokens and loopback OTel pipelines.',
  },
  {
    source: 'docs/operations-runbook.md',
    output: 'docs/operations-runbook.html',
    title: 'Operations runbook',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Routine health checks, private API request log diagnostics, Compose overlay maintenance, and feed verification.',
  },
  {
    source: 'docs/recovery.md',
    output: 'docs/recovery.html',
    title: 'Backup and recovery',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Take verified logical PostgreSQL 17 backups, rehearse side-by-side restores, and validate least-privilege role separation.',
  },
  {
    source: 'docs/usage.md',
    output: 'docs/usage.html',
    title: 'Usage sharing',
    section: 'Operations',
    group: 'Operations, compliance, and governance',
    summary:
      'Optional, off-by-default privacy-stripped PostHog telemetry allowlist, delivery limits, and dashboard handoffs.',
  },

  // Engineering handbooks
  {
    source: 'docs/agents/README.md',
    output: 'docs/agents/index.html',
    title: 'Agent engineering handbook',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Subsystem guide index, mandatory brand compliance, same-PR documentation sync rules, and cross-cutting invariants.',
  },
  {
    source: 'docs/agents/architecture.md',
    output: 'docs/agents/architecture.html',
    title: 'Architecture and package boundaries',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Monorepo package boundaries, capability registry pipeline, request/job lifecycles, and listener isolation.',
  },
  {
    source: 'docs/agents/scanners.md',
    output: 'docs/agents/scanners.html',
    title: 'Scanner engines and rulepacks',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      '9 pinned external binaries, 13 core toggles, 5 flagship native analyzers, static package reachability, SHA-256 verification, and Postgres security_monitor.',
  },
  {
    source: 'docs/agents/providers-and-integrations.md',
    output: 'docs/agents/providers-and-integrations.html',
    title: 'Providers and integrations engineering',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Read-only cloud/SCM/identity collectors, alert/ticketing sinks, webhook HMAC signing, pagination, and checkpoints.',
  },
  {
    source: 'docs/agents/models-and-ai.md',
    output: 'docs/agents/models-and-ai.html',
    title: 'Models and AI safety engineering',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Deterministic-first AI invariants across 7 providers (including Ollama, llama.cpp and LiteLLM gateways), AES-256-GCM secret box, ZDR pinning, transactional spend caps, and untrusted framing.',
  },
  {
    source: 'docs/agents/database-and-migrations.md',
    output: 'docs/agents/database-and-migrations.html',
    title: 'Database and migrations engineering',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Forward-only schema_migrations ledger, least-privilege Postgres roles, pg_catalog search_path, and recovery drills.',
  },
  {
    source: 'docs/agents/ui-and-brand-engineering.md',
    output: 'docs/agents/ui-and-brand-engineering.html',
    title: 'UI and brand engineering',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Dark-first React console tokens, WCAG 2.2 AA Playwright and axe-core gates, print sheets, and screenshot hygiene.',
  },
  {
    source: 'docs/agents/testing-ci-and-release.md',
    output: 'docs/agents/testing-ci-and-release.html',
    title: 'Testing, CI, and release lifecycle',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Verification matrix, GHAS security workflows, multi-arch GHCR builds, SLSA provenance, Pages portal, and nightly qualification.',
  },
  {
    source: 'docs/agents/mcp-and-automation.md',
    output: 'docs/agents/mcp-and-automation.html',
    title: 'MCP, REST, and automation engineering',
    section: 'Engineering',
    group: 'Engineering handbooks',
    summary:
      'Streamable HTTP MCP implementation contracts, bearer token scopes, CLI invariants, and safe triage boundaries.',
  },
];

const GUIDE_GROUPS = [
  {
    id: 'Start here and deployment',
    eyebrow: 'Self-hosting, identity, and zero-trust access',
  },
  {
    id: 'API, MCP, and AI agents',
    eyebrow: 'Streamable HTTP MCP, REST contracts, CLI, and budgeted AI',
  },
  {
    id: 'Defensive scanners and dogfooding',
    eyebrow: 'Deterministic static, posture, and remediation engines',
  },
  {
    id: 'Triage, intake, and incidents',
    eyebrow: 'CI reports, ownership, queues, and case response',
  },
  {
    id: 'Operations, compliance, and governance',
    eyebrow: 'Controls, trust center, collectors, telemetry, and recovery',
  },
  {
    id: 'Engineering handbooks',
    eyebrow: 'Subsystem architecture, invariants, and contributor standards',
  },
];

const EXTRA_PNG_ASSETS = [
  'docs/panoptes-banner.png',
  'docs/argus-panoptes.png',
  'docs/overview.png',
  'docs/component-map.png',
  'docs/provider-coverage.png',
  'docs/provider-alerts.png',
];

const SAFE_CODE_LANG_CLASS_RE = /^language-([a-z0-9_+-]{1,32})$/i;

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const ALLOWED_TAGS = new Set([
  'a',
  'blockquote',
  'br',
  'code',
  'del',
  'details',
  'div',
  'em',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'hr',
  'img',
  'li',
  'ol',
  'p',
  'pre',
  'span',
  'strong',
  'summary',
  'table',
  'tbody',
  'td',
  'th',
  'thead',
  'tr',
  'ul',
]);

const VOID_TAGS = new Set(['br', 'hr', 'img']);

const DROP_CONTENT_TAGS = new Set([
  'script',
  'style',
  'iframe',
  'object',
  'embed',
  'noscript',
  'template',
  'title',
]);

const ALLOWED_ATTRS_BY_TAG = {
  a: new Set(['href', 'title', 'id']),
  code: new Set(['id', 'title', 'class']),
  img: new Set(['src', 'alt', 'title', 'width', 'height']),
  th: new Set(['colspan', 'rowspan', 'align', 'id']),
  td: new Set(['colspan', 'rowspan', 'align', 'id']),
  details: new Set(['open', 'id']),
  p: new Set(['align', 'id']),
  div: new Set(['align', 'id']),
};

const DEFAULT_ALLOWED_ATTRS = new Set(['id', 'title']);

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isTagNameChar(code) {
  return isAsciiLetter(code) || (code >= 48 && code <= 57) || code === 45;
}

function isAttrNameChar(code) {
  return isTagNameChar(code) || code === 95;
}

function isSafeUrl(rawUrl) {
  const trimmed = String(rawUrl ?? '').trim();
  if (!trimmed) return false;
  let normalized = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code > 32 && code !== 127) {
      normalized += trimmed[i].toLowerCase();
    }
  }
  if (normalized.startsWith('#') || normalized.startsWith('/')) return true;
  if (
    normalized.startsWith('https://') ||
    normalized.startsWith('http://') ||
    normalized.startsWith('mailto:')
  ) {
    return true;
  }
  if (
    normalized.startsWith('data:image/png;base64,') ||
    normalized.startsWith('data:image/jpeg;base64,') ||
    normalized.startsWith('data:image/webp;base64,') ||
    normalized.startsWith('data:image/svg+xml;base64,')
  ) {
    return true;
  }
  const colonIdx = normalized.indexOf(':');
  const slashIdx = normalized.indexOf('/');
  const queryIdx = normalized.indexOf('?');
  const hashIdx = normalized.indexOf('#');
  const firstDelimiter = [slashIdx, queryIdx, hashIdx]
    .filter((idx) => idx >= 0)
    .reduce((min, idx) => Math.min(min, idx), normalized.length);
  // Relative path without a URL scheme before its first delimiter.
  return colonIdx < 0 || colonIdx > firstDelimiter;
}

function parseAttributes(rawAttrs) {
  const attrs = [];
  let i = 0;
  const len = rawAttrs.length;
  while (i < len) {
    while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
    if (i >= len || rawAttrs[i] === '/') break;
    const nameStart = i;
    while (i < len && isAttrNameChar(rawAttrs.charCodeAt(i))) i += 1;
    const name = rawAttrs.slice(nameStart, i).toLowerCase();
    if (!name) {
      i += 1;
      continue;
    }
    while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
    let value = '';
    if (i < len && rawAttrs[i] === '=') {
      i += 1;
      while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
      if (i < len && (rawAttrs[i] === '"' || rawAttrs[i] === "'")) {
        const quote = rawAttrs[i];
        i += 1;
        const valStart = i;
        while (i < len && rawAttrs[i] !== quote) i += 1;
        value = rawAttrs.slice(valStart, i);
        if (i < len && rawAttrs[i] === quote) i += 1;
      } else {
        const valStart = i;
        while (i < len && rawAttrs.charCodeAt(i) > 32 && rawAttrs[i] !== '>') i += 1;
        value = rawAttrs.slice(valStart, i);
      }
    }
    attrs.push([name, value]);
  }
  return attrs;
}

function findTagClose(source, start) {
  let quote = '';
  for (let i = start; i < source.length; i += 1) {
    const ch = source[i];
    if (quote) {
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return i;
    }
  }
  return -1;
}

/**
 * Deterministic allowlist HTML tokenizer and re-serializer.
 * Drops disallowed tags (and bodies of script/style/iframe/object/embed),
 * permits only explicit safe attributes, and enforces URL scheme allowlists.
 */
export function sanitizeHtml(html) {
  const input = String(html ?? '');
  let out = '';
  let i = 0;
  let skipUntilTag = '';

  while (i < input.length) {
    const lt = input.indexOf('<', i);
    if (lt < 0) {
      if (!skipUntilTag) out += input.slice(i);
      break;
    }
    if (!skipUntilTag && lt > i) {
      out += input.slice(i, lt);
    }
    if (input.startsWith('<!--', lt)) {
      const commentEnd = input.indexOf('-->', lt + 4);
      i = commentEnd < 0 ? input.length : commentEnd + 3;
      continue;
    }
    const gt = findTagClose(input, lt + 1);
    if (gt < 0) {
      break;
    }
    const rawInside = input.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!rawInside) continue;

    const isClosing = rawInside.startsWith('/');
    const body = isClosing ? rawInside.slice(1).trim() : rawInside;
    let nameEnd = 0;
    while (nameEnd < body.length && isTagNameChar(body.charCodeAt(nameEnd))) {
      nameEnd += 1;
    }
    const tagName = body.slice(0, nameEnd).toLowerCase();
    if (!tagName) continue;

    if (skipUntilTag) {
      if (isClosing && tagName === skipUntilTag) {
        skipUntilTag = '';
      }
      continue;
    }

    if (DROP_CONTENT_TAGS.has(tagName)) {
      if (!isClosing && !body.endsWith('/')) {
        skipUntilTag = tagName;
      }
      continue;
    }

    if (!ALLOWED_TAGS.has(tagName)) {
      continue;
    }

    if (isClosing) {
      if (!VOID_TAGS.has(tagName)) {
        out += `</${tagName}>`;
      }
      continue;
    }

    const allowedAttrs = ALLOWED_ATTRS_BY_TAG[tagName] ?? DEFAULT_ALLOWED_ATTRS;
    const rawAttrs = body.slice(nameEnd);
    const parsedAttrs = parseAttributes(rawAttrs);
    let serializedAttrs = '';
    for (const [attrName, attrVal] of parsedAttrs) {
      if (!allowedAttrs.has(attrName)) continue;
      if (attrName === 'href' || attrName === 'src') {
        const safeVal = isSafeUrl(attrVal) ? attrVal.trim() : '#';
        serializedAttrs += ` ${attrName}="${escapeHtml(safeVal)}"`;
      } else if (attrName === 'class' && tagName === 'code') {
        const safeClasses = attrVal
          .trim()
          .split(/\s+/)
          .filter((token) => SAFE_CODE_LANG_CLASS_RE.test(token));
        if (safeClasses.length > 0) {
          serializedAttrs += ` class="${escapeHtml(safeClasses.join(' '))}"`;
        }
      } else if (attrName === 'open') {
        serializedAttrs += ' open';
      } else {
        serializedAttrs += ` ${attrName}="${escapeHtml(attrVal)}"`;
      }
    }
    out += `<${tagName}${serializedAttrs}>`;
  }

  return out;
}

const HTML_ENTITY_MAP = {
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
};

function decodeHtmlEntities(text) {
  return String(text ?? '').replace(
    /&(?:amp|lt|gt|quot|#39);/g,
    (entity) => HTML_ENTITY_MAP[entity] ?? entity
  );
}

function stripTagsPlainText(html) {
  let plain = '';
  let inTag = false;
  for (let i = 0; i < html.length; i += 1) {
    const ch = html[i];
    if (ch === '<') {
      inTag = true;
    } else if (ch === '>') {
      inTag = false;
      plain += ' ';
    } else if (!inTag) {
      plain += ch;
    }
  }
  return decodeHtmlEntities(plain).replace(/\s+/g, ' ').trim();
}

function stripInlineTags(html) {
  let plain = '';
  let inTag = false;
  for (let i = 0; i < html.length; i += 1) {
    const ch = html[i];
    if (ch === '<') {
      inTag = true;
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      plain += ch;
    }
  }
  return decodeHtmlEntities(plain).trim();
}

function headingSlug(text) {
  return stripInlineTags(text)
    .toLowerCase()
    .replace(/[^a-z0-9_ -]/g, '')
    .replaceAll(' ', '-');
}

function addHeadingIds(html) {
  const seen = new Set();
  return html.replace(/<h([1-6])>([\s\S]*?)<\/h\1>/gi, (_match, level, inner) => {
    const base = headingSlug(inner) || 'section';
    let id = base;
    for (let i = 1; seen.has(id); i += 1) {
      id = `${base}-${i}`;
    }
    seen.add(id);
    return `<h${level} id="${escapeHtml(id)}">${inner}</h${level}>`;
  });
}

function relPrefix(outputPath) {
  const depth = outputPath.split('/').length - 1;
  return depth === 0 ? './' : '../'.repeat(depth);
}

function buildLinkMap() {
  const map = new Map();
  for (const guide of PORTAL_GUIDES) {
    map.set(guide.source, guide.output);
  }
  map.set('docs/BRAND_GUIDE.md', 'brand.html');
  map.set('docs/DESIGN_GUIDE.md', 'design.html');
  map.set('docs/openapi.json', 'openapi.json');
  map.set('brand/panoptes-mark.svg', 'assets/panoptes-mark.svg');
  map.set('brand/panoptes-wordmark.svg', 'assets/panoptes-wordmark.svg');
  map.set('brand/panoptes-wordmark-light.svg', 'assets/panoptes-wordmark-light.svg');
  for (const img of EXTRA_PNG_ASSETS) {
    map.set(img, `assets/docs/${basename(img)}`);
  }
  return map;
}

function extractHandbookAnchorMap(html) {
  const map = new Map();
  for (const match of html.matchAll(
    /<section[^>]*\bid="([^"]+)"[^>]*>[\s\S]*?<h([12])[^>]*>([\s\S]*?)<\/h\2>/gi
  )) {
    const id = decodeHtmlEntities(match[1]);
    const slug = headingSlug(match[3]);
    if (id) {
      map.set(id, id);
      if (slug) map.set(slug, id);
    }
  }
  return map;
}

function rewritePortalUrls(html, sourcePath, outputPath, linkMap, handbookAnchors = new Map()) {
  const sourceDir = posix.dirname(sourcePath);
  const outDir = posix.dirname(outputPath);

  const mapRelative = (rawUrl) => {
    const trimmed = rawUrl.trim();
    if (
      !trimmed ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('https://') ||
      trimmed.startsWith('http://') ||
      trimmed.startsWith('mailto:') ||
      trimmed.startsWith('data:image/')
    ) {
      return trimmed;
    }
    const [pathPart, hashPart] = trimmed.split('#');
    const resolvedRepoPath = posix.normalize(
      sourceDir === '.' ? pathPart : posix.join(sourceDir, pathPart)
    );
    if (resolvedRepoPath.startsWith('../')) {
      return REPO_URL;
    }
    const mapped = linkMap.get(resolvedRepoPath);
    if (mapped) {
      const rel = posix.relative(outDir === '.' ? '' : outDir, mapped);
      if (hashPart && handbookAnchors.has(mapped)) {
        const resolvedAnchor = handbookAnchors.get(mapped).get(decodeURIComponent(hashPart));
        return resolvedAnchor ? `${rel}#${resolvedAnchor}` : rel;
      }
      return `${rel}${hashPart ? `#${hashPart}` : ''}`;
    }
    return `${REPO_WEB_BASE}${resolvedRepoPath}${hashPart ? `#${hashPart}` : ''}`;
  };

  return html.replace(/\b(href|src)="([^"]+)"/g, (_match, attr, url) => {
    return `${attr}="${escapeHtml(mapRelative(url))}"`;
  });
}

function enhanceCodeBlocks(html) {
  return html.replace(/<pre><code([^>]*)>([\s\S]*?)<\/code><\/pre>/gi, (_match, attrs, body) => {
    const classMatch = /class="([^"]+)"/i.exec(attrs);
    let lang = 'code';
    if (classMatch) {
      const langMatch = SAFE_CODE_LANG_CLASS_RE.exec(classMatch[1].trim());
      if (langMatch) lang = langMatch[1].toLowerCase();
    }
    const label = lang === 'code' ? 'Copy code block' : `Copy ${lang} code block`;
    return [
      '<div class="code-block">',
      '  <div class="code-block-bar">',
      `    <span class="code-block-lang">${escapeHtml(lang)}</span>`,
      `    <button type="button" class="code-copy-btn" data-copy-code aria-label="${escapeHtml(label)}">Copy</button>`,
      '  </div>',
      `  <pre tabindex="0"><code${attrs}>${body}</code></pre>`,
      '</div>',
    ].join('\n');
  });
}

function truncateSnippet(text, maxLength = 200) {
  const clean = String(text ?? '')
    .replace(/\s+/g, ' ')
    .trim();
  if (clean.length <= maxLength) return clean;
  return `${clean.slice(0, maxLength - 3).trimEnd()}...`;
}

function extractHeadingsForSearch(guide, htmlWithIds) {
  const entries = [];
  const headingRe = /<h([23])\s+id="([^"]+)">([\s\S]*?)<\/h\1>/gi;
  const matches = [...htmlWithIds.matchAll(headingRe)];
  for (let i = 0; i < matches.length; i += 1) {
    const match = matches[i];
    const id = decodeHtmlEntities(match[2]);
    const title = stripTagsPlainText(match[3]);
    if (!title || !id) continue;
    const startIdx = (match.index ?? 0) + match[0].length;
    const endIdx =
      i + 1 < matches.length ? (matches[i + 1].index ?? htmlWithIds.length) : htmlWithIds.length;
    const chunkText = stripTagsPlainText(htmlWithIds.slice(startIdx, endIdx));
    entries.push({
      id: `section:${guide.output}#${id}`,
      kind: 'section',
      title,
      section: guide.title,
      href: `${guide.output}#${id}`,
      snippet: truncateSnippet(chunkText || guide.summary, 180),
      keywords: `${guide.title} ${guide.section} ${title}`,
    });
  }
  return entries;
}

/**
 * Builds the static JSON search index covering every rendered guide, section heading,
 * embedded handbook, OpenAPI endpoint, and MCP tool.
 */
export function buildSearchIndex(renderedGuides, openApiDoc) {
  const items = [];

  for (const { guide, htmlWithIds } of renderedGuides) {
    items.push({
      id: `guide:${guide.output}`,
      kind: 'guide',
      title: guide.title,
      section: guide.section,
      href: guide.output,
      snippet: truncateSnippet(guide.summary, 200),
      keywords: `${guide.title} ${guide.section} ${guide.group} ${guide.source}`,
    });
    items.push(...extractHeadingsForSearch(guide, htmlWithIds));
  }

  items.push(
    {
      id: 'guide:api-explorer.html',
      kind: 'guide',
      title: 'Interactive API and MCP explorer',
      section: 'API and MCP',
      href: 'api-explorer.html',
      snippet:
        'Filter every REST endpoint and MCP tool by tag, method, or scope, inspect JSON schemas, and copy curl examples.',
      keywords: 'openapi swagger rest api mcp explorer curl schemas',
    },
    {
      id: 'guide:openapi.json',
      kind: 'guide',
      title: 'OpenAPI 3.1.0 specification (JSON)',
      section: 'API and MCP',
      href: 'openapi.json',
      snippet:
        'Downloadable machine-readable OpenAPI 3.1.0 specification generated from the Panoptes capability registry.',
      keywords: 'openapi 3.1 json schema spec download',
    },
    {
      id: 'guide:brand.html',
      kind: 'guide',
      title: 'Panoptes Brand Guide',
      section: 'Offline handbook',
      href: 'brand.html',
      snippet:
        'Positioning, sentinel mark geometry, typography, verified WCAG 2.2 AA contrast, and calm evidence-first voice.',
      keywords: 'brand guide typography contrast logo wordmark voice',
    },
    {
      id: 'guide:design.html',
      kind: 'guide',
      title: 'Panoptes Design Guide',
      section: 'Offline handbook',
      href: 'design.html',
      snippet:
        'Dark-first console layout, interactive specimens, severity bars, status pills, and accessibility rules.',
      keywords: 'design guide tokens accessibility wcag layout components',
    },
    {
      id: 'guide:panoptes.tokens.json',
      kind: 'guide',
      title: 'Design tokens JSON',
      section: 'W3C Design Tokens',
      href: 'panoptes.tokens.json',
      snippet:
        'Machine-readable color, spacing, motion, and typography tokens exported from brand.css.',
      keywords: 'design tokens json w3c colors css variables',
    }
  );

  if (openApiDoc && openApiDoc.paths && typeof openApiDoc.paths === 'object') {
    for (const [pathKey, pathItem] of Object.entries(openApiDoc.paths)) {
      if (!pathItem || typeof pathItem !== 'object') continue;
      for (const [method, op] of Object.entries(pathItem)) {
        if (!op || typeof op !== 'object' || typeof op.operationId !== 'string') continue;
        const upperMethod = method.toUpperCase();
        const cap = op['x-panoptes-capability'];
        const scope = cap && typeof cap.scope === 'string' ? cap.scope : null;
        const mcpName = cap && typeof cap.mcp_name === 'string' ? cap.mcp_name : null;
        const isWrite = cap && typeof cap.write === 'boolean' ? cap.write : null;
        const tags = Array.isArray(op.tags) ? op.tags.filter((t) => typeof t === 'string') : [];
        const tagLabel = tags[0] ?? 'api';
        const firstLineDesc = String(op.description ?? '')
          .split('\n')[0]
          .trim();
        const suffixParts = [];
        if (scope) suffixParts.push(`Scope: ${scope}.`);
        if (mcpName) suffixParts.push(`MCP tool: ${mcpName}.`);
        const summary = typeof op.summary === 'string' ? op.summary : op.operationId;
        const snippet = truncateSnippet(
          [summary, firstLineDesc, ...suffixParts].filter(Boolean).join(' '),
          200
        );
        const keywords = [
          upperMethod,
          pathKey,
          op.operationId,
          summary,
          ...tags,
          scope ?? '',
          mcpName ?? '',
          isWrite === true ? 'write' : isWrite === false ? 'read' : '',
          cap && cap.account_only ? 'account-only' : '',
          mcpName ? 'mcp tool' : '',
        ]
          .filter(Boolean)
          .join(' ');

        items.push({
          id: `api:${upperMethod}:${pathKey}`,
          kind: 'endpoint',
          title: `${upperMethod} ${pathKey}`,
          subtitle: summary,
          section: tagLabel,
          href: `api-explorer.html#op-${encodeURIComponent(op.operationId)}`,
          snippet,
          keywords,
          method: upperMethod,
          scope,
          mcp_name: mcpName,
        });
      }
    }
  }

  return {
    version: 1,
    count: items.length,
    items,
  };
}

function buildPortalCss(rootDir, outAssetsDir) {
  const brandCss = readFileSync(join(rootDir, 'apps/site/src/brand.css'), 'utf8');
  const fontsDir = join(outAssetsDir, 'fonts');
  mkdirSync(fontsDir, { recursive: true });

  const rewrittenTokens = brandCss
    .replace(/font-display:\s*optional;/g, 'font-display: swap;')
    .replace(
      /@fontsource-variable\/([\w-]+)\/files\/([\w-]+\.woff2)/g,
      (relFontPath, _pkg, file) => {
        const src = join(rootDir, 'apps/site/node_modules', relFontPath);
        if (existsSync(src)) {
          copyFileSync(src, join(fontsDir, file));
          return `./fonts/${file}`;
        }
        return relFontPath;
      }
    );

  const portalStyles = `
/* Warm Paper light theme overrides using canonical brand.css WCAG 2.2 AA tokens. */
:root {
  --float-shadow: 0 24px 64px rgba(0, 0, 0, 0.55);
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    color-scheme: light;
    --ink-0: var(--paper-0);
    --ink-1: var(--paper-1);
    --ink-2: var(--paper-2);
    --ink-3: var(--paper-2);
    --ink-4: var(--paper-fg-3);
    --ink-fg: var(--paper-fg);
    --ink-fg-2: var(--paper-fg-2);
    --ink-fg-3: var(--paper-fg-2);
    --signal: var(--paper-signal);
    --signal-hover: var(--paper-signal-hover);
    --signal-ink: var(--paper-0);
    --status-go: var(--paper-status-go);
    --status-warn: var(--paper-status-warn);
    --status-stop: var(--paper-status-stop);
    --float-shadow: 0 20px 54px rgba(10, 10, 11, 0.18);
  }
}
:root[data-theme="light"] {
  color-scheme: light;
  --ink-0: var(--paper-0);
  --ink-1: var(--paper-1);
  --ink-2: var(--paper-2);
  --ink-3: var(--paper-2);
  --ink-4: var(--paper-fg-3);
  --ink-fg: var(--paper-fg);
  --ink-fg-2: var(--paper-fg-2);
  --ink-fg-3: var(--paper-fg-2);
  --signal: var(--paper-signal);
  --signal-hover: var(--paper-signal-hover);
  --signal-ink: var(--paper-0);
  --status-go: var(--paper-status-go);
  --status-warn: var(--paper-status-warn);
  --status-stop: var(--paper-status-stop);
  --float-shadow: 0 20px 54px rgba(10, 10, 11, 0.18);
}
:root[data-theme="dark"] {
  color-scheme: dark;
}
.mark-light, .wordmark-light { display: none; }
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) .mark-dark,
  :root:not([data-theme="dark"]) .wordmark-dark { display: none; }
  :root:not([data-theme="dark"]) .mark-light,
  :root:not([data-theme="dark"]) .wordmark-light { display: block; }
}
:root[data-theme="light"] .mark-dark,
:root[data-theme="light"] .wordmark-dark { display: none; }
:root[data-theme="light"] .mark-light,
:root[data-theme="light"] .wordmark-light { display: block; }

*, *::before, *::after { box-sizing: border-box; }
html { background: var(--ink-0); color: var(--ink-fg); font-family: var(--face-body); font-size: 16px; line-height: 1.55; }
body { margin: 0; min-height: 100vh; background: var(--ink-0); color: var(--ink-fg); display: flex; flex-direction: column; }
a { color: var(--ink-fg); text-decoration-color: var(--ink-4); text-underline-offset: 3px; }
a:hover { color: var(--signal-hover); text-decoration-color: var(--signal-hover); }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible, pre:focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; border-radius: var(--mark-radius); }
.skip-link { position: absolute; left: -9999px; top: 8px; background: var(--signal); color: var(--signal-ink); padding: 8px 14px; font-weight: 600; text-decoration: none; border-radius: var(--control-radius); z-index: 100; }
.skip-link:focus { left: 16px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); clip-path: inset(50%); white-space: nowrap; border: 0; }
.masthead { position: sticky; top: 0; z-index: 20; min-height: var(--mast-height); background: var(--ink-1); border-bottom: 1px solid var(--ink-3); }
.masthead-inner { max-width: 1180px; min-height: var(--mast-height); margin: 0 auto; padding: 6px 24px; display: flex; align-items: center; justify-content: space-between; gap: 14px; }
.brand-home { display: inline-flex; align-items: center; gap: 10px; text-decoration: none; color: var(--ink-fg); font: 600 16px/1 var(--face-body); letter-spacing: -0.025em; flex-shrink: 0; }
.brand-home:hover { color: var(--ink-fg); }
.brand-home img { width: 20px; height: 20px; flex-shrink: 0; }
.top-nav { display: flex; align-items: center; gap: 14px; overflow-x: auto; min-width: 0; }
.top-nav a { font: 500 13px/1.4 var(--face-body); color: var(--ink-fg-2); text-decoration: none; white-space: nowrap; padding: 6px 2px; border-bottom: 2px solid transparent; }
.top-nav a:hover { color: var(--ink-fg); }
.top-nav a[aria-current="page"] { color: var(--ink-fg); border-bottom-color: var(--signal); }
.masthead-actions { display: inline-flex; align-items: center; gap: 8px; flex-shrink: 0; }
.mast-btn { display: inline-flex; align-items: center; gap: 8px; min-height: 32px; padding: 4px 10px; border-radius: var(--control-radius); background: var(--ink-0); color: var(--ink-fg); border: 1px solid var(--ink-4); font: 500 12px/1.4 var(--face-body); cursor: pointer; white-space: nowrap; transition: background-color var(--hover) var(--ease), border-color var(--hover) var(--ease); }
.mast-btn:hover { background: var(--ink-2); border-color: var(--ink-fg-3); }
.kbd-hint { font: 500 11px/1.2 var(--face-data); padding: 2px 6px; border-radius: var(--mark-radius); background: var(--ink-2); color: var(--ink-fg-2); border: 1px solid var(--ink-3); }
.hero { border-bottom: 1px solid var(--ink-3); background: var(--ink-1); padding: 56px 24px; }
.hero-inner { max-width: 1180px; margin: 0 auto; display: grid; gap: 20px; }
.hero-wordmark { width: 224px; height: 51px; }
.eyebrow { font: 500 11px/1.5 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); margin: 0; }
.hero h1 { font: 700 clamp(32px, 5vw, 56px)/1.04 var(--face-display); letter-spacing: -0.035em; margin: 0; max-width: 18ch; text-wrap: balance; }
.hero-lead { font: 400 17px/1.55 var(--face-body); color: var(--ink-fg-2); margin: 0; max-width: 66ch; }
.hero-actions { display: flex; flex-wrap: wrap; gap: 12px; padding-top: 8px; }
.btn-primary { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 8px 16px; border-radius: var(--control-radius); background: var(--signal); color: var(--signal-ink); font: 600 13px/1.4 var(--face-body); text-decoration: none; border: 1px solid transparent; cursor: pointer; }
.btn-primary:hover { background: var(--signal-hover); color: var(--signal-ink); }
.btn-secondary { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 8px 16px; border-radius: var(--control-radius); background: transparent; color: var(--ink-fg); font: 500 13px/1.4 var(--face-body); text-decoration: none; border: 1px solid var(--ink-4); cursor: pointer; }
.btn-secondary:hover { background: var(--ink-2); color: var(--ink-fg); border-color: var(--ink-fg-3); }
.portal-main { flex: 1; max-width: 1180px; width: 100%; margin: 0 auto; padding: 40px 24px 64px; }
.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin: 0 0 20px; padding-bottom: 12px; border-bottom: 1px solid var(--ink-3); }
.section-head h2 { font: 700 24px/1.15 var(--face-display); letter-spacing: -0.025em; margin: 0; }
.card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; margin-bottom: 48px; }
.card { display: flex; flex-direction: column; gap: 8px; padding: 20px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); text-decoration: none; transition: border-color var(--hover) var(--ease), background-color var(--hover) var(--ease); }
.card:hover { background: var(--ink-2); border-color: var(--ink-4); color: var(--ink-fg); }
.card-tag { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); }
.card-title { font: 600 16px/1.3 var(--face-body); color: var(--ink-fg); margin: 0; }
.card-desc { font: 400 14px/1.5 var(--face-body); color: var(--ink-fg-2); margin: 0; }
.status-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font: 500 12px/1.4 var(--face-data); border: 1px solid var(--ink-3); background: var(--ink-1); color: var(--ink-fg-2); }
.pill-go { color: var(--status-go); border-color: var(--ink-3); }
.pill-warn { color: var(--status-warn); border-color: var(--ink-3); }
.pill-stop { color: var(--status-stop); border-color: var(--ink-3); }
.doc-shell { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 36px; align-items: start; }
.doc-sidebar { position: sticky; top: 72px; max-height: calc(100vh - 96px); overflow-y: auto; padding: 16px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); }
.doc-sidebar h2 { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); margin: 16px 0 8px; }
.doc-sidebar h2:first-child { margin-top: 0; }
.doc-sidebar ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.doc-sidebar a { display: block; padding: 6px 10px; border-left: 2px solid transparent; border-radius: 0 var(--mark-radius) var(--mark-radius) 0; font: 500 13px/1.4 var(--face-body); color: var(--ink-fg-2); text-decoration: none; }
.doc-sidebar a:hover { background: var(--ink-2); color: var(--ink-fg); }
.doc-sidebar a[aria-current="page"] { background: var(--ink-2); border-left-color: var(--signal); color: var(--ink-fg); }
.doc-article { min-width: 0; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); padding: 32px; }
/* Keep fragment links visible below the sticky masthead, including after local fonts load. */
.doc-article :is(h1, h2, h3, h4, h5, h6)[id] { scroll-margin-block-start: calc(2 * var(--mast-height)); }
.doc-article h1 { font: 700 32px/1.1 var(--face-display); letter-spacing: -0.03em; margin: 0 0 16px; }
.doc-article h2 { font: 700 22px/1.2 var(--face-display); letter-spacing: -0.02em; margin: 32px 0 12px; padding-top: 16px; border-top: 1px solid var(--ink-3); }
.doc-article h3 { font: 600 16px/1.35 var(--face-body); margin: 24px 0 8px; color: var(--ink-fg); }
.doc-article p, .doc-article li { color: var(--ink-fg-2); font-size: 15px; line-height: 1.65; }
.doc-article strong { color: var(--ink-fg); font-weight: 600; }
.doc-article img { max-width: 100%; height: auto; }
.doc-article img[src*="assets/docs/"] { border-radius: var(--control-radius); border: 1px solid var(--ink-3); }
.doc-article code { font: 500 13px/1.45 var(--face-data); font-variant-numeric: tabular-nums; font-variant-ligatures: none; background: var(--ink-2); color: var(--ink-fg); padding: 2px 6px; border-radius: var(--mark-radius); overflow-wrap: anywhere; }
.code-block { margin: 18px 0; border: 1px solid var(--ink-3); border-radius: var(--control-radius); background: var(--ink-0); overflow: hidden; }
.code-block-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 6px 12px; background: var(--ink-2); border-bottom: 1px solid var(--ink-3); }
.code-block-lang { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); }
.code-copy-btn { display: inline-flex; align-items: center; gap: 6px; min-height: 26px; padding: 2px 10px; border-radius: var(--mark-radius); background: var(--ink-1); color: var(--ink-fg); border: 1px solid var(--ink-4); font: 500 12px/1.4 var(--face-body); cursor: pointer; }
.code-copy-btn:hover { background: var(--ink-0); border-color: var(--ink-fg-3); }
.code-copy-btn[data-copied="true"] { border-color: var(--status-go); color: var(--status-go); }
.code-block pre { margin: 0; border: 0; border-radius: 0; background: var(--ink-0); padding: 14px 16px; overflow-x: auto; }
.doc-article pre { background: var(--ink-0); border: 1px solid var(--ink-3); border-radius: var(--control-radius); padding: 16px; overflow-x: auto; }
.doc-article .code-block pre { border: 0; border-radius: 0; }
.doc-article pre code, .code-block pre code { background: transparent; padding: 0; display: block; font: 500 13px/1.5 var(--face-data); font-variant-numeric: tabular-nums; font-variant-ligatures: none; color: var(--ink-fg); overflow-wrap: normal; }
.doc-article .table-wrap { width: 100%; overflow-x: auto; margin: 20px 0; -webkit-overflow-scrolling: touch; }
.doc-article table, .api-table { width: 100%; border-collapse: collapse; margin: 0; font-size: 14px; display: table; }
.doc-article th, .doc-article td, .api-table th, .api-table td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--ink-3); vertical-align: top; min-width: 110px; }
.doc-article th, .api-table th { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); background: var(--ink-2); }
.doc-article td, .api-table td { color: var(--ink-fg-2); }
.doc-article blockquote { margin: 16px 0; padding: 12px 16px; border-left: 2px solid var(--signal); background: var(--ink-2); color: var(--ink-fg-2); border-radius: 0 var(--mark-radius) var(--mark-radius) 0; }
.portal-footer { border-top: 1px solid var(--ink-3); background: var(--ink-1); padding: 20px 24px; font-size: 13px; color: var(--ink-fg-3); }
.portal-footer-inner { max-width: 1180px; margin: 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; }

/* Search modal (Cmd+K / /) */
.search-modal[hidden] { display: none; }
.search-modal { position: fixed; inset: 0; z-index: 100; display: grid; place-items: start center; padding: 72px 16px 24px; }
.search-backdrop { position: fixed; inset: 0; background: rgba(10, 10, 11, 0.72); }
.search-panel { position: relative; z-index: 1; width: min(700px, 100%); max-height: calc(100vh - 108px); display: flex; flex-direction: column; background: var(--ink-1); border: 1px solid var(--ink-4); border-radius: var(--panel-radius); box-shadow: var(--float-shadow); overflow: hidden; }
.search-header { display: flex; align-items: center; gap: 10px; padding: 14px 16px; border-bottom: 1px solid var(--ink-3); }
.search-input { flex: 1; min-width: 0; background: var(--ink-0); color: var(--ink-fg); border: 1px solid var(--ink-4); border-radius: var(--control-radius); padding: 10px 12px; font: 400 15px/1.4 var(--face-body); }
.search-close { min-height: 36px; padding: 6px 12px; border-radius: var(--control-radius); background: transparent; color: var(--ink-fg-2); border: 1px solid var(--ink-4); font: 500 13px/1.4 var(--face-body); cursor: pointer; }
.search-close:hover { background: var(--ink-2); color: var(--ink-fg); }
.search-filters { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 16px; border-bottom: 1px solid var(--ink-3); background: var(--ink-0); }
.search-kind-group { display: flex; flex-wrap: wrap; gap: 6px; }
.filter-chip { min-height: 28px; padding: 4px 10px; border-radius: 999px; background: var(--ink-1); color: var(--ink-fg-2); border: 1px solid var(--ink-3); font: 500 12px/1.3 var(--face-body); cursor: pointer; }
.filter-chip:hover { border-color: var(--ink-4); color: var(--ink-fg); }
.filter-chip[aria-pressed="true"] { background: var(--signal); color: var(--signal-ink); border-color: transparent; font-weight: 600; }
.search-status { font: 500 12px/1.4 var(--face-data); color: var(--ink-fg-3); }
.search-results { list-style: none; margin: 0; padding: 8px; overflow-y: auto; flex: 1; display: grid; gap: 4px; }
.search-result-item { margin: 0; }
.search-result-link { display: grid; gap: 4px; padding: 10px 12px; border-radius: var(--control-radius); border: 1px solid transparent; text-decoration: none; color: var(--ink-fg); }
.search-result-link:hover, .search-result-link[aria-selected="true"] { background: var(--ink-2); border-color: var(--signal); color: var(--ink-fg); }
.search-result-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.search-result-title { font: 600 14px/1.35 var(--face-body); color: var(--ink-fg); overflow-wrap: anywhere; }
.search-result-meta { font: 500 11px/1.3 var(--face-data); text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink-fg-3); white-space: nowrap; }
.search-result-snippet { font: 400 13px/1.45 var(--face-body); color: var(--ink-fg-2); margin: 0; }
.search-empty { padding: 24px 16px; text-align: center; color: var(--ink-fg-2); font-size: 14px; }
.search-footer { display: flex; flex-wrap: wrap; gap: 14px; padding: 10px 16px; border-top: 1px solid var(--ink-3); background: var(--ink-0); font: 500 11px/1.4 var(--face-data); color: var(--ink-fg-3); }

/* Interactive API & MCP Explorer */
.explorer-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 16px; margin-bottom: 24px; padding-bottom: 20px; border-bottom: 1px solid var(--ink-3); }
.explorer-head h1 { font: 700 32px/1.1 var(--face-display); letter-spacing: -0.03em; margin: 6px 0 8px; }
.explorer-lead { margin: 0; color: var(--ink-fg-2); max-width: 68ch; font-size: 15px; }
.explorer-actions { display: flex; flex-wrap: wrap; gap: 10px; }
.explorer-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
.stat-tile { padding: 14px 16px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--control-radius); }
.stat-label { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); display: block; }
.stat-value { font: 700 24px/1.2 var(--face-display); color: var(--ink-fg); font-variant-numeric: tabular-nums; margin-top: 4px; display: block; }
.explorer-controls { display: grid; gap: 14px; padding: 18px; margin-bottom: 20px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); }
.explorer-row { display: grid; grid-template-columns: minmax(220px, 2fr) repeat(3, minmax(150px, 1fr)); gap: 12px; }
.field-group { display: grid; gap: 6px; }
.field-group label { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); }
.field-input, .field-select { width: 100%; min-height: 36px; padding: 7px 10px; border-radius: var(--control-radius); background: var(--ink-0); color: var(--ink-fg); border: 1px solid var(--ink-4); font: 400 14px/1.4 var(--face-body); }
.explorer-pills-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
.explorer-pill-group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.explorer-status-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 14px; font: 500 13px/1.4 var(--face-data); color: var(--ink-fg-2); }
.explorer-list { display: grid; gap: 10px; }
.api-op-card { background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--control-radius); overflow: hidden; }
.api-op-card[open] { border-color: var(--ink-4); }
.api-op-summary { list-style: none; cursor: pointer; padding: 14px 16px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
.api-op-summary::-webkit-details-marker { display: none; }
.api-op-summary:hover { background: var(--ink-2); }
.api-op-left { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; min-width: 0; }
.api-method { display: inline-flex; align-items: center; justify-content: center; min-width: 60px; padding: 3px 8px; border-radius: var(--mark-radius); font: 600 11px/1.4 var(--face-data); letter-spacing: 0.06em; text-transform: uppercase; border: 1px solid var(--ink-4); background: var(--ink-0); color: var(--ink-fg); }
.api-method-get { color: var(--status-go); border-color: var(--status-go); }
.api-method-post { color: var(--signal); border-color: var(--signal); }
.api-method-put { color: var(--status-warn); border-color: var(--status-warn); }
.api-method-delete { color: var(--status-stop); border-color: var(--status-stop); }
.api-path { font: 500 13px/1.4 var(--face-data); color: var(--ink-fg); overflow-wrap: anywhere; }
.api-title { font: 400 14px/1.4 var(--face-body); color: var(--ink-fg-2); }
.api-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.api-badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font: 500 11px/1.4 var(--face-data); border: 1px solid var(--ink-3); background: var(--ink-0); color: var(--ink-fg-2); }
.api-badge-mcp { color: var(--status-go); border-color: var(--ink-4); }
.api-badge-write { color: var(--status-warn); border-color: var(--ink-4); }
.api-badge-account { color: var(--status-stop); border-color: var(--ink-4); }
.api-op-body { padding: 18px 16px 20px; border-top: 1px solid var(--ink-3); background: var(--ink-0); display: grid; gap: 18px; }
.api-op-desc { margin: 0; color: var(--ink-fg-2); font-size: 14px; line-height: 1.6; white-space: pre-line; }
.api-meta-grid { display: flex; flex-wrap: wrap; gap: 16px; padding: 10px 12px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--control-radius); font: 500 12px/1.5 var(--face-data); color: var(--ink-fg-2); }
.api-meta-grid strong { color: var(--ink-fg); }
.api-subsection h3 { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); margin: 0 0 8px; }
.api-schema-details { border: 1px solid var(--ink-3); border-radius: var(--control-radius); background: var(--ink-1); overflow: hidden; }
.api-schema-details summary { cursor: pointer; padding: 8px 12px; font: 500 12px/1.4 var(--face-data); color: var(--ink-fg-2); }
.api-schema-details summary:hover { color: var(--ink-fg); background: var(--ink-2); }
.api-responses-list { display: grid; gap: 8px; }
.api-response-row { border: 1px solid var(--ink-3); border-radius: var(--control-radius); background: var(--ink-1); overflow: hidden; }
.api-response-row summary { cursor: pointer; padding: 8px 12px; display: flex; align-items: center; gap: 10px; font: 500 13px/1.4 var(--face-body); color: var(--ink-fg-2); }
.api-status-code { font: 600 12px/1.3 var(--face-data); color: var(--ink-fg); padding: 2px 6px; border-radius: var(--mark-radius); background: var(--ink-2); }
.api-notice { padding: 16px; border: 1px solid var(--ink-3); border-radius: var(--control-radius); background: var(--ink-1); color: var(--ink-fg-2); font-size: 14px; }

@media (max-width: 860px) {
  .doc-shell { grid-template-columns: 1fr; }
  .doc-sidebar { position: static; }
  .doc-article { padding: 20px; }
  .explorer-row { grid-template-columns: 1fr; }
  .masthead-inner { flex-wrap: wrap; }
  .doc-article :is(h1, h2, h3, h4, h5, h6)[id] { scroll-margin-block-start: calc(4 * var(--mast-height)); }
}
@media (forced-colors: active) {
  .btn-primary, .btn-secondary, .card, .doc-sidebar, .doc-article, .mast-btn, .api-op-card, .search-panel { border: 1px solid CanvasText; }
  .top-nav a[aria-current="page"], .doc-sidebar a[aria-current="page"] { border-color: Highlight; }
}
`;

  writeFileSync(
    join(outAssetsDir, 'portal.css'),
    `${rewrittenTokens}\n${portalStyles.trim()}\n`,
    'utf8'
  );
}

function buildPortalScript(outAssetsDir) {
  const script = String.raw`'use strict';
(function () {
  var THEME_KEY = 'panoptes-portal-theme';
  var root = document.documentElement;
  var prefix = root.getAttribute('data-portal-prefix') || './';
  var liveRegion = document.getElementById('portal-live-region');

  function announce(message) {
    if (!liveRegion) return;
    liveRegion.textContent = '';
    window.setTimeout(function () {
      liveRegion.textContent = message;
    }, 10);
  }

  function readStoredTheme() {
    try {
      var val = window.localStorage.getItem(THEME_KEY);
      return val === 'light' || val === 'dark' ? val : null;
    } catch (_err) {
      return null;
    }
  }

  function writeStoredTheme(theme) {
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch (_err) {
      // Storage may be blocked in restricted browsing contexts.
    }
  }

  function systemPrefersLight() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
  }

  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    var toggles = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < toggles.length; i += 1) {
      var btn = toggles[i];
      var isLight = theme === 'light';
      btn.textContent = isLight ? 'Dark' : 'Light';
      btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
      btn.setAttribute('aria-label', isLight ? 'Switch to dark theme' : 'Switch to light theme');
    }
  }

  var initialStored = readStoredTheme();
  applyTheme(initialStored || (systemPrefersLight() ? 'light' : 'dark'));

  if (window.matchMedia) {
    var media = window.matchMedia('(prefers-color-scheme: light)');
    var onMediaChange = function (event) {
      if (!readStoredTheme()) {
        applyTheme(event.matches ? 'light' : 'dark');
      }
    };
    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', onMediaChange);
    }
  }

  var isApple = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || '');
  var kbdHints = document.querySelectorAll('.search-trigger .kbd-hint');
  for (var k = 0; k < kbdHints.length; k += 1) {
    kbdHints[k].textContent = isApple ? 'Cmd+K' : 'Ctrl+K';
  }

  function fallbackCopyText(text) {
    return new Promise(function (resolve, reject) {
      try {
        var area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.className = 'sr-only';
        document.body.appendChild(area);
        area.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(area);
        if (ok) resolve();
        else reject(new Error('Copy command failed.'));
      } catch (err) {
        reject(err);
      }
    });
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopyText(text);
      });
    }
    return fallbackCopyText(text);
  }

  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) return;

    var themeBtn = target.closest('[data-theme-toggle]');
    if (themeBtn) {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      writeStoredTheme(next);
      applyTheme(next);
      announce(next === 'light' ? 'Switched to warm paper light theme.' : 'Switched to dark ink theme.');
      return;
    }

    var copyBtn = target.closest('[data-copy-code]');
    if (copyBtn) {
      var explicitText = copyBtn.getAttribute('data-copy-text');
      var textToCopy = explicitText;
      if (textToCopy === null) {
        var block = copyBtn.closest('.code-block');
        var codeEl = block ? block.querySelector('pre code') : null;
        textToCopy = codeEl ? codeEl.textContent || '' : '';
      }
      copyText(textToCopy)
        .then(function () {
          var prevLabel = copyBtn.getAttribute('data-copy-label') || 'Copy';
          copyBtn.setAttribute('data-copy-label', prevLabel);
          copyBtn.textContent = 'Copied';
          copyBtn.setAttribute('data-copied', 'true');
          announce('Copied to clipboard.');
          window.setTimeout(function () {
            copyBtn.textContent = prevLabel;
            copyBtn.removeAttribute('data-copied');
          }, 2000);
        })
        .catch(function () {
          announce('Copy failed. Select the code block and copy manually.');
        });
      return;
    }

    if (target.closest('[data-search-open]')) {
      openSearch();
      return;
    }
    if (target.closest('[data-search-close]')) {
      closeSearch();
    }
  });

  // Search modal (Cmd+K / Ctrl+K / /)
  var modal = document.getElementById('portal-search-dialog');
  var input = document.getElementById('portal-search-input');
  var resultsList = document.getElementById('portal-search-results');
  var statusEl = document.getElementById('portal-search-status');
  var kindButtons = modal ? modal.querySelectorAll('[data-search-kind]') : [];
  var searchItems = null;
  var searchLoading = false;
  var searchError = '';
  var activeKind = 'all';
  var activeIndex = -1;
  var currentMatches = [];
  var lastFocused = null;

  function isEditableElement(el) {
    if (!el || !(el instanceof HTMLElement)) return false;
    var tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  function resolveHref(relHref) {
    if (/^https?:\/\//i.test(relHref) || relHref.startsWith('#')) return relHref;
    return prefix + relHref;
  }

  function scoreItem(item, tokens) {
    var title = (item.title || '').toLowerCase();
    var subtitle = (item.subtitle || '').toLowerCase();
    var section = (item.section || '').toLowerCase();
    var mcpName = (item.mcp_name || '').toLowerCase();
    var keywords = (item.keywords || '').toLowerCase();
    var snippet = (item.snippet || '').toLowerCase();
    var score = 0;

    for (var i = 0; i < tokens.length; i += 1) {
      var token = tokens[i];
      var matched = false;
      if (title === token || mcpName === token) {
        score += 120;
        matched = true;
      } else if (title.startsWith(token) || mcpName.startsWith(token)) {
        score += 80;
        matched = true;
      } else if (title.indexOf(token) >= 0) {
        score += 50;
        matched = true;
      }
      if (mcpName && mcpName.indexOf(token) >= 0) {
        score += 45;
        matched = true;
      }
      if (subtitle && subtitle.indexOf(token) >= 0) {
        score += 35;
        matched = true;
      }
      if (section && section.indexOf(token) >= 0) {
        score += 25;
        matched = true;
      }
      if (keywords.indexOf(token) >= 0) {
        score += 18;
        matched = true;
      }
      if (snippet.indexOf(token) >= 0) {
        score += 10;
        matched = true;
      }
      if (!matched) return 0;
    }

    if (item.kind === 'guide') score += 6;
    if (item.kind === 'endpoint') score += 4;
    return score;
  }

  function renderResults() {
    if (!resultsList || !statusEl || !input) return;
    resultsList.textContent = '';

    if (searchLoading) {
      statusEl.textContent = 'Loading search index...';
      return;
    }
    if (searchError) {
      statusEl.textContent = searchError;
      var errLi = document.createElement('li');
      errLi.className = 'search-empty';
      errLi.textContent = searchError;
      resultsList.appendChild(errLi);
      return;
    }
    if (!searchItems) return;

    var query = input.value.trim().toLowerCase();
    var tokens = query ? query.split(/\s+/).filter(Boolean) : [];
    var filtered = [];

    for (var i = 0; i < searchItems.length; i += 1) {
      var item = searchItems[i];
      if (activeKind !== 'all' && item.kind !== activeKind) continue;
      if (tokens.length === 0) {
        if (item.kind === 'guide' || activeKind !== 'all') {
          filtered.push({ item: item, score: item.kind === 'guide' ? 10 : 5 });
        }
      } else {
        var s = scoreItem(item, tokens);
        if (s > 0) filtered.push({ item: item, score: s });
      }
    }

    filtered.sort(function (a, b) {
      if (b.score !== a.score) return b.score - a.score;
      return a.item.title.localeCompare(b.item.title);
    });

    var totalMatches = filtered.length;
    currentMatches = filtered.slice(0, 30).map(function (entry) {
      return entry.item;
    });

    if (currentMatches.length === 0) {
      activeIndex = -1;
      input.removeAttribute('aria-activedescendant');
      statusEl.textContent = '0 results';
      var empty = document.createElement('li');
      empty.className = 'search-empty';
      empty.textContent =
        'No results match this query. Try a guide title, endpoint path, scope, or MCP tool name.';
      resultsList.appendChild(empty);
      return;
    }

    statusEl.textContent =
      totalMatches > currentMatches.length
        ? 'Showing ' + currentMatches.length + ' of ' + totalMatches + ' results'
        : totalMatches + (totalMatches === 1 ? ' result' : ' results');

    if (activeIndex < 0 || activeIndex >= currentMatches.length) {
      activeIndex = 0;
    }

    for (var idx = 0; idx < currentMatches.length; idx += 1) {
      var match = currentMatches[idx];
      var li = document.createElement('li');
      li.className = 'search-result-item';
      li.setAttribute('role', 'presentation');

      var link = document.createElement('a');
      link.id = 'portal-search-opt-' + idx;
      link.className = 'search-result-link';
      link.setAttribute('role', 'option');
      link.setAttribute('aria-selected', idx === activeIndex ? 'true' : 'false');
      link.setAttribute('href', resolveHref(match.href));

      var head = document.createElement('div');
      head.className = 'search-result-head';

      var titleSpan = document.createElement('span');
      titleSpan.className = 'search-result-title';
      titleSpan.textContent = match.subtitle ? match.title + ' -- ' + match.subtitle : match.title;

      var metaSpan = document.createElement('span');
      metaSpan.className = 'search-result-meta';
      metaSpan.textContent =
        match.kind === 'endpoint'
          ? (match.mcp_name ? 'MCP + API' : 'API') + ' / ' + match.section
          : match.kind + ' / ' + match.section;

      head.appendChild(titleSpan);
      head.appendChild(metaSpan);
      link.appendChild(head);

      if (match.snippet) {
        var snippetP = document.createElement('p');
        snippetP.className = 'search-result-snippet';
        snippetP.textContent = match.snippet;
        link.appendChild(snippetP);
      }

      (function (capturedIdx) {
        link.addEventListener('mouseenter', function () {
          setActiveIndex(capturedIdx);
        });
        link.addEventListener('click', function () {
          closeSearch();
        });
      })(idx);

      li.appendChild(link);
      resultsList.appendChild(li);
    }

    input.setAttribute('aria-activedescendant', 'portal-search-opt-' + activeIndex);
  }

  function setActiveIndex(nextIdx) {
    if (!resultsList || !input || currentMatches.length === 0) return;
    activeIndex = (nextIdx + currentMatches.length) % currentMatches.length;
    var options = resultsList.querySelectorAll('[role="option"]');
    for (var i = 0; i < options.length; i += 1) {
      var selected = i === activeIndex;
      options[i].setAttribute('aria-selected', selected ? 'true' : 'false');
      if (selected && typeof options[i].scrollIntoView === 'function') {
        options[i].scrollIntoView({ block: 'nearest' });
      }
    }
    input.setAttribute('aria-activedescendant', 'portal-search-opt-' + activeIndex);
  }

  function ensureIndexLoaded() {
    if (searchItems !== null || searchLoading) return;
    searchLoading = true;
    searchError = '';
    renderResults();
    fetch(prefix + 'search-index.json')
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (data) {
        searchItems = Array.isArray(data && data.items) ? data.items : [];
        searchLoading = false;
        renderResults();
      })
      .catch(function () {
        searchLoading = false;
        searchError =
          'Search index could not be loaded. Serve the portal over HTTP or use the navigation links.';
        renderResults();
      });
  }

  function openSearch() {
    if (!modal || !input) return;
    if (!modal.hidden) {
      input.focus();
      return;
    }
    lastFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    modal.hidden = false;
    ensureIndexLoaded();
    renderResults();
    input.focus();
    input.select();
  }

  function closeSearch() {
    if (!modal || modal.hidden) return;
    modal.hidden = true;
    if (lastFocused && typeof lastFocused.focus === 'function') {
      lastFocused.focus();
    }
  }

  if (input) {
    input.addEventListener('input', function () {
      activeIndex = 0;
      renderResults();
    });
  }

  for (var b = 0; b < kindButtons.length; b += 1) {
    (function (btn) {
      btn.addEventListener('click', function () {
        activeKind = btn.getAttribute('data-search-kind') || 'all';
        for (var j = 0; j < kindButtons.length; j += 1) {
          kindButtons[j].setAttribute(
            'aria-pressed',
            kindButtons[j] === btn ? 'true' : 'false'
          );
        }
        activeIndex = 0;
        renderResults();
        if (input) input.focus();
      });
    })(kindButtons[b]);
  }

  document.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (modal && !modal.hidden) closeSearch();
      else openSearch();
      return;
    }
    if (
      event.key === '/' &&
      !event.metaKey &&
      !event.ctrlKey &&
      !event.altKey &&
      (!modal || modal.hidden) &&
      !isEditableElement(document.activeElement)
    ) {
      event.preventDefault();
      openSearch();
      return;
    }
    if (!modal || modal.hidden) return;

    if (event.key === 'Escape') {
      event.preventDefault();
      closeSearch();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex(activeIndex + 1);
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex(activeIndex - 1);
      return;
    }
    if (event.key === 'Enter' && activeIndex >= 0 && currentMatches[activeIndex]) {
      if (document.activeElement === input) {
        event.preventDefault();
        var href = resolveHref(currentMatches[activeIndex].href);
        closeSearch();
        window.location.href = href;
      }
      return;
    }
    if (event.key === 'Tab') {
      var focusables = modal.querySelectorAll(
        'input:not([disabled]), button:not([disabled]), a[href]'
      );
      if (focusables.length === 0) return;
      var first = focusables[0];
      var last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  });
})();
`;

  writeFileSync(join(outAssetsDir, 'portal.js'), script, 'utf8');
}

function buildApiExplorerScript(outAssetsDir) {
  const script = String.raw`'use strict';
(function () {
  var listEl = document.getElementById('api-explorer-list');
  if (!listEl) return;

  var root = document.documentElement;
  var prefix = root.getAttribute('data-portal-prefix') || './';
  var searchInput = document.getElementById('explorer-search');
  var tagSelect = document.getElementById('explorer-tag');
  var scopeSelect = document.getElementById('explorer-scope');
  var serverSelect = document.getElementById('explorer-server');
  var countEl = document.getElementById('explorer-count');
  var clearBtn = document.getElementById('explorer-clear');
  var methodButtons = document.querySelectorAll('[data-filter-method]');
  var surfaceButtons = document.querySelectorAll('[data-filter-surface]');

  var activeMethod = 'ALL';
  var activeSurface = 'all';
  var openApiDoc = null;
  var operations = [];

  function resolvePointer(doc, pointer) {
    if (!pointer || typeof pointer !== 'string' || !pointer.startsWith('#/')) return null;
    var parts = pointer
      .slice(2)
      .split('/')
      .map(function (seg) {
        return seg.replace(/~1/g, '/').replace(/~0/g, '~');
      });
    var cur = doc;
    for (var i = 0; i < parts.length; i += 1) {
      if (!cur || typeof cur !== 'object' || !(parts[i] in cur)) return null;
      cur = cur[parts[i]];
    }
    return cur;
  }

  function resolveNode(doc, node, depth) {
    if (!node || typeof node !== 'object' || (depth || 0) > 8) return node;
    if (typeof node.$ref === 'string') {
      var resolved = resolvePointer(doc, node.$ref);
      return resolved ? resolveNode(doc, resolved, (depth || 0) + 1) : node;
    }
    return node;
  }

  function sampleFromSchema(doc, rawSchema, depth) {
    var level = depth || 0;
    if (level > 4) return {};
    var schema = resolveNode(doc, rawSchema, level);
    if (!schema || typeof schema !== 'object') return {};
    if ('const' in schema) return schema.const;
    if ('default' in schema) return schema.default;
    if (Array.isArray(schema.examples) && schema.examples.length > 0) return schema.examples[0];
    if (Array.isArray(schema.enum) && schema.enum.length > 0) return schema.enum[0];
    if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
      var nonNull = schema.anyOf.find(function (branch) {
        return branch && branch.type !== 'null';
      });
      return sampleFromSchema(doc, nonNull || schema.anyOf[0], level + 1);
    }
    var type = Array.isArray(schema.type) ? schema.type[0] : schema.type;
    if (type === 'boolean') return true;
    if (type === 'integer') return typeof schema.minimum === 'number' ? schema.minimum : 1;
    if (type === 'number') return typeof schema.minimum === 'number' ? schema.minimum : 1;
    if (type === 'string') {
      if (schema.format === 'uuid') return '00000000-0000-4000-8000-000000000001';
      if (schema.format === 'email') return 'security@example.com';
      if (schema.format === 'date-time') return '2026-01-15T12:00:00Z';
      if (schema.format === 'uri') return 'https://panoptes.example.com';
      if (schema.format === 'password') return '<PANOPTES_PASSWORD>';
      return 'example';
    }
    if (type === 'array') {
      return schema.items ? [sampleFromSchema(doc, schema.items, level + 1)] : [];
    }
    if (type === 'object' || schema.properties) {
      var obj = {};
      var props = schema.properties || {};
      var required = Array.isArray(schema.required) ? schema.required : [];
      var keys = required.length > 0 ? required : Object.keys(props).slice(0, 3);
      for (var i = 0; i < keys.length; i += 1) {
        var key = keys[i];
        if (props[key]) {
          obj[key] = sampleFromSchema(doc, props[key], level + 1);
        }
      }
      return obj;
    }
    return {};
  }

  function selectedServerUrl() {
    if (serverSelect && serverSelect.value) return serverSelect.value.replace(/\/$/, '');
    return 'http://127.0.0.1:58080';
  }

  function buildCurlExample(op) {
    var base = selectedServerUrl();
    var pathUrl = op.path.replace(/\{([^}]+)\}/g, '<$1>');
    var lines = ['curl -fsS -X ' + op.method + ' "' + base + pathUrl + '"'];
    var hasBearer = op.securitySchemes.indexOf('BearerAuth') >= 0;
    var hasCookie = op.securitySchemes.indexOf('SessionCookie') >= 0;

    if (hasBearer) {
      lines.push('  -H "Authorization: Bearer <PANOPTES_TOKEN>"');
    } else if (hasCookie) {
      lines.push('  -H "Cookie: panoptes_session=<PANOPTES_SESSION>"');
    }
    if (op.path === '/mcp') {
      lines.push('  -H "Accept: application/json, text/event-stream"');
      lines.push('  -H "MCP-Protocol-Version: 2025-11-25"');
    }

    var reqSchema = op.requestSchema;
    if (reqSchema) {
      var payload =
        op.path === '/mcp'
          ? {
              jsonrpc: '2.0',
              id: 1,
              method: 'tools/list',
              params: {},
            }
          : sampleFromSchema(openApiDoc, reqSchema, 0);
      lines.push('  -H "Content-Type: application/json"');
      lines.push("  -d '" + JSON.stringify(payload) + "'");
    }
    return lines.join(String.fromCharCode(32, 92, 10));
  }

  function buildMcpCurlExample(op) {
    var base = selectedServerUrl();
    var args = op.requestSchema ? sampleFromSchema(openApiDoc, op.requestSchema, 0) : {};
    var payload = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: op.mcpName,
        arguments: args,
      },
    };
    return [
      'curl -fsS -X POST "' + base + '/mcp"',
      '  -H "Authorization: Bearer <PANOPTES_TOKEN>"',
      '  -H "Content-Type: application/json"',
      '  -H "Accept: application/json, text/event-stream"',
      '  -H "MCP-Protocol-Version: 2025-11-25"',
      "  -d '" + JSON.stringify(payload) + "'",
    ].join(String.fromCharCode(32, 92, 10));
  }

  function makeCodeBlock(lang, text, copyLabel) {
    var wrap = document.createElement('div');
    wrap.className = 'code-block';

    var bar = document.createElement('div');
    bar.className = 'code-block-bar';

    var langSpan = document.createElement('span');
    langSpan.className = 'code-block-lang';
    langSpan.textContent = lang;

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'code-copy-btn';
    btn.setAttribute('data-copy-code', '');
    btn.setAttribute('aria-label', copyLabel);
    btn.textContent = 'Copy';

    bar.appendChild(langSpan);
    bar.appendChild(btn);

    var pre = document.createElement('pre');
    pre.setAttribute('tabindex', '0');
    var code = document.createElement('code');
    code.textContent = text;
    pre.appendChild(code);

    wrap.appendChild(bar);
    wrap.appendChild(pre);
    return wrap;
  }

  function describeSchemaType(doc, raw) {
    var node = resolveNode(doc, raw, 0);
    if (!node || typeof node !== 'object') return 'any';
    if ('const' in node) return JSON.stringify(node.const);
    if (Array.isArray(node.enum)) return 'enum(' + node.enum.join(' | ') + ')';
    if (Array.isArray(node.anyOf)) {
      return node.anyOf
        .map(function (branch) {
          return describeSchemaType(doc, branch);
        })
        .join(' | ');
    }
    var t = Array.isArray(node.type) ? node.type.join(' | ') : node.type || 'object';
    if (t === 'array' && node.items) {
      return describeSchemaType(doc, node.items) + '[]';
    }
    return node.format ? t + ' (' + node.format + ')' : t;
  }

  function buildSchemaPropertiesTable(doc, rawSchema) {
    var schema = resolveNode(doc, rawSchema, 0);
    if (!schema || !schema.properties || typeof schema.properties !== 'object') return null;
    var propKeys = Object.keys(schema.properties);
    if (propKeys.length === 0) return null;

    var requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);
    var wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    var table = document.createElement('table');
    table.className = 'api-table';

    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['Field', 'Type', 'Required', 'Constraints'].forEach(function (label) {
      var th = document.createElement('th');
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = document.createElement('tbody');
    propKeys.forEach(function (key) {
      var prop = resolveNode(doc, schema.properties[key], 0) || {};
      var tr = document.createElement('tr');

      var tdName = document.createElement('td');
      var nameCode = document.createElement('code');
      nameCode.textContent = key;
      tdName.appendChild(nameCode);

      var tdType = document.createElement('td');
      tdType.textContent = describeSchemaType(doc, prop);

      var tdReq = document.createElement('td');
      tdReq.textContent = requiredSet.has(key) ? 'Required' : 'Optional';

      var hints = [];
      if (typeof prop.minLength === 'number') hints.push('minLength ' + prop.minLength);
      if (typeof prop.maxLength === 'number') hints.push('maxLength ' + prop.maxLength);
      if (typeof prop.minimum === 'number') hints.push('min ' + prop.minimum);
      if (typeof prop.maximum === 'number') hints.push('max ' + prop.maximum);
      if (typeof prop.description === 'string') hints.push(prop.description);
      var tdHints = document.createElement('td');
      tdHints.textContent = hints.join('; ') || '--';

      tr.appendChild(tdName);
      tr.appendChild(tdType);
      tr.appendChild(tdReq);
      tr.appendChild(tdHints);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function renderOperationBody(op, bodyEl) {
    bodyEl.textContent = '';

    var desc = document.createElement('p');
    desc.className = 'api-op-desc';
    desc.textContent = op.description;
    bodyEl.appendChild(desc);

    var meta = document.createElement('div');
    meta.className = 'api-meta-grid';
    var metaPairs = [
      ['Operation ID', op.operationId],
      ['Auth', op.securitySchemes.length > 0 ? op.securitySchemes.join(' or ') : 'Public'],
      ['Scope', op.scope || 'None'],
    ];
    if (op.capability) {
      metaPairs.push(['Roles', op.capability.roles.join(', ') || 'None']);
      metaPairs.push([
        'Service token',
        op.capability.service_token_allowed ? 'Allowed' : 'Not allowed',
      ]);
      metaPairs.push(['MCP tool', op.mcpName || 'None']);
    }
    metaPairs.forEach(function (pair) {
      var span = document.createElement('span');
      var strong = document.createElement('strong');
      strong.textContent = pair[0] + ': ';
      span.appendChild(strong);
      span.appendChild(document.createTextNode(pair[1]));
      meta.appendChild(span);
    });
    bodyEl.appendChild(meta);

    // Parameters table
    if (op.parameters.length > 0) {
      var paramSection = document.createElement('div');
      paramSection.className = 'api-subsection';
      var paramH = document.createElement('h3');
      paramH.textContent = 'Parameters';
      paramSection.appendChild(paramH);

      var pTable = document.createElement('table');
      pTable.className = 'api-table';
      var pThead = document.createElement('thead');
      var pHeadRow = document.createElement('tr');
      ['Name', 'In', 'Required', 'Type', 'Description'].forEach(function (h) {
        var th = document.createElement('th');
        th.textContent = h;
        pHeadRow.appendChild(th);
      });
      pThead.appendChild(pHeadRow);
      pTable.appendChild(pThead);

      var pBody = document.createElement('tbody');
      op.parameters.forEach(function (param) {
        var tr = document.createElement('tr');
        var td1 = document.createElement('td');
        var c1 = document.createElement('code');
        c1.textContent = param.name;
        td1.appendChild(c1);
        var td2 = document.createElement('td');
        td2.textContent = param.in;
        var td3 = document.createElement('td');
        td3.textContent = param.required ? 'Required' : 'Optional';
        var td4 = document.createElement('td');
        td4.textContent = describeSchemaType(openApiDoc, param.schema);
        var td5 = document.createElement('td');
        td5.textContent = param.description || '--';
        tr.appendChild(td1);
        tr.appendChild(td2);
        tr.appendChild(td3);
        tr.appendChild(td4);
        tr.appendChild(td5);
        pBody.appendChild(tr);
      });
      pTable.appendChild(pBody);
      var pWrap = document.createElement('div');
      pWrap.className = 'table-wrap';
      pWrap.appendChild(pTable);
      paramSection.appendChild(pWrap);
      bodyEl.appendChild(paramSection);
    }

    // cURL example
    var curlSection = document.createElement('div');
    curlSection.className = 'api-subsection';
    var curlH = document.createElement('h3');
    curlH.textContent = 'REST curl example';
    curlSection.appendChild(curlH);
    var curlBlock = makeCodeBlock(
      'sh',
      buildCurlExample(op),
      'Copy curl example for ' + op.operationId
    );
    curlBlock.setAttribute('data-curl-kind', 'rest');
    curlSection.appendChild(curlBlock);
    bodyEl.appendChild(curlSection);

    // MCP curl example when exposed over MCP
    if (op.mcpName) {
      var mcpSection = document.createElement('div');
      mcpSection.className = 'api-subsection';
      var mcpH = document.createElement('h3');
      mcpH.textContent = 'MCP tools/call curl example (' + op.mcpName + ')';
      mcpSection.appendChild(mcpH);
      var mcpBlock = makeCodeBlock(
        'sh',
        buildMcpCurlExample(op),
        'Copy MCP curl example for ' + op.mcpName
      );
      mcpBlock.setAttribute('data-curl-kind', 'mcp');
      mcpSection.appendChild(mcpBlock);
      bodyEl.appendChild(mcpSection);
    }

    // Request body schema
    if (op.requestSchema) {
      var reqSection = document.createElement('div');
      reqSection.className = 'api-subsection';
      var reqH = document.createElement('h3');
      reqH.textContent = 'Request body schema (application/json)';
      reqSection.appendChild(reqH);

      var propsTable = buildSchemaPropertiesTable(openApiDoc, op.requestSchema);
      if (propsTable) reqSection.appendChild(propsTable);

      var reqJsonDetails = document.createElement('details');
      reqJsonDetails.className = 'api-schema-details';
      var reqJsonSummary = document.createElement('summary');
      reqJsonSummary.textContent = 'View full request JSON Schema';
      reqJsonDetails.appendChild(reqJsonSummary);
      reqJsonDetails.appendChild(
        makeCodeBlock(
          'json',
          JSON.stringify(resolveNode(openApiDoc, op.requestSchema, 0), null, 2),
          'Copy request JSON Schema for ' + op.operationId
        )
      );
      reqSection.appendChild(reqJsonDetails);
      bodyEl.appendChild(reqSection);
    }

    // Responses
    var resSection = document.createElement('div');
    resSection.className = 'api-subsection';
    var resH = document.createElement('h3');
    resH.textContent = 'Responses';
    resSection.appendChild(resH);

    var resList = document.createElement('div');
    resList.className = 'api-responses-list';
    Object.keys(op.responses).forEach(function (statusCode) {
      var resObj = resolveNode(openApiDoc, op.responses[statusCode], 0) || {};
      var row = document.createElement('details');
      row.className = 'api-response-row';
      if (statusCode === '200') row.open = true;

      var rowSummary = document.createElement('summary');
      var codeBadge = document.createElement('span');
      codeBadge.className = 'api-status-code';
      codeBadge.textContent = statusCode;
      rowSummary.appendChild(codeBadge);
      rowSummary.appendChild(document.createTextNode(resObj.description || 'Response'));
      row.appendChild(rowSummary);

      var jsonMedia =
        resObj.content && resObj.content['application/json'] && resObj.content['application/json'].schema;
      if (jsonMedia) {
        row.appendChild(
          makeCodeBlock(
            'json',
            JSON.stringify(resolveNode(openApiDoc, jsonMedia, 0), null, 2),
            'Copy ' + statusCode + ' response schema for ' + op.operationId
          )
        );
      }
      resList.appendChild(row);
    });
    resSection.appendChild(resList);
    bodyEl.appendChild(resSection);
  }

  function matchesFilters(op) {
    if (activeMethod !== 'ALL' && op.method !== activeMethod) return false;
    if (tagSelect && tagSelect.value && op.tags.indexOf(tagSelect.value) < 0) return false;

    if (scopeSelect && scopeSelect.value) {
      var desired = scopeSelect.value;
      if (desired === 'public') {
        if (op.securitySchemes.length !== 0) return false;
      } else if (desired === 'session') {
        if (op.scope !== null || op.securitySchemes.indexOf('SessionCookie') < 0) return false;
      } else if (op.scope !== desired) {
        return false;
      }
    }

    if (activeSurface === 'mcp' && !op.mcpName) return false;
    if (activeSurface === 'account' && !op.accountOnly) return false;
    if (activeSurface === 'write' && op.write !== true) return false;
    if (activeSurface === 'read' && op.write !== false) return false;

    var q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    if (q) {
      var tokens = q.split(/\s+/).filter(Boolean);
      for (var i = 0; i < tokens.length; i += 1) {
        if (op.searchHaystack.indexOf(tokens[i]) < 0) return false;
      }
    }
    return true;
  }

  function renderList() {
    listEl.textContent = '';
    var matched = operations.filter(matchesFilters);
    if (countEl) {
      countEl.textContent =
        'Showing ' + matched.length + ' of ' + operations.length + ' endpoints';
    }

    if (matched.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'api-notice';
      empty.textContent = 'No endpoints match these filters. Clear the filters to view all endpoints.';
      listEl.appendChild(empty);
      return;
    }

    var frag = document.createDocumentFragment();
    matched.forEach(function (op) {
      var details = document.createElement('details');
      details.className = 'api-op-card';
      details.id = 'op-' + op.operationId;
      details.setAttribute('data-op-id', op.operationId);

      var summary = document.createElement('summary');
      summary.className = 'api-op-summary';

      var left = document.createElement('div');
      left.className = 'api-op-left';

      var methodBadge = document.createElement('span');
      methodBadge.className = 'api-method api-method-' + op.method.toLowerCase();
      methodBadge.textContent = op.method;

      var pathCode = document.createElement('span');
      pathCode.className = 'api-path';
      pathCode.textContent = op.path;

      var titleSpan = document.createElement('span');
      titleSpan.className = 'api-title';
      titleSpan.textContent = op.summary;

      left.appendChild(methodBadge);
      left.appendChild(pathCode);
      left.appendChild(titleSpan);

      var badges = document.createElement('div');
      badges.className = 'api-badges';

      if (op.scope) {
        var scopeBadge = document.createElement('span');
        scopeBadge.className = 'api-badge';
        scopeBadge.textContent = 'scope: ' + op.scope;
        badges.appendChild(scopeBadge);
      }
      if (op.write === true) {
        var writeBadge = document.createElement('span');
        writeBadge.className = 'api-badge api-badge-write';
        writeBadge.textContent = 'Write';
        badges.appendChild(writeBadge);
      }
      if (op.accountOnly) {
        var acctBadge = document.createElement('span');
        acctBadge.className = 'api-badge api-badge-account';
        acctBadge.textContent = 'Account only';
        badges.appendChild(acctBadge);
      }
      if (op.mcpName) {
        var mcpBadge = document.createElement('span');
        mcpBadge.className = 'api-badge api-badge-mcp';
        mcpBadge.textContent = 'MCP: ' + op.mcpName;
        badges.appendChild(mcpBadge);
      }

      summary.appendChild(left);
      summary.appendChild(badges);
      details.appendChild(summary);

      var body = document.createElement('div');
      body.className = 'api-op-body';
      details.appendChild(body);

      details.addEventListener('toggle', function () {
        if (details.open && body.childNodes.length === 0) {
          renderOperationBody(op, body);
        }
      });

      frag.appendChild(details);
    });
    listEl.appendChild(frag);
  }

  function refreshOpenCurlExamples() {
    var openCards = listEl.querySelectorAll('details.api-op-card[open]');
    for (var i = 0; i < openCards.length; i += 1) {
      var card = openCards[i];
      var opId = card.getAttribute('data-op-id');
      var op = operations.find(function (item) {
        return item.operationId === opId;
      });
      if (!op) continue;
      var restCode = card.querySelector('[data-curl-kind="rest"] pre code');
      if (restCode) restCode.textContent = buildCurlExample(op);
      var mcpCode = card.querySelector('[data-curl-kind="mcp"] pre code');
      if (mcpCode && op.mcpName) mcpCode.textContent = buildMcpCurlExample(op);
    }
  }

  function resetFilters() {
    if (searchInput) searchInput.value = '';
    if (tagSelect) tagSelect.value = '';
    if (scopeSelect) scopeSelect.value = '';
    activeMethod = 'ALL';
    activeSurface = 'all';
    for (var i = 0; i < methodButtons.length; i += 1) {
      methodButtons[i].setAttribute(
        'aria-pressed',
        methodButtons[i].getAttribute('data-filter-method') === 'ALL' ? 'true' : 'false'
      );
    }
    for (var j = 0; j < surfaceButtons.length; j += 1) {
      surfaceButtons[j].setAttribute(
        'aria-pressed',
        surfaceButtons[j].getAttribute('data-filter-surface') === 'all' ? 'true' : 'false'
      );
    }
    renderList();
  }

  function openHashTarget() {
    var hash = window.location.hash;
    if (!hash || !hash.startsWith('#op-')) return;
    var targetId = decodeURIComponent(hash.slice(1));
    var card = document.getElementById(targetId);
    if (!card) {
      resetFilters();
      card = document.getElementById(targetId);
    }
    if (card && card.tagName === 'DETAILS') {
      var opId = card.getAttribute('data-op-id');
      var body = card.querySelector('.api-op-body');
      var op = operations.find(function (item) {
        return item.operationId === opId;
      });
      if (op && body && body.childNodes.length === 0) {
        renderOperationBody(op, body);
      }
      card.open = true;
      var summary = card.querySelector('summary');
      if (typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior: 'auto', block: 'start' });
      }
      if (summary && typeof summary.focus === 'function') {
        summary.focus();
      }
    }
  }

  if (searchInput) {
    searchInput.addEventListener('input', renderList);
  }
  if (tagSelect) {
    tagSelect.addEventListener('change', renderList);
  }
  if (scopeSelect) {
    scopeSelect.addEventListener('change', renderList);
  }
  if (serverSelect) {
    serverSelect.addEventListener('change', refreshOpenCurlExamples);
  }
  if (clearBtn) {
    clearBtn.addEventListener('click', resetFilters);
  }

  for (var m = 0; m < methodButtons.length; m += 1) {
    (function (btn) {
      btn.addEventListener('click', function () {
        activeMethod = btn.getAttribute('data-filter-method') || 'ALL';
        for (var k = 0; k < methodButtons.length; k += 1) {
          methodButtons[k].setAttribute('aria-pressed', methodButtons[k] === btn ? 'true' : 'false');
        }
        renderList();
      });
    })(methodButtons[m]);
  }

  for (var s = 0; s < surfaceButtons.length; s += 1) {
    (function (btn) {
      btn.addEventListener('click', function () {
        activeSurface = btn.getAttribute('data-filter-surface') || 'all';
        for (var k = 0; k < surfaceButtons.length; k += 1) {
          surfaceButtons[k].setAttribute(
            'aria-pressed',
            surfaceButtons[k] === btn ? 'true' : 'false'
          );
        }
        renderList();
      });
    })(surfaceButtons[s]);
  }

  window.addEventListener('hashchange', openHashTarget);

  fetch(prefix + 'openapi.json')
    .then(function (res) {
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return res.json();
    })
    .then(function (doc) {
      openApiDoc = doc;
      if (serverSelect && Array.isArray(doc.servers)) {
        serverSelect.textContent = '';
        doc.servers.forEach(function (srv) {
          var opt = document.createElement('option');
          opt.value = srv.url;
          opt.textContent = srv.url + ' -- ' + (srv.description || '');
          serverSelect.appendChild(opt);
        });
      }

      var tagCounts = {};
      var paths = doc.paths || {};
      Object.keys(paths).forEach(function (pathKey) {
        var pathItem = paths[pathKey] || {};
        Object.keys(pathItem).forEach(function (method) {
          var op = pathItem[method];
          if (!op || typeof op !== 'object' || !op.operationId) return;
          var cap = op['x-panoptes-capability'] || null;
          var tags = Array.isArray(op.tags) ? op.tags : [];
          tags.forEach(function (tag) {
            tagCounts[tag] = (tagCounts[tag] || 0) + 1;
          });
          var schemes = [];
          if (Array.isArray(op.security)) {
            op.security.forEach(function (req) {
              Object.keys(req).forEach(function (name) {
                if (schemes.indexOf(name) < 0) schemes.push(name);
              });
            });
          }
          var reqSchema =
            op.requestBody &&
            op.requestBody.content &&
            op.requestBody.content['application/json'] &&
            op.requestBody.content['application/json'].schema
              ? op.requestBody.content['application/json'].schema
              : null;

          var upperMethod = method.toUpperCase();
          var mcpName = cap && cap.mcp_name ? cap.mcp_name : null;
          var scope = cap && cap.scope ? cap.scope : null;

          operations.push({
            operationId: op.operationId,
            method: upperMethod,
            path: pathKey,
            summary: op.summary || op.operationId,
            description: op.description || '',
            tags: tags,
            securitySchemes: schemes,
            parameters: Array.isArray(op.parameters) ? op.parameters : [],
            requestSchema: reqSchema,
            responses: op.responses || {},
            capability: cap,
            scope: scope,
            mcpName: mcpName,
            write: cap ? Boolean(cap.write) : null,
            accountOnly: cap ? Boolean(cap.account_only) : false,
            searchHaystack: [
              upperMethod,
              pathKey,
              op.operationId,
              op.summary || '',
              op.description || '',
              tags.join(' '),
              scope || '',
              mcpName || '',
            ]
              .join(' ')
              .toLowerCase(),
          });
        });
      });

      if (tagSelect) {
        Object.keys(tagCounts)
          .sort()
          .forEach(function (tag) {
            var opt = document.createElement('option');
            opt.value = tag;
            opt.textContent = tag + ' (' + tagCounts[tag] + ')';
            tagSelect.appendChild(opt);
          });
      }

      renderList();
      openHashTarget();
    })
    .catch(function () {
      if (countEl) countEl.textContent = 'Could not load openapi.json.';
      listEl.textContent = '';
      var err = document.createElement('div');
      err.className = 'api-notice';
      err.textContent =
        'Could not load openapi.json over fetch. Serve dist/pages over HTTP or download openapi.json directly.';
      listEl.appendChild(err);
    });
})();
`;

  writeFileSync(join(outAssetsDir, 'api-explorer.js'), script, 'utf8');
}

function renderMasthead(prefix, activeOutput) {
  const navItems = [
    { href: `${prefix}index.html`, label: 'Portal', output: 'index.html' },
    { href: `${prefix}overview.html`, label: 'Overview', output: 'overview.html' },
    { href: `${prefix}docs/setup.html`, label: 'Setup', output: 'docs/setup.html' },
    {
      href: `${prefix}docs/access-gateways.html`,
      label: 'Access',
      output: 'docs/access-gateways.html',
    },
    { href: `${prefix}docs/mcp.html`, label: 'MCP', output: 'docs/mcp.html' },
    { href: `${prefix}docs/cli.html`, label: 'CLI', output: 'docs/cli.html' },
    { href: `${prefix}api-explorer.html`, label: 'API explorer', output: 'api-explorer.html' },
    { href: `${prefix}docs/kubernetes.html`, label: 'Kubernetes', output: 'docs/kubernetes.html' },
    {
      href: `${prefix}docs/github-action.html`,
      label: 'GitHub Action',
      output: 'docs/github-action.html',
    },
    { href: `${prefix}brand.html`, label: 'Brand', output: 'brand.html' },
    { href: `${prefix}design.html`, label: 'Design', output: 'design.html' },
  ];
  const links = navItems
    .map(
      (item) =>
        `<a href="${escapeHtml(item.href)}"${item.output === activeOutput ? ' aria-current="page"' : ''}>${escapeHtml(item.label)}</a>`
    )
    .join('');

  return [
    '<header class="masthead">',
    '  <div class="masthead-inner">',
    `    <a class="brand-home" href="${escapeHtml(prefix)}index.html" aria-label="Panoptes">`,
    `      <img class="mark-dark" src="${escapeHtml(prefix)}assets/panoptes-mark.svg" alt="" aria-hidden="true" width="20" height="20">`,
    `      <img class="mark-light" src="${escapeHtml(prefix)}assets/panoptes-mark-light.svg" alt="" aria-hidden="true" width="20" height="20">`,
    '      <span>Panoptes</span>',
    '    </a>',
    `    <nav class="top-nav" aria-label="Primary">${links}</nav>`,
    '    <div class="masthead-actions">',
    '      <button type="button" class="mast-btn search-trigger" data-search-open aria-haspopup="dialog" aria-controls="portal-search-dialog"><span class="search-trigger-label">Search</span><span class="sr-only"> documentation and API</span><kbd class="kbd-hint" aria-hidden="true">/</kbd></button>',
    '      <button type="button" class="mast-btn theme-toggle" data-theme-toggle aria-label="Switch to light theme" aria-pressed="false">Light</button>',
    '    </div>',
    '  </div>',
    '</header>',
  ].join('\n');
}

function renderSearchModal() {
  return [
    '<div id="portal-live-region" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>',
    '<div id="portal-search-dialog" class="search-modal" role="dialog" aria-modal="true" aria-labelledby="portal-search-title" hidden>',
    '  <div class="search-backdrop" data-search-close></div>',
    '  <div class="search-panel">',
    '    <h2 id="portal-search-title" class="sr-only">Search Panoptes documentation and API</h2>',
    '    <div class="search-header">',
    '      <label for="portal-search-input" class="sr-only">Search guides, headings, endpoints, and MCP tools</label>',
    '      <input id="portal-search-input" class="search-input" type="search" role="combobox" aria-expanded="true" aria-autocomplete="list" aria-controls="portal-search-results" placeholder="Search guides, headings, REST paths, or MCP tools..." autocomplete="off" spellcheck="false">',
    '      <button type="button" class="search-close" data-search-close aria-label="Close search">Close</button>',
    '    </div>',
    '    <div class="search-filters">',
    '      <div class="search-kind-group" role="group" aria-label="Filter search results by type">',
    '        <button type="button" class="filter-chip" data-search-kind="all" aria-pressed="true">All</button>',
    '        <button type="button" class="filter-chip" data-search-kind="guide" aria-pressed="false">Guides</button>',
    '        <button type="button" class="filter-chip" data-search-kind="section" aria-pressed="false">Sections</button>',
    '        <button type="button" class="filter-chip" data-search-kind="endpoint" aria-pressed="false">API and MCP</button>',
    '      </div>',
    '      <span id="portal-search-status" class="search-status" aria-live="polite"></span>',
    '    </div>',
    '    <ul id="portal-search-results" class="search-results" role="listbox" aria-label="Search results"></ul>',
    '    <div class="search-footer">',
    '      <span>Up/Down to move</span>',
    '      <span>Enter to open</span>',
    '      <span>Esc to close</span>',
    '      <span>Cmd+K or / anywhere</span>',
    '    </div>',
    '  </div>',
    '</div>',
  ].join('\n');
}

function renderFooter(prefix) {
  return `<footer class="portal-footer"><div class="portal-footer-inner"><span>Panoptes -- MIT-licensed, self-hosted, strictly defensive security operations platform.</span><span><a href="${escapeHtml(prefix)}docs/mcp.html">MCP setup</a> | <a href="${escapeHtml(prefix)}api-explorer.html">API explorer</a> | <a href="${escapeHtml(prefix)}openapi.json">OpenAPI 3.1 JSON</a> | <a href="${escapeHtml(prefix)}panoptes.tokens.json">Design tokens JSON</a> | <a href="${REPO_URL}">eventools-io/panoptes</a></span></div></footer>`;
}

function wrapHtmlPage({ title, description, prefix, activeOutput, bodyHtml, extraScripts = [] }) {
  const csp =
    "default-src 'self'; img-src 'self' data: https://img.shields.io https://api.scorecard.dev https://github.com; style-src 'self'; font-src 'self' data:; script-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'none';";
  const scriptTags = [
    `  <script src="${escapeHtml(prefix)}assets/portal.js" defer></script>`,
    ...extraScripts.map(
      (relScript) => `  <script src="${escapeHtml(prefix)}${escapeHtml(relScript)}" defer></script>`
    ),
  ];
  return [
    '<!doctype html>',
    `<html lang="en" data-portal-prefix="${escapeHtml(prefix)}">`,
    '<head>',
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width,initial-scale=1">',
    '  <meta name="referrer" content="no-referrer">',
    `  <meta http-equiv="Content-Security-Policy" content="${csp}">`,
    `  <meta name="description" content="${escapeHtml(description)}">`,
    `  <title>${escapeHtml(title)} | Panoptes</title>`,
    `  <link rel="icon" type="image/svg+xml" href="${escapeHtml(prefix)}assets/panoptes-mark.svg">`,
    `  <link rel="stylesheet" href="${escapeHtml(prefix)}assets/portal.css">`,
    '</head>',
    '<body>',
    '  <a class="skip-link" href="#main-content">Skip to main content</a>',
    `  ${renderMasthead(prefix, activeOutput)}`,
    bodyHtml,
    `  ${renderFooter(prefix)}`,
    `  ${renderSearchModal()}`,
    ...scriptTags,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

function summarizeOpenApiStats(openApiDoc) {
  let endpoints = 0;
  let capabilities = 0;
  let mcpToolsCount = 0;
  const tagCount = Array.isArray(openApiDoc?.tags) ? openApiDoc.tags.length : 0;

  if (openApiDoc && openApiDoc.paths && typeof openApiDoc.paths === 'object') {
    for (const pathItem of Object.values(openApiDoc.paths)) {
      if (!pathItem || typeof pathItem !== 'object') continue;
      for (const op of Object.values(pathItem)) {
        if (!op || typeof op !== 'object' || !op.operationId) continue;
        endpoints += 1;
        const cap = op['x-panoptes-capability'];
        if (cap && typeof cap === 'object') {
          capabilities += 1;
          if (cap.mcp === true) mcpToolsCount += 1;
        }
      }
    }
  }
  return {
    endpoints,
    capabilities,
    mcpToolsCount,
    tagCount,
    openapiVersion: String(openApiDoc?.openapi ?? '3.1.0'),
  };
}

function renderIndexPage(apiStats) {
  const guideSections = GUIDE_GROUPS.map((group) => {
    const cards = PORTAL_GUIDES.filter((guide) => guide.group === group.id)
      .map(
        (guide) =>
          `<a class="card" href="${escapeHtml(guide.output)}"><span class="card-tag">${escapeHtml(guide.section)}</span><h3 class="card-title">${escapeHtml(guide.title)}</h3><p class="card-desc">${escapeHtml(guide.summary)}</p></a>`
      )
      .join('\n      ');
    return `<div class="section-head">
      <h2>${escapeHtml(group.id)}</h2>
      <span class="eyebrow">${escapeHtml(group.eyebrow)}</span>
    </div>
    <div class="card-grid">
      ${cards}
    </div>`;
  }).join('\n    ');

  const apiCards = [
    {
      href: 'docs/mcp.html',
      tag: 'API and MCP',
      title: 'MCP server and AI client setup',
      desc: 'Connect Claude Code, OpenAI Codex CLI, Cursor, and VS Code over stateless Streamable HTTP POST /mcp with OS secret stores, 5 topologies including opt-in PANOPTES_PUBLIC_MCP_ENABLED HTTPS, and read-only probes.',
    },
    {
      href: 'api-explorer.html',
      tag: 'Interactive explorer',
      title: 'API and MCP Explorer',
      desc: `Browse all ${apiStats.endpoints} REST endpoints and ${apiStats.mcpToolsCount} MCP tools by tag, method, or scope with JSON schemas and ready-to-run curl examples.`,
    },
    {
      href: 'openapi.json',
      tag: `OpenAPI ${apiStats.openapiVersion}`,
      title: 'OpenAPI 3.1.0 JSON spec',
      desc: `Download the zero-drift OpenAPI 3.1.0 specification covering ${apiStats.capabilities} registered capabilities, auth flows, /mcp, and OTLP intake.`,
    },
    {
      href: 'docs/api.html',
      tag: 'Contract guide',
      title: 'API access and permissions',
      desc: 'Token scope selection, private client listener topology, Origin policy, and REST capability calls.',
    },
  ]
    .map(
      (item) =>
        `<a class="card" href="${escapeHtml(item.href)}"><span class="card-tag">${escapeHtml(item.tag)}</span><h3 class="card-title">${escapeHtml(item.title)}</h3><p class="card-desc">${escapeHtml(item.desc)}</p></a>`
    )
    .join('\n      ');

  const brandCards = [
    {
      href: 'brand.html',
      tag: 'Offline handbook',
      title: 'Panoptes Brand Guide',
      desc: 'Positioning, sentinel mark geometry, typography, verified WCAG 2.2 AA contrast, and calm evidence-first voice.',
    },
    {
      href: 'design.html',
      tag: 'Offline handbook',
      title: 'Panoptes Design Guide',
      desc: 'Dark-first console layout, interactive specimens, severity bars, status pills, and accessibility rules.',
    },
    {
      href: 'panoptes.tokens.json',
      tag: 'W3C Design Tokens',
      title: 'Design tokens JSON',
      desc: 'Machine-readable color, spacing, motion, and typography tokens exported from apps/site/src/brand.css.',
    },
  ]
    .map(
      (item) =>
        `<a class="card" href="${escapeHtml(item.href)}"><span class="card-tag">${escapeHtml(item.tag)}</span><h3 class="card-title">${escapeHtml(item.title)}</h3><p class="card-desc">${escapeHtml(item.desc)}</p></a>`
    )
    .join('\n      ');

  const bodyHtml = `  <section class="hero">
    <div class="hero-inner">
      <img class="hero-wordmark wordmark-dark" src="./assets/panoptes-wordmark.svg" alt="Panoptes" width="224" height="51">
      <img class="hero-wordmark wordmark-light" src="./assets/panoptes-wordmark-light.svg" alt="Panoptes" width="224" height="51">
      <p class="eyebrow">All-seeing security operations, self-hosted on your terms.</p>
      <h1>Every scanner reports. Few tell you what connects.</h1>
      <p class="hero-lead">Panoptes runs deterministic multi-engine code, secret, SBOM, IaC, cloud posture, and post-quantum cryptography checks on your own infrastructure, links findings to services and attack paths, and keeps every decision in human hands.</p>
      <div class="hero-actions">
        <a class="btn-primary" href="docs/setup.html">Start self-hosting</a>
        <a class="btn-secondary" href="docs/mcp.html">Connect MCP clients</a>
        <a class="btn-secondary" href="api-explorer.html">Explore API and MCP</a>
        <a class="btn-secondary" href="docs/kubernetes.html">Deploy with Helm</a>
        <a class="btn-secondary" href="docs/github-action.html">Add GitHub Action</a>
        <a class="btn-secondary" href="${REPO_URL}">View repository</a>
      </div>
      <div class="status-row">
        <span class="pill pill-go">MIT License</span>
        <span class="pill">PostgreSQL 17</span>
        <span class="pill">OpenAPI ${escapeHtml(apiStats.openapiVersion)} (${apiStats.endpoints} endpoints)</span>
        <span class="pill">${apiStats.mcpToolsCount} MCP tools</span>
        <span class="pill">SARIF 2.1.0 + PR Gate</span>
        <span class="pill">Static Reachability</span>
        <span class="pill">OpenVEX + CycloneDX VEX</span>
        <span class="pill">Risk Exception Register</span>
        <span class="pill pill-warn">Deterministic-first, AI off by default</span>
      </div>
    </div>
  </section>
  <main id="main-content" class="portal-main">
    <div class="section-head">
      <h2>API, OpenAPI 3.1, and MCP</h2>
      <span class="eyebrow">Machine-readable contracts and interactive explorer</span>
    </div>
    <div class="card-grid">
      ${apiCards}
    </div>
    ${guideSections}
    <div class="section-head">
      <h2>Brand, design, and tokens</h2>
      <span class="eyebrow">Embedded offline editions</span>
    </div>
    <div class="card-grid">
      ${brandCards}
    </div>
  </main>`;

  return wrapHtmlPage({
    title: 'Documentation portal',
    description:
      'Open-source, self-hosted security operations platform documentation, interactive OpenAPI 3.1 and MCP explorer, Kubernetes Helm chart, GitHub Action SARIF gate, and brand handbooks.',
    prefix: './',
    activeOutput: 'index.html',
    bodyHtml,
  });
}

function renderApiExplorerPage(apiStats) {
  const bodyHtml = `  <main id="main-content" class="portal-main">
    <div class="explorer-head">
      <div>
        <p class="eyebrow">Zero-drift OpenAPI ${escapeHtml(apiStats.openapiVersion)} contract</p>
        <h1>Interactive API and MCP Explorer</h1>
        <p class="explorer-lead">Inspect every Panoptes REST endpoint, capability input/output JSON Schema, authentication boundary, and Streamable HTTP MCP tool. Copy ready-to-run curl commands with placeholder tokens.</p>
      </div>
      <div class="explorer-actions">
        <a class="btn-primary" href="./openapi.json" download="panoptes-openapi.json">Download openapi.json</a>
        <a class="btn-secondary" href="./docs/mcp.html">MCP setup guide</a>
        <a class="btn-secondary" href="./docs/api.html">API access guide</a>
        <a class="btn-secondary" href="./docs/operations.html">Operations table</a>
      </div>
    </div>

    <section class="explorer-stats" aria-label="Specification metrics">
      <div class="stat-tile">
        <span class="stat-label">OpenAPI version</span>
        <span class="stat-value">${escapeHtml(apiStats.openapiVersion)}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Total endpoints</span>
        <span class="stat-value">${apiStats.endpoints}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">Capability operations</span>
        <span class="stat-value">${apiStats.capabilities}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">MCP tools</span>
        <span class="stat-value">${apiStats.mcpToolsCount}</span>
      </div>
      <div class="stat-tile">
        <span class="stat-label">API tags</span>
        <span class="stat-value">${apiStats.tagCount}</span>
      </div>
    </section>

    <section class="explorer-controls" aria-label="Filter endpoints">
      <div class="explorer-row">
        <div class="field-group">
          <label for="explorer-search">Search endpoints or MCP tools</label>
          <input id="explorer-search" class="field-input" type="search" placeholder="Filter by path, operationId, MCP tool, or description..." autocomplete="off" spellcheck="false">
        </div>
        <div class="field-group">
          <label for="explorer-tag">Tag</label>
          <select id="explorer-tag" class="field-select">
            <option value="">All tags</option>
          </select>
        </div>
        <div class="field-group">
          <label for="explorer-scope">Scope or access</label>
          <select id="explorer-scope" class="field-select">
            <option value="">All scopes</option>
            <option value="read">read</option>
            <option value="triage">triage</option>
            <option value="run">run</option>
            <option value="admin">admin</option>
            <option value="investigate">investigate</option>
            <option value="session">session only (non-capability)</option>
            <option value="public">public (no auth)</option>
          </select>
        </div>
        <div class="field-group">
          <label for="explorer-server">Server base URL for curl</label>
          <select id="explorer-server" class="field-select">
            <option value="http://127.0.0.1:58080">http://127.0.0.1:58080</option>
          </select>
        </div>
      </div>

      <div class="explorer-pills-row">
        <div class="explorer-pill-group" role="group" aria-label="Filter by HTTP method">
          <button type="button" class="filter-chip" data-filter-method="ALL" aria-pressed="true">All methods</button>
          <button type="button" class="filter-chip" data-filter-method="GET" aria-pressed="false">GET</button>
          <button type="button" class="filter-chip" data-filter-method="POST" aria-pressed="false">POST</button>
          <button type="button" class="filter-chip" data-filter-method="PUT" aria-pressed="false">PUT</button>
          <button type="button" class="filter-chip" data-filter-method="DELETE" aria-pressed="false">DELETE</button>
        </div>
        <div class="explorer-pill-group" role="group" aria-label="Filter by surface">
          <button type="button" class="filter-chip" data-filter-surface="all" aria-pressed="true">All surfaces</button>
          <button type="button" class="filter-chip" data-filter-surface="mcp" aria-pressed="false">MCP tools</button>
          <button type="button" class="filter-chip" data-filter-surface="read" aria-pressed="false">Read only</button>
          <button type="button" class="filter-chip" data-filter-surface="write" aria-pressed="false">Writes</button>
          <button type="button" class="filter-chip" data-filter-surface="account" aria-pressed="false">Account only</button>
        </div>
      </div>
    </section>

    <div class="explorer-status-bar">
      <span id="explorer-count" aria-live="polite">Loading OpenAPI 3.1.0 specification...</span>
      <button type="button" id="explorer-clear" class="btn-secondary">Clear filters</button>
    </div>

    <noscript>
      <div class="api-notice">JavaScript is disabled. Download <a href="./openapi.json">openapi.json</a> directly or browse the <a href="./docs/mcp.html">MCP setup guide</a>, <a href="./docs/operations.html">capability operations reference</a>, and <a href="./docs/api.html">API access guide</a>.</div>
    </noscript>

    <section id="api-explorer-list" class="explorer-list" aria-label="API endpoints"></section>
  </main>`;

  return wrapHtmlPage({
    title: 'API and MCP explorer',
    description:
      'Interactive OpenAPI 3.1.0 and MCP explorer for Panoptes REST capabilities, authentication flows, JSON schemas, and curl examples.',
    prefix: './',
    activeOutput: 'api-explorer.html',
    bodyHtml,
    extraScripts: ['assets/api-explorer.js'],
  });
}

function wrapTables(html) {
  return html
    .replace(/<table\b/gi, '<div class="table-wrap"><table')
    .replace(/<\/table>/gi, '</table></div>');
}

function ensureHeadingOne(html, guide) {
  if (/<h1\b/i.test(html)) return html;
  const headingText = guide.source === 'README.md' ? 'Panoptes' : guide.title;
  return `<h1 class="sr-only">${escapeHtml(headingText)}</h1>\n${html}`;
}

function renderGuidePage(guide, markdown, linkMap, handbookAnchors) {
  const prefix = relPrefix(guide.output);
  const rawHtml = marked.parse(markdown, { async: false });
  const sanitized = sanitizeHtml(rawHtml);
  const withIds = addHeadingIds(sanitized);
  const linked = rewritePortalUrls(withIds, guide.source, guide.output, linkMap, handbookAnchors);
  const withCodeBlocks = enhanceCodeBlocks(wrapTables(linked));
  const articleHtml = ensureHeadingOne(withCodeBlocks, guide);

  const sidebarGroups = GUIDE_GROUPS.map((group) => {
    const links = PORTAL_GUIDES.filter((item) => item.group === group.id)
      .map((item) => {
        const href = `${prefix}${item.output}`;
        const current = item.output === guide.output ? ' aria-current="page"' : '';
        return `<li><a href="${escapeHtml(href)}"${current}>${escapeHtml(item.title)}</a></li>`;
      })
      .join('\n          ');
    return `<h2>${escapeHtml(group.id)}</h2>
        <ul>
          ${links}
        </ul>`;
  }).join('\n        ');

  const bodyHtml = `  <main id="main-content" class="portal-main">
    <div class="doc-shell">
      <aside class="doc-sidebar" aria-label="Documentation guides">
        <h2>API and contracts</h2>
        <ul>
          <li><a href="${escapeHtml(prefix)}api-explorer.html">Interactive API explorer</a></li>
          <li><a href="${escapeHtml(prefix)}openapi.json">OpenAPI 3.1 JSON</a></li>
        </ul>
        ${sidebarGroups}
        <h2>Brand and tokens</h2>
        <ul>
          <li><a href="${escapeHtml(prefix)}brand.html">Brand guide</a></li>
          <li><a href="${escapeHtml(prefix)}design.html">Design guide</a></li>
          <li><a href="${escapeHtml(prefix)}panoptes.tokens.json">Design tokens JSON</a></li>
        </ul>
      </aside>
      <article class="doc-article">
        ${articleHtml}
      </article>
    </div>
  </main>`;

  return {
    htmlWithIds: withIds,
    pageHtml: wrapHtmlPage({
      title: guide.title,
      description: guide.summary,
      prefix,
      activeOutput: guide.output,
      bodyHtml,
    }),
  };
}

/**
 * Build the complete static GitHub Pages documentation portal into `outDir`.
 */
export function buildPagesSite(options = {}) {
  const rootDir = resolve(options.rootDir ?? join(import.meta.dirname, '..'));
  const distDir = resolve(options.distDir ?? join(rootDir, 'dist'));
  const outDir = resolve(options.outDir ?? join(distDir, 'pages'));

  const requiredBrandOutputs = ['brand.html', 'design.html', 'panoptes.tokens.json'];
  const missingBrand = requiredBrandOutputs.filter((file) => !existsSync(join(distDir, file)));
  if (missingBrand.length > 0) {
    if (options.autoBuildBrand === false) {
      throw new Error(
        `Missing brand build outputs in ${distDir}: ${missingBrand.join(', ')}. Run pnpm run brand first.`
      );
    }
    execFileSync(process.execPath, [join(rootDir, 'scripts/brand.mjs')], {
      cwd: rootDir,
      stdio: 'inherit',
      timeout: 60_000,
    });
  }

  const openApiSrc = join(rootDir, 'docs/openapi.json');
  if (!existsSync(openApiSrc)) {
    if (options.autoBuildOpenApi === false) {
      throw new Error(
        `Missing OpenAPI specification at ${openApiSrc}. Run pnpm exec tsx scripts/openapi.ts first.`
      );
    }
    execFileSync('pnpm', ['exec', 'tsx', join(rootDir, 'scripts/openapi.ts')], {
      cwd: rootDir,
      stdio: 'inherit',
      timeout: 60_000,
    });
  }
  const openApiRaw = readFileSync(openApiSrc, 'utf8');
  const openApiDoc = JSON.parse(openApiRaw);
  const apiStats = summarizeOpenApiStats(openApiDoc);

  rmSync(outDir, { recursive: true, force: true });
  const outAssetsDir = join(outDir, 'assets');
  mkdirSync(outAssetsDir, { recursive: true });

  // Copy sentinel brand SVGs (plus Warm Paper light-surface sentinel mark) and guide images.
  const markSvg = readFileSync(join(rootDir, 'brand/panoptes-mark.svg'), 'utf8');
  writeFileSync(join(outAssetsDir, 'panoptes-mark.svg'), markSvg, 'utf8');
  writeFileSync(
    join(outAssetsDir, 'panoptes-mark-light.svg'),
    markSvg.replaceAll('stroke="#f5f4f0"', 'stroke="#0a0a0b"'),
    'utf8'
  );
  copyFileSync(
    join(rootDir, 'brand/panoptes-wordmark.svg'),
    join(outAssetsDir, 'panoptes-wordmark.svg')
  );
  copyFileSync(
    join(rootDir, 'brand/panoptes-wordmark-light.svg'),
    join(outAssetsDir, 'panoptes-wordmark-light.svg')
  );
  const outDocImagesDir = join(outAssetsDir, 'docs');
  mkdirSync(outDocImagesDir, { recursive: true });
  for (const relImg of EXTRA_PNG_ASSETS) {
    const srcImg = join(rootDir, relImg);
    if (existsSync(srcImg)) {
      copyFileSync(srcImg, join(outDocImagesDir, basename(relImg)));
    }
  }

  // Build self-hosted CSS + WOFF2 fonts and zero-dependency client scripts.
  buildPortalCss(rootDir, outAssetsDir);
  buildPortalScript(outAssetsDir);
  buildApiExplorerScript(outAssetsDir);

  // Copy embedded offline Brand Guide, Design Guide, Design Tokens JSON, and OpenAPI 3.1.0 spec.
  const handbookAnchors = new Map();
  for (const file of requiredBrandOutputs) {
    const srcFile = join(distDir, file);
    copyFileSync(srcFile, join(outDir, file));
    if (file.endsWith('.html')) {
      handbookAnchors.set(file, extractHandbookAnchorMap(readFileSync(srcFile, 'utf8')));
    }
  }
  writeFileSync(join(outDir, 'openapi.json'), openApiRaw, 'utf8');

  const linkMap = buildLinkMap();
  const writtenPages = [
    'index.html',
    'api-explorer.html',
    'openapi.json',
    'search-index.json',
    ...requiredBrandOutputs,
  ];

  // Write landing page and interactive API & MCP explorer.
  writeFileSync(join(outDir, 'index.html'), renderIndexPage(apiStats), 'utf8');
  writeFileSync(join(outDir, 'api-explorer.html'), renderApiExplorerPage(apiStats), 'utf8');

  // Render every configured Markdown guide and collect heading trees for search indexing.
  const renderedGuides = [];
  for (const guide of PORTAL_GUIDES) {
    const srcPath = join(rootDir, guide.source);
    if (!existsSync(srcPath)) {
      throw new Error(`Missing guide source file: ${guide.source}`);
    }
    const md = readFileSync(srcPath, 'utf8');
    const { htmlWithIds, pageHtml } = renderGuidePage(guide, md, linkMap, handbookAnchors);
    const dest = join(outDir, guide.output);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, pageHtml, 'utf8');
    writtenPages.push(guide.output);
    renderedGuides.push({ guide, htmlWithIds });
  }

  // Write static client-side search index (guides, section headings, OpenAPI endpoints, MCP tools).
  const searchIndex = buildSearchIndex(renderedGuides, openApiDoc);
  writeFileSync(join(outDir, 'search-index.json'), `${JSON.stringify(searchIndex)}\n`, 'utf8');

  // Ensure GitHub Pages serves static HTML/JSON without Jekyll filtering.
  writeFileSync(join(outDir, '.nojekyll'), '', 'utf8');

  return {
    outDir,
    pages: writtenPages,
    searchIndexEntries: searchIndex.count,
    openApiEndpoints: apiStats.endpoints,
  };
}

if (isCommand(import.meta)) {
  const result = buildPagesSite();
  console.log(
    `Built Panoptes documentation portal in ${result.outDir} (${result.pages.length} pages/artifacts, ${result.openApiEndpoints} API endpoints, ${result.searchIndexEntries} search entries).`
  );
}
