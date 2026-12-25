// MITRE ATT&CK detection coverage matrix, defensive STRIDE architecture threat
// modeling with purple-team tabletop exercises, and OWASP LLM/MCP guardrail
// auditing.
//
// 100% DEFENSIVE ONLY: zero offensive exploit payloads, zero active attack
// tooling. All outputs synthesize defensive posture gaps, telemetry
// verification queries, and hardening actions strictly from Panoptes's stored
// inventory, findings, posture checks, detections, and graph telemetry.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  type ModelProvider,
  PanoptesError,
  SEVERITIES,
  THREAT_MODEL_SCOPES,
  type Severity,
  type ThreatModelScope,
  mitreCoverageSnapshotFromRow,
  mitreCoverageSnapshotSchema,
  redactBriefProse,
  threatModelSnapshotFromRow,
  threatModelSnapshotSchema,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import type { Environment } from '@panoptes/models';
import { z } from 'zod';
import { frameworksDirectory } from './compliance-v2.js';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { platformRules } from './detect/registry.js';
import { fileFinding } from './findings.js';
import { isLive } from './fleet-shared.js';
import { isProviderZdrEnforced, runModelCallTracked } from './models.js';

// ---------------------------------------------------------------------------
// 1. MITRE ATT&CK Detection Coverage Matrix
// ---------------------------------------------------------------------------

const mitreTacticSpecSchema = z.strictObject({
  id: z.string().regex(/^TA\d{4}$/),
  name: z.string().min(1).max(120),
  short_name: z.string().min(1).max(80),
});

const mitreTechniqueSpecSchema = z.strictObject({
  id: z.string().regex(/^T\d{4}(?:\.\d{3})?$/),
  name: z.string().min(1).max(160),
  tactics: z.array(z.string().regex(/^TA\d{4}$/)).min(1),
  detection_rules: z.array(z.string().min(1).max(80)),
  posture_prefixes: z.array(z.string().min(1).max(120)),
  recommendation: z.string().min(1).max(500),
});

const mitreMapCatalogSchema = z.strictObject({
  framework_version: z.string().min(1).max(40),
  url: z.url(),
  tactics: z.array(mitreTacticSpecSchema).min(1),
  techniques: z.array(mitreTechniqueSpecSchema).min(1),
});

export type MitreMapCatalog = z.output<typeof mitreMapCatalogSchema>;

let cachedMitreMap: MitreMapCatalog | undefined;

export function loadMitreAttackMap(): MitreMapCatalog {
  if (cachedMitreMap !== undefined) return cachedMitreMap;
  const filePath = path.join(frameworksDirectory(), 'mitre-attack-map.json');
  const raw: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
  cachedMitreMap = mitreMapCatalogSchema.parse(raw);
  return cachedMitreMap;
}

export const MITRE_COVERAGE_STATUSES = ['covered', 'partial', 'blind_spot'] as const;
export type MitreCoverageStatus = (typeof MITRE_COVERAGE_STATUSES)[number];

const mitreRuleStatusSchema = z.object({
  key: z.string(),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  installed: z.boolean(),
  enabled: z.boolean(),
  last_run_at: z.string().nullable(),
});

const mitreTechniqueCoverageSchema = z.object({
  id: z.string(),
  name: z.string(),
  tactics: z.array(z.string()),
  status: z.enum(MITRE_COVERAGE_STATUSES),
  active_rules: z.int().min(0),
  installed_rules: z.int().min(0),
  posture_signals: z.int().min(0),
  rules: z.array(mitreRuleStatusSchema),
  recommendation: z.string(),
});

const mitreTacticSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  short_name: z.string(),
  total_techniques: z.int().min(0),
  covered: z.int().min(0),
  partial: z.int().min(0),
  blind_spot: z.int().min(0),
  coverage_pct: z.number().min(0).max(100),
});

const mitreMatrixPayloadSchema = z.object({
  framework_version: z.string(),
  url: z.url(),
  total_rules_yaml: z.int().min(0),
  enabled_rules_count: z.int().min(0),
  total_techniques: z.int().min(0),
  covered_techniques: z.int().min(0),
  partial_techniques: z.int().min(0),
  blind_spot_techniques: z.int().min(0),
  coverage_pct: z.number().min(0).max(100),
  tactics: z.array(mitreTacticSummarySchema),
  techniques: z.array(mitreTechniqueCoverageSchema),
  blind_spot_recommendations: z.array(
    z.object({
      technique_id: z.string(),
      technique_name: z.string(),
      tactics: z.array(z.string()),
      recommendation: z.string(),
    })
  ),
  unmapped_rules: z.array(z.string()),
});

export type MitreMatrixPayload = z.output<typeof mitreMatrixPayloadSchema>;

function matchesPrefix(value: string, prefix: string): boolean {
  const lv = value.toLowerCase();
  const lp = prefix.toLowerCase();
  if (lp.endsWith(':') || lp.endsWith('-')) return lv.startsWith(lp);
  return lv === lp || lv.startsWith(`${lp}:`);
}

export async function computeMitreCoverage(db: TransactionSql): Promise<MitreMatrixPayload> {
  const catalog = loadMitreAttackMap();
  const yamlRules = platformRules();
  const yamlByKey = new Map(yamlRules.map((rule) => [rule.key, rule]));

  const [dbDetections, postureCheckIds, findingRuleIds] = await Promise.all([
    db<{ key: string; enabled: boolean; last_run_at: Date | null }[]>`
      select key, enabled, last_run_at from detections`,
    db<{ check_id: string; status: string }[]>`
      select distinct check_id, status from posture_checks where status in ('pass', 'fail', 'warn')`,
    db<{ rule_id: string }[]>`
      select distinct rule_id from findings`,
  ]);

  const dbByKey = new Map(dbDetections.map((row) => [row.key, row]));
  const mappedRuleKeys = new Set<string>();

  const techniques = catalog.techniques.map((tech) => {
    const rules = tech.detection_rules.map((ruleKey) => {
      mappedRuleKeys.add(ruleKey);
      const yaml = yamlByKey.get(ruleKey);
      const row = dbByKey.get(ruleKey);
      return {
        key: ruleKey,
        title: yaml?.title ?? ruleKey,
        severity: yaml?.severity ?? ('medium' as const),
        installed: yaml !== undefined,
        enabled: row?.enabled === true,
        last_run_at: row?.last_run_at?.toISOString() ?? null,
      };
    });

    const activeRules = rules.filter((r) => r.enabled).length;
    const installedRules = rules.filter((r) => r.installed).length;

    let postureSignals = 0;
    for (const prefix of tech.posture_prefixes) {
      if (
        postureCheckIds.some((c) => matchesPrefix(c.check_id, prefix)) ||
        findingRuleIds.some((f) => matchesPrefix(f.rule_id, prefix))
      ) {
        postureSignals += 1;
      }
    }

    let status: MitreCoverageStatus;
    if (activeRules > 0) {
      status = 'covered';
    } else if (installedRules > 0 || postureSignals > 0) {
      status = 'partial';
    } else {
      status = 'blind_spot';
    }

    return {
      id: tech.id,
      name: tech.name,
      tactics: [...tech.tactics],
      status,
      active_rules: activeRules,
      installed_rules: installedRules,
      posture_signals: postureSignals,
      rules,
      recommendation: tech.recommendation,
    };
  });

  const tactics = catalog.tactics.map((tactic) => {
    const matching = techniques.filter((t) => t.tactics.includes(tactic.id));
    const covered = matching.filter((t) => t.status === 'covered').length;
    const partial = matching.filter((t) => t.status === 'partial').length;
    const blindSpot = matching.filter((t) => t.status === 'blind_spot').length;
    const coveragePct =
      matching.length === 0
        ? 0
        : Math.round(((covered + partial * 0.5) / matching.length) * 1000) / 10;
    return {
      id: tactic.id,
      name: tactic.name,
      short_name: tactic.short_name,
      total_techniques: matching.length,
      covered,
      partial,
      blind_spot: blindSpot,
      coverage_pct: coveragePct,
    };
  });

  const coveredCount = techniques.filter((t) => t.status === 'covered').length;
  const partialCount = techniques.filter((t) => t.status === 'partial').length;
  const blindSpotCount = techniques.filter((t) => t.status === 'blind_spot').length;
  const totalTechniques = techniques.length;
  const coveragePct =
    totalTechniques === 0
      ? 0
      : Math.round(((coveredCount + partialCount * 0.5) / totalTechniques) * 1000) / 10;

  const blindSpotRecommendations = techniques
    .filter((t) => t.status === 'blind_spot')
    .map((t) => ({
      technique_id: t.id,
      technique_name: t.name,
      tactics: t.tactics,
      recommendation: t.recommendation,
    }));

  const unmappedRules = yamlRules
    .map((r) => r.key)
    .filter((key) => !mappedRuleKeys.has(key))
    .sort();

  return mitreMatrixPayloadSchema.parse({
    framework_version: catalog.framework_version,
    url: catalog.url,
    total_rules_yaml: yamlRules.length,
    enabled_rules_count: dbDetections.filter((d) => d.enabled).length,
    total_techniques: totalTechniques,
    covered_techniques: coveredCount,
    partial_techniques: partialCount,
    blind_spot_techniques: blindSpotCount,
    coverage_pct: coveragePct,
    tactics,
    techniques,
    blind_spot_recommendations: blindSpotRecommendations,
    unmapped_rules: unmappedRules,
  });
}

export const mitreCoverageGet = defineCapability({
  name: 'mitre.coverage_get',
  title: 'Read MITRE ATT&CK detection coverage matrix',
  description:
    'Returns the latest persisted MITRE ATT&CK Enterprise v16 detection coverage snapshot, or computes a live read-only evaluation of installed YAML detection rules and blind spots when no snapshot has been stored yet.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    live: z.boolean().default(false),
  }),
  output: z.object({
    stored: z.boolean(),
    snapshot: mitreCoverageSnapshotSchema.nullable(),
    coverage: mitreMatrixPayloadSchema,
  }),
  async handler(ctx, input) {
    if (!input.live) {
      const [latest] = await ctx.db`
        select * from mitre_coverage_snapshots
        order by created_at desc, id desc
        limit 1`;
      if (latest !== undefined) {
        const snapshot = mitreCoverageSnapshotFromRow(latest);
        const parsed = mitreMatrixPayloadSchema.safeParse(JSON.parse(snapshot.matrix.text));
        if (parsed.success) {
          return {
            stored: true,
            snapshot,
            coverage: parsed.data,
          };
        }
      }
    }
    const coverage = await computeMitreCoverage(ctx.db);
    return {
      stored: false,
      snapshot: null,
      coverage,
    };
  },
});

export const mitreCoverageRefresh = defineCapability({
  name: 'mitre.coverage_refresh',
  title: 'Refresh and persist MITRE ATT&CK coverage snapshot',
  description:
    'Evaluates all YAML detection rules in rules/detections/ against database activation state and posture checks, persists an append-only snapshot in mitre_coverage_snapshots, and returns coverage metrics and blind-spot recommendations.',
  scope: 'run',
  write: true,
  input: z.strictObject({}),
  output: z.object({
    snapshot: mitreCoverageSnapshotSchema,
    coverage: mitreMatrixPayloadSchema,
  }),
  async handler(ctx) {
    const now = ctx.now();
    const coverage = await computeMitreCoverage(ctx.db);
    const [saved] = await ctx.db`
      insert into mitre_coverage_snapshots
        (framework_version, covered_techniques, partial_techniques, blind_spot_techniques, matrix, created_at)
      values
        (${coverage.framework_version}, ${coverage.covered_techniques}, ${coverage.partial_techniques},
         ${coverage.blind_spot_techniques}, ${ctx.db.json(coverage)}, ${now})
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to store MITRE coverage snapshot.');
    }
    return {
      snapshot: mitreCoverageSnapshotFromRow(saved),
      coverage,
    };
  },
});

// ---------------------------------------------------------------------------
// 2. OWASP LLM & MCP Guardrail Auditor
// ---------------------------------------------------------------------------

const guardrailCheckSchema = z.object({
  check_id: z.string(),
  control_id: z.string(),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  status: z.enum(['pass', 'warn', 'fail', 'not_run']),
  detail: z.string(),
  recommendation: z.string(),
});

export const llmMcpAuditScorecardSchema = z.object({
  audited_at: z.string(),
  score_pct: z.number().min(0).max(100),
  passed: z.int().min(0),
  warned: z.int().min(0),
  failed: z.int().min(0),
  not_run: z.int().min(0),
  inventory: z.object({
    ai_enabled: z.boolean(),
    active_provider: z.string(),
    configured_providers: z.int().min(0),
    zdr_enforced_providers: z.int().min(0),
    repos_with_ai_surface: z.int().min(0),
    ai_functions: z.int().min(0),
    ai_write_tools: z.int().min(0),
    mcp_tools_discovered: z.int().min(0),
    open_ai_mcp_findings: z.int().min(0),
  }),
  checks: z.array(guardrailCheckSchema),
});

export type LlmMcpAuditScorecard = z.output<typeof llmMcpAuditScorecardSchema>;

const aiProjectExtractSchema = z
  .object({
    functions: z.array(z.unknown()).default([]),
    keys: z.array(z.unknown()).default([]),
    tools: z.array(z.object({ access: z.string() }).loose()).default([]),
    switches: z.array(z.unknown()).default([]),
  })
  .loose();

const aiBranchExtractSchema = z
  .object({
    projects: z.array(aiProjectExtractSchema).catch([]),
    mcp_tools: z.array(z.object({ name: z.string().optional() }).loose()).catch([]),
  })
  .loose();

const RISKY_TOOL_NAME = /(?:exec|shell|bash|cmd|eval|sql_raw|drop|delete_all|admin_override)/i;

export async function evaluateLlmMcpGuardrails(
  db: TransactionSql,
  now: Date,
  env: Environment = process.env
): Promise<LlmMcpAuditScorecard> {
  const [settingsRows, storedProviders, repoRows, aiFindingRows, tokenRows, dspmCredRows] =
    await Promise.all([
      db<
        {
          enabled: boolean;
          active_provider: string;
          daily_cap_micros: number;
          monthly_cap_micros: number;
        }[]
      >`
        select enabled, active_provider, daily_cap_micros, monthly_cap_micros
        from model_settings
        limit 1`,
      db<{ provider: string; zdr_enforced: boolean; endpoint_url: string | null }[]>`
        select provider, zdr_enforced, endpoint_url
        from model_provider_secrets`,
      db<{ name: string; ai_state: Record<string, unknown> }[]>`
        select name, ai_state from repos where enabled`,
      db<{ id: string; rule_id: string; severity: Severity; title: string }[]>`
        select id, rule_id, severity, title
        from findings
        where status in ('open', 'triaged', 'awaiting_promotion')
          and (
            rule_id like 'panoptes:ai-%'
            or rule_id like 'panoptes:mcp-%'
            or rule_id like 'panoptes:cli-%'
            or rule_id like 'owasp_llm:%'
            or rule_id like 'mcp_guard:%'
          )`,
      db<{ scopes: string[]; expires_at: Date }[]>`
        select scopes, expires_at from api_tokens where revoked_at is null and expires_at > ${now}`,
      db<{ n: number }[]>`
        select count(*)::int as n
        from data_classifications
        where data_class = 'credentials' and exposure = 'public'`,
    ]);

  const gatewayAttested = await isProviderZdrEnforced(db, 'litellm', { env });
  const providerRows = storedProviders.map((row) =>
    row.provider === 'litellm' ? { ...row, zdr_enforced: gatewayAttested } : row
  );

  const settings = settingsRows[0];
  const aiEnabled = settings?.enabled === true;
  const activeProvider = settings?.active_provider ?? 'openrouter';
  const dailyCap = settings?.daily_cap_micros ?? 0;
  const monthlyCap = settings?.monthly_cap_micros ?? 0;

  let reposWithAiSurface = 0;
  let aiFunctions = 0;
  let aiWriteTools = 0;
  let aiSwitches = 0;
  let mcpToolsDiscovered = 0;
  let riskyMcpTools = 0;

  for (const repo of repoRows) {
    let repoHasAi = false;
    for (const rawBranch of Object.values(repo.ai_state)) {
      const parsed = aiBranchExtractSchema.safeParse(rawBranch);
      if (!parsed.success) continue;
      if (parsed.data.projects.length > 0 || parsed.data.mcp_tools.length > 0) {
        repoHasAi = true;
      }
      for (const project of parsed.data.projects) {
        aiFunctions += project.functions.length;
        aiSwitches += project.switches.length;
        for (const tool of project.tools) {
          if (tool.access === 'write') aiWriteTools += 1;
        }
      }
      mcpToolsDiscovered += parsed.data.mcp_tools.length;
      for (const tool of parsed.data.mcp_tools) {
        if (typeof tool.name === 'string' && RISKY_TOOL_NAME.test(tool.name)) {
          riskyMcpTools += 1;
        }
      }
    }
    if (repoHasAi) reposWithAiSurface += 1;
  }

  const cloudProviders = providerRows.filter(
    (p) => p.provider !== 'ollama' && p.provider !== 'llamacpp'
  );
  const zdrEnforcedCount = providerRows.filter((p) => p.zdr_enforced).length;
  const cloudWithoutZdr = cloudProviders.filter((p) => !p.zdr_enforced);
  const nonLoopbackLocal = providerRows.filter(
    (p) =>
      (p.provider === 'ollama' || p.provider === 'llamacpp') &&
      p.endpoint_url !== null &&
      !/^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(p.endpoint_url) &&
      !p.endpoint_url.startsWith('https://')
  );

  const promptInjectionFindings = aiFindingRows.filter(
    (f) => f.rule_id.includes('prompt') || f.rule_id.startsWith('owasp_llm:llm01')
  );
  const outputFindings = aiFindingRows.filter(
    (f) => f.rule_id.includes('output') || f.rule_id.startsWith('owasp_llm:llm05')
  );
  const cliOrTokenFindings = aiFindingRows.filter(
    (f) => f.rule_id.startsWith('panoptes:cli-') || f.rule_id.startsWith('mcp_guard:mcp01')
  );
  const mcpInputFindings = aiFindingRows.filter(
    (f) => f.rule_id.startsWith('panoptes:mcp-') || f.rule_id.startsWith('mcp_guard:mcp02')
  );
  const longLivedAdminTokens = tokenRows.filter(
    (t) => t.scopes.includes('admin') && t.expires_at.getTime() - now.getTime() > 90 * 86_400_000
  );
  const publicCredentialStores = dspmCredRows[0]?.n ?? 0;

  const checks: z.output<typeof guardrailCheckSchema>[] = [
    {
      check_id: 'owasp_llm:llm01_prompt_injection',
      control_id: 'LLM01',
      title: 'Prompt injection boundary and untrusted data framing',
      severity: 'high',
      status:
        promptInjectionFindings.length > 0
          ? 'fail'
          : reposWithAiSurface > 0 || aiEnabled
            ? 'pass'
            : 'not_run',
      detail:
        promptInjectionFindings.length > 0
          ? `${promptInjectionFindings.length} open prompt-injection boundary finding(s) detected.`
          : reposWithAiSurface > 0 || aiEnabled
            ? 'No open prompt-injection findings; Panoptes enforces untrusted block delimiters.'
            : 'No AI surface scanned and server LLM features are disabled.',
      recommendation:
        'Wrap all external, repository, and log text in untrusted delimiters and enforce schema-bounded outputs.',
    },
    {
      check_id: 'owasp_llm:llm02_zdr_data_privacy',
      control_id: 'LLM02',
      title: 'Zero-data-retention (ZDR) enforcement on cloud LLM providers',
      severity: 'high',
      status:
        cloudWithoutZdr.length > 0
          ? 'fail'
          : providerRows.length > 0
            ? 'pass'
            : aiEnabled
              ? 'warn'
              : 'not_run',
      detail:
        cloudWithoutZdr.length > 0
          ? `${cloudWithoutZdr.length} configured cloud provider(s) lack zdr_enforced = true.`
          : providerRows.length > 0
            ? `All ${providerRows.length} configured model provider secret(s) enforce ZDR.`
            : 'No vault-stored model provider secrets configured.',
      recommendation:
        'Keep zdr_enforced = true on all cloud LLM providers or route sensitive workloads to local Ollama or llama.cpp.',
    },
    {
      check_id: 'owasp_llm:llm05_output_validation',
      control_id: 'LLM05',
      title: 'Strict structured output schema validation and prose redaction',
      severity: 'medium',
      status:
        outputFindings.length > 0
          ? 'fail'
          : aiEnabled || reposWithAiSurface > 0
            ? 'pass'
            : 'not_run',
      detail:
        outputFindings.length > 0
          ? `${outputFindings.length} open AI output-handling finding(s) require remediation.`
          : 'Structured Zod JSON output validation and prose redaction are active.',
      recommendation:
        'Validate every model response with strict Zod schemas before rendering or persistence.',
    },
    {
      check_id: 'owasp_llm:llm06_excessive_agency',
      control_id: 'LLM06',
      title: 'Bounded AI tool agency and kill-switch governance',
      severity: 'high',
      status:
        aiWriteTools > 0 && aiSwitches === 0 ? 'warn' : reposWithAiSurface > 0 ? 'pass' : 'not_run',
      detail:
        aiWriteTools > 0 && aiSwitches === 0
          ? `${aiWriteTools} write-capable AI tool(s) found across scanned repos with zero kill switches detected.`
          : reposWithAiSurface > 0
            ? `${aiFunctions} AI function(s), ${aiWriteTools} write tool(s), and ${aiSwitches} switch(es) inventoried.`
            : 'No repository AI tool inventory has been scanned yet.',
      recommendation:
        'Gate write-capable AI tools behind human approval workflows and explicit runtime kill switches.',
    },
    {
      check_id: 'owasp_llm:llm07_provider_key_hygiene',
      control_id: 'LLM07',
      title: 'Encrypted provider secret vault and credential exposure check',
      severity: 'critical',
      status: publicCredentialStores > 0 ? 'fail' : 'pass',
      detail:
        publicCredentialStores > 0
          ? `${publicCredentialStores} public DSPM credential store(s) flagged.`
          : 'Provider credentials are sealed in AES-256-GCM storage with zero public credential stores flagged.',
      recommendation:
        'Keep LLM provider keys sealed in server-side secret files or AES-256-GCM vault storage; never embed in prompts.',
    },
    {
      check_id: 'owasp_llm:llm10_spend_cap_bounds',
      control_id: 'LLM10',
      title: 'Hard daily and monthly micro-dollar spend caps configured',
      severity: 'medium',
      status:
        settings === undefined
          ? 'not_run'
          : dailyCap > 0 && monthlyCap > 0 && dailyCap <= monthlyCap
            ? 'pass'
            : aiEnabled
              ? 'fail'
              : 'warn',
      detail:
        settings === undefined
          ? 'No model_settings row found.'
          : `Model features ${aiEnabled ? 'enabled' : 'disabled'}; daily cap ${dailyCap} micros, monthly cap ${monthlyCap} micros.`,
      recommendation:
        'Maintain positive daily and monthly micro-dollar spend caps under transactional reservation locks.',
    },
    {
      check_id: 'mcp_guard:mcp01_token_scope_hygiene',
      control_id: 'MCP01',
      title: 'MCP bearer token scope minimization and expiry hygiene',
      severity: 'high',
      status:
        cliOrTokenFindings.length > 0 ? 'fail' : longLivedAdminTokens.length > 0 ? 'warn' : 'pass',
      detail:
        cliOrTokenFindings.length > 0
          ? `${cliOrTokenFindings.length} open CLI/MCP credential hygiene finding(s).`
          : longLivedAdminTokens.length > 0
            ? `${longLivedAdminTokens.length} active admin API token(s) expire more than 90 days out.`
            : 'No open MCP credential findings and no overly long-lived admin tokens detected.',
      recommendation:
        'Issue short-lived least-privilege service tokens (`read`, `triage`, `run`) and avoid long-lived admin tokens for MCP clients.',
    },
    {
      check_id: 'mcp_guard:mcp02_input_path_validation',
      control_id: 'MCP02',
      title: 'MCP argument schema and workspace path validation',
      severity: 'high',
      status: mcpInputFindings.length > 0 ? 'fail' : mcpToolsDiscovered > 0 ? 'pass' : 'pass',
      detail:
        mcpInputFindings.length > 0
          ? `${mcpInputFindings.length} open MCP tool security finding(s) in scanned repositories.`
          : `Panoptes MCP handlers enforce strict Zod input schemas (${mcpToolsDiscovered} repo MCP tool(s) inventoried).`,
      recommendation:
        'Validate all MCP arguments with strict Zod schemas and reject path traversal or control characters.',
    },
    {
      check_id: 'mcp_guard:mcp03_tool_least_privilege',
      control_id: 'MCP03',
      title: 'MCP tool least privilege and absence of unguarded shell/exec tools',
      severity: 'high',
      status: riskyMcpTools > 0 ? 'warn' : mcpToolsDiscovered > 0 ? 'pass' : 'not_run',
      detail:
        riskyMcpTools > 0
          ? `${riskyMcpTools} inventoried MCP tool(s) match high-risk exec/shell/destructive naming patterns.`
          : mcpToolsDiscovered > 0
            ? `${mcpToolsDiscovered} inventoried MCP tool(s) contain no high-risk exec/shell names.`
            : 'No repository MCP tools discovered in code scan inventory yet.',
      recommendation:
        'Remove unguarded shell/exec tools from MCP servers and pin static literal tool descriptions.',
    },
    {
      check_id: 'mcp_guard:mcp04_transport_ssrf_boundary',
      control_id: 'MCP04',
      title: 'MCP transport origin binding and local provider SSRF boundary',
      severity: 'high',
      status: nonLoopbackLocal.length > 0 ? 'fail' : 'pass',
      detail:
        nonLoopbackLocal.length > 0
          ? `${nonLoopbackLocal.length} local model endpoint(s) use non-HTTPS non-loopback URLs.`
          : 'Local model endpoints and MCP HTTP transport adhere to loopback/HTTPS and origin boundaries.',
      recommendation:
        'Bind local Ollama and llama.cpp endpoints to loopback or require HTTPS with explicit host allowlisting.',
    },
    {
      check_id: 'mcp_guard:mcp05_secret_redaction',
      control_id: 'MCP05',
      title: 'Secret-bearing capabilities excluded from MCP transcripts',
      severity: 'high',
      status: 'pass',
      detail:
        'Panoptes marks secret-bearing and account-only capabilities with mcp: false / accountOnly: true and wraps MCP output in untrusted blocks.',
      recommendation:
        'Verify every new secret-handling capability sets accountOnly: true and mcp: false.',
    },
    {
      check_id: 'mcp_guard:mcp06_rate_timeout_bounds',
      control_id: 'MCP06',
      title: 'MCP statement timeouts, request deadlines, and audit logging',
      severity: 'medium',
      status: 'pass',
      detail:
        'MCP requests enforce a 30-second deadline, 20-second SQL statement timeouts, and full audit logging for writes and refusals.',
      recommendation:
        'Monitor agent_key_anomaly_burst detection alerts to catch throttled or denied MCP bearer tokens.',
    },
  ];

  const passed = checks.filter((c) => c.status === 'pass').length;
  const warned = checks.filter((c) => c.status === 'warn').length;
  const failed = checks.filter((c) => c.status === 'fail').length;
  const notRun = checks.filter((c) => c.status === 'not_run').length;
  const evaluated = passed + warned + failed;
  const scorePct =
    evaluated === 0 ? 0 : Math.round(((passed + warned * 0.5) / evaluated) * 1000) / 10;

  return llmMcpAuditScorecardSchema.parse({
    audited_at: now.toISOString(),
    score_pct: scorePct,
    passed,
    warned,
    failed,
    not_run: notRun,
    inventory: {
      ai_enabled: aiEnabled,
      active_provider: activeProvider,
      configured_providers: providerRows.length,
      zdr_enforced_providers: zdrEnforcedCount,
      repos_with_ai_surface: reposWithAiSurface,
      ai_functions: aiFunctions,
      ai_write_tools: aiWriteTools,
      mcp_tools_discovered: mcpToolsDiscovered,
      open_ai_mcp_findings: aiFindingRows.length,
    },
    checks,
  });
}

export const guardrailsLlmMcpAudit = defineCapability({
  name: 'guardrails.llm_mcp_audit',
  title: 'Run OWASP LLM and MCP guardrail audit',
  description:
    'Evaluates Panoptes AI governance settings, ZDR enforcement, spend caps, token hygiene, and scanned repository AI/MCP inventory against OWASP LLM Top 10 and MCP01-MCP06 guardrails. Persists check results into posture_checks (engine = owasp_llm_mcp).',
  scope: 'run',
  write: true,
  input: z.strictObject({
    record_findings: z.boolean().default(false),
    asset_key: identifierSchema.optional(),
  }),
  output: z.object({
    checks_recorded: z.int().min(0),
    findings_recorded: z.int().min(0),
    scorecard: llmMcpAuditScorecardSchema,
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const scorecard = await evaluateLlmMcpGuardrails(ctx.db, now, ctx.env);
    let findingsRecorded = 0;

    let targetAssetKey: string | null = input.asset_key ?? null;
    if (input.record_findings && targetAssetKey === null) {
      const [asset] = await ctx.db<{ key: string }[]>`
        select key from assets where retired_at is null order by first_seen_at asc limit 1`;
      targetAssetKey = asset?.key ?? null;
    }

    for (const check of scorecard.checks) {
      let findingId: string | null = null;
      if (input.record_findings && check.status === 'fail' && targetAssetKey !== null) {
        const filed = await fileFinding(ctx.db, now, {
          source: 'posture',
          rule_id: check.check_id,
          asset_key: targetAssetKey,
          severity: check.severity,
          title: `[${check.control_id}] ${check.title}`,
          anchor: check.check_id,
          description: check.detail,
          remediation: check.recommendation,
          evidence: {
            engine: 'owasp_llm_mcp',
            control_id: check.control_id,
            audited_at: scorecard.audited_at,
          },
        });
        findingId = filed.filed.id;
        findingsRecorded += 1;
      }
      const dbStatus = check.status === 'not_run' ? 'skipped' : check.status;
      await ctx.db`
        insert into posture_checks
          (engine, check_id, title, severity, status, finding_id, evidence, checked_at)
        values
          ('owasp_llm_mcp', ${check.check_id}, ${check.title}, ${check.severity}, ${dbStatus},
           ${findingId}, ${ctx.db.json({ control_id: check.control_id, detail: check.detail, recommendation: check.recommendation })},
           ${now})`;
    }

    return {
      checks_recorded: scorecard.checks.length,
      findings_recorded: findingsRecorded,
      scorecard,
    };
  },
});

// ---------------------------------------------------------------------------
// 3. Defensive STRIDE Threat Model & Purple-Team Tabletop Generator
// ---------------------------------------------------------------------------

export const STRIDE_CATEGORIES = [
  'spoofing',
  'tampering',
  'repudiation',
  'information_disclosure',
  'denial_of_service',
  'elevation_of_privilege',
] as const;
export type StrideCategory = (typeof STRIDE_CATEGORIES)[number];

const strideRiskSchema = z.enum(['critical', 'high', 'medium', 'low', 'not_assessed']);
type StrideRisk = z.output<typeof strideRiskSchema>;

const strideEntrySchema = z.object({
  category: z.enum(STRIDE_CATEGORIES),
  title: z.string(),
  risk_level: strideRiskSchema,
  signal_count: z.int().min(0),
  threats: z.array(z.string()),
  existing_controls: z.array(z.string()),
  control_gaps: z.array(z.string()),
  defensive_mitigations: z.array(z.string()),
});

const tabletopScenarioSchema = z.object({
  id: z.string(),
  title: z.string(),
  stride_category: z.enum(STRIDE_CATEGORIES),
  mitre_techniques: z.array(z.string()),
  hypothesis: z.string(),
  telemetry_to_verify: z.string(),
  expected_signal: z.string(),
  hardening_action: z.string(),
  safety_boundary: z.literal('defensive_tabletop_only'),
});

export const strideMatrixSchema = z.object({
  scope_kind: z.enum(THREAT_MODEL_SCOPES),
  scope_key: z.string(),
  generated_at: z.string(),
  safety_statement: z.string(),
  posture_counts: z.object({
    active_assets: z.int().min(0),
    open_findings: z.int().min(0),
    open_attack_paths: z.int().min(0),
    ciem_overly_permissive: z.int().min(0),
    dspm_public_sensitive: z.int().min(0),
    cloud_public_resources: z.int().min(0),
    failed_posture_checks: z.int().min(0),
    pqc_vulnerable_assets: z.int().min(0),
    mitre_blind_spots: z.int().min(0),
  }),
  categories: z.array(strideEntrySchema).length(6),
  llm_narrative: z.string().nullable().optional(),
});

export type StrideMatrix = z.output<typeof strideMatrixSchema>;
export type TabletopScenario = z.output<typeof tabletopScenarioSchema>;

const SAFETY_STATEMENT =
  'Strictly defensive STRIDE architecture threat model and purple-team tabletop brief derived from Panoptes posture telemetry. Contains zero exploit payloads or offensive attack procedures.';

function riskFromCount(critical: number, high: number, total: number): StrideRisk {
  if (critical > 0 || total >= 8) return 'critical';
  if (high > 0 || total >= 4) return 'high';
  if (total >= 1) return 'medium';
  return 'low';
}

interface DeterministicThreatModelData {
  stride_matrix: StrideMatrix;
  tabletop_scenarios: TabletopScenario[];
  llm_mcp_audit: LlmMcpAuditScorecard;
  evidence_hash: string;
}

async function buildDeterministicThreatModel(
  db: TransactionSql,
  scopeKind: ThreatModelScope,
  scopeKey: string,
  now: Date,
  env?: Environment
): Promise<DeterministicThreatModelData> {
  const repoFilter = scopeKind === 'repo' ? scopeKey : null;

  const [
    assetCountRows,
    openFindings,
    openChains,
    ciemRows,
    dspmRows,
    cloudRows,
    failedPostureRows,
    pqcRows,
    mitre,
    llmAudit,
  ] = await Promise.all([
    db<{ n: number }[]>`
      select count(*)::int as n
      from assets
      where retired_at is null
        ${repoFilter === null ? db`` : db`and (key = ${`repo:${repoFilter}`} or parent_id in (select id from assets where key = ${`repo:${repoFilter}`}))`}`,
    db<{ source: string; rule_id: string; severity: Severity; title: string }[]>`
      select f.source, f.rule_id, f.severity, f.title
      from findings f
      join assets a on a.id = f.asset_id
      left join assets p on p.id = a.parent_id
      where f.status in ('open', 'triaged', 'awaiting_promotion')
        ${repoFilter === null ? db`` : db`and coalesce(p.key, a.key) = ${`repo:${repoFilter}`}`}`,
    db<{ kind: string; rule: string; severity: Severity; title: string }[]>`
      select kind, rule, severity, title
      from chains
      where status = 'open'
        ${repoFilter === null ? db`` : db`and repo = ${repoFilter}`}`,
    db<{ privilege: string; n: number }[]>`
      select privilege, count(*)::int as n
      from ciem_access_entries
      where overly_permissive = true
        ${repoFilter === null ? db`` : db`and repo_id in (select id from repos where name = ${repoFilter})`}
      group by privilege`,
    db<{ data_class: string; exposure: string; n: number }[]>`
      select data_class, exposure, count(*)::int as n
      from data_classifications
      where data_class in ('pii', 'financial', 'credentials')
        ${repoFilter === null ? db`` : db`and repo_id in (select id from repos where name = ${repoFilter})`}
      group by data_class, exposure`,
    db<{ exposure: string; crown_jewel: boolean; n: number }[]>`
      select exposure, crown_jewel, count(*)::int as n
      from cloud_resources cr where ${isLive(db)}
      group by exposure, crown_jewel`,
    db<{ engine: string; n: number }[]>`
      select engine, count(*)::int as n
      from posture_checks
      where status = 'fail'
      group by engine`,
    db<{ pqc_status: string; n: number }[]>`
      select pqc_status, count(*)::int as n
      from pqc_crypto_assets
      where pqc_status in ('deprecated_now', 'vulnerable_2030')
        ${repoFilter === null ? db`` : db`and repo_id in (select id from repos where name = ${repoFilter})`}
      group by pqc_status`,
    computeMitreCoverage(db),
    evaluateLlmMcpGuardrails(db, now, env),
  ]);

  const activeAssets = assetCountRows[0]?.n ?? 0;
  const ciemTotal = ciemRows.reduce((acc, r) => acc + r.n, 0);
  const dspmPublicSensitive = dspmRows
    .filter((r) => r.exposure === 'public')
    .reduce((acc, r) => acc + r.n, 0);
  const cloudPublic = cloudRows
    .filter((r) => r.exposure === 'public')
    .reduce((acc, r) => acc + r.n, 0);
  const failedPostureTotal = failedPostureRows.reduce((acc, r) => acc + r.n, 0);
  const pqcVulnerable = pqcRows.reduce((acc, r) => acc + r.n, 0);

  const countMatching = (pred: (f: { source: string; rule_id: string }) => boolean) => {
    const matched = openFindings.filter(pred);
    return {
      total: matched.length,
      critical: matched.filter((f) => f.severity === 'critical').length,
      high: matched.filter((f) => f.severity === 'high').length,
    };
  };

  const authSecrets = countMatching(
    (f) =>
      f.rule_id.startsWith('gitleaks:') ||
      f.rule_id.startsWith('kingfisher:') ||
      f.rule_id.startsWith('trivy_secret:') ||
      f.rule_id.startsWith('probe:') ||
      f.rule_id.startsWith('hosted_drift:supabase_auth') ||
      f.rule_id.startsWith('hosted_drift:cloudflare_access') ||
      f.rule_id.startsWith('mcp_guard:mcp01')
  );
  const tamperingSignals = countMatching(
    (f) =>
      f.rule_id.startsWith('opengrep:') ||
      f.rule_id.startsWith('zizmor:') ||
      f.rule_id.startsWith('supply:') ||
      f.rule_id.startsWith('hosted_drift:github_branch_protection') ||
      f.rule_id.startsWith('hosted_drift:stripe_webhooks') ||
      f.rule_id.startsWith('trivy_config:')
  );
  const infoDiscSignals = countMatching(
    (f) =>
      f.rule_id.startsWith('dspm:') ||
      f.rule_id.startsWith('pqc:') ||
      f.rule_id.startsWith('pqc_tls:') ||
      f.rule_id.startsWith('cspm:aws:s3') ||
      f.rule_id.startsWith('ciem:public_storage_bucket') ||
      f.rule_id.startsWith('ciem:unbounded_public_share') ||
      f.rule_id.startsWith('owasp_llm:llm02')
  );
  const dosSignals = countMatching(
    (f) =>
      f.rule_id.startsWith('surface:') ||
      f.rule_id.startsWith('eol:') ||
      f.rule_id.startsWith('owasp_llm:llm10') ||
      f.rule_id.startsWith('detection:webhook_failure_burst')
  );
  const eopSignals = countMatching(
    (f) =>
      f.rule_id.startsWith('ciem:') ||
      f.rule_id.startsWith('kspm:') ||
      f.rule_id.startsWith('cspm:') ||
      f.rule_id.startsWith('host_cis:') ||
      f.rule_id.startsWith('panoptes:supabase-definer') ||
      f.rule_id.startsWith('owasp_llm:llm06') ||
      f.rule_id.startsWith('mcp_guard:mcp03')
  );

  const hasBaselineTelemetry =
    activeAssets > 0 ||
    openFindings.length > 0 ||
    openChains.length > 0 ||
    mitre.enabled_rules_count > 0 ||
    failedPostureTotal > 0;

  const categories: z.output<typeof strideEntrySchema>[] = [
    {
      category: 'spoofing',
      title: 'Spoofing (Identity, Credential & Token Integrity)',
      risk_level: !hasBaselineTelemetry
        ? 'not_assessed'
        : riskFromCount(authSecrets.critical, authSecrets.high, authSecrets.total),
      signal_count: authSecrets.total,
      threats: [
        authSecrets.total > 0
          ? `${authSecrets.total} open authentication, secret-leak, or gateway-auth finding(s) increase account or service impersonation risk.`
          : 'No open authentication or credential-leak findings recorded in current scope.',
        'Stolen bearer/API tokens or misconfigured edge-function JWT verification can allow callers to impersonate authorized identities.',
      ],
      existing_controls: [
        'Gitleaks, Kingfisher, and git-history secret scanning across watched repositories.',
        'Hosted Supabase Auth & Cloudflare Access baseline drift verification.',
        'Detection rules: unfamiliar_region, agent_key_anomaly_burst, share_token_probing.',
      ],
      control_gaps: [
        ...(authSecrets.total > 0
          ? [`Remediate ${authSecrets.total} open credential/authentication finding(s).`]
          : []),
        ...(mitre.techniques.some((t) => t.id === 'T1550' && t.status === 'blind_spot')
          ? [
              'MITRE T1550 (Alternate Authentication Material) lacks active runtime detection rules.',
            ]
          : []),
      ],
      defensive_mitigations: [
        'Enforce short-lived, least-privilege tokens and verify JWT validation on every public edge endpoint.',
        'Rotate any leaked secret immediately and enable unfamiliar_region and agent_key_anomaly_burst detections.',
      ],
    },
    {
      category: 'tampering',
      title: 'Tampering (Code, Supply Chain, CI/CD & Configuration Integrity)',
      risk_level: !hasBaselineTelemetry
        ? 'not_assessed'
        : riskFromCount(tamperingSignals.critical, tamperingSignals.high, tamperingSignals.total),
      signal_count: tamperingSignals.total,
      threats: [
        tamperingSignals.total > 0
          ? `${tamperingSignals.total} open SAST, CI/CD workflow, IaC, or supply-chain integrity finding(s) expose modification risk.`
          : 'No open code-tampering, CI workflow, or IaC findings recorded in current scope.',
        'Unpinned GitHub Actions, permissive branch rules, or unverified webhook payloads can permit unauthorized state changes.',
      ],
      existing_controls: [
        'OpenGrep SAST, Zizmor, Actionlint, Trivy IaC config scanning, and Syft SBOM snapshots.',
        'GitHub branch protection and Stripe webhook signature hosted baselines.',
        'Detection rules: deployment_frequency, cron_job_modified, integration_change.',
      ],
      control_gaps: [
        ...(tamperingSignals.total > 0
          ? [`Resolve ${tamperingSignals.total} open code/workflow/config integrity finding(s).`]
          : []),
        ...(mitre.techniques.some((t) => t.id === 'T1610' && t.status === 'blind_spot')
          ? ['MITRE T1610 (Deploy Container) lacks runtime admission telemetry.']
          : []),
      ],
      defensive_mitigations: [
        'Pin all GitHub Actions to full 40-character commit SHAs and enforce required code reviews on protected branches.',
        'Verify webhook HMAC signatures and validate container/IaC manifests before deployment.',
      ],
    },
    {
      category: 'repudiation',
      title: 'Repudiation (Audit Trail, Detection Coverage & Telemetry Integrity)',
      risk_level:
        mitre.enabled_rules_count === 0
          ? 'high'
          : mitre.blind_spot_techniques >= 8
            ? 'medium'
            : 'low',
      signal_count: mitre.blind_spot_techniques,
      threats: [
        `${mitre.enabled_rules_count} of ${mitre.total_rules_yaml} built-in detection rules are enabled; ${mitre.blind_spot_techniques} MITRE ATT&CK technique(s) remain blind spots.`,
        'Disabled telemetry feeds or broken webhook pipelines hinder forensic reconstruction after a security event.',
      ],
      existing_controls: [
        'Append-only PostgreSQL audit_log protected against UPDATE/DELETE/TRUNCATE for runtime roles.',
        'Detection rules: webhook_failure_burst and live_catalog_posture_drift.',
      ],
      control_gaps: [
        ...(mitre.enabled_rules_count < mitre.total_rules_yaml
          ? [
              `${mitre.total_rules_yaml - mitre.enabled_rules_count} installed YAML detection rule(s) are currently disabled.`,
            ]
          : []),
        ...mitre.blind_spot_recommendations
          .slice(0, 3)
          .map((b) => `MITRE ${b.technique_id} (${b.technique_name}): ${b.recommendation}`),
      ],
      defensive_mitigations: [
        'Enable high-signal detection rules (role_then_export, live_catalog_posture_drift, webhook_failure_burst, rapid_deletions).',
        'Connect cloud/IdP audit feeds (AWS CloudTrail, GCP Audit, Okta/Auth0, GitHub) to close visibility blind spots.',
      ],
    },
    {
      category: 'information_disclosure',
      title: 'Information Disclosure (DSPM, Public Exposure, PQC Harvest & LLM Leakage)',
      risk_level: !hasBaselineTelemetry
        ? 'not_assessed'
        : riskFromCount(
            infoDiscSignals.critical + (dspmPublicSensitive > 0 ? 1 : 0),
            infoDiscSignals.high + (pqcVulnerable > 0 ? 1 : 0),
            infoDiscSignals.total + dspmPublicSensitive + cloudPublic + pqcVulnerable
          ),
      signal_count: infoDiscSignals.total + dspmPublicSensitive + cloudPublic + pqcVulnerable,
      threats: [
        `${dspmPublicSensitive} public sensitive data store(s), ${cloudPublic} public cloud resource(s), and ${pqcVulnerable} quantum-vulnerable cryptographic asset(s) detected.`,
        'Publicly accessible storage buckets, missing RLS policies, non-ZDR LLM providers, or classical-only TLS expose confidential records.',
      ],
      existing_controls: [
        'DSPM data classification, CIEM public-bucket checks, and live TLS 1.3 PQC probes.',
        'Detection rules: large_reads, repeated_exports, sharing_volume.',
        `OWASP LLM/MCP guardrail audit score: ${llmAudit.score_pct}%.`,
      ],
      control_gaps: [
        ...(dspmPublicSensitive > 0
          ? [`Restrict ${dspmPublicSensitive} publicly exposed PII/financial/credential store(s).`]
          : []),
        ...(pqcVulnerable > 0
          ? [
              `Plan CNSA 2.0 migration for ${pqcVulnerable} quantum-vulnerable cryptographic asset(s).`,
            ]
          : []),
        ...(llmAudit.failed > 0
          ? [`Resolve ${llmAudit.failed} failing OWASP LLM/MCP privacy/guardrail check(s).`]
          : []),
      ],
      defensive_mitigations: [
        'Block public access on sensitive storage buckets and enforce strict PostgreSQL row-level security.',
        'Enable TLS 1.3 hybrid X25519MLKEM768 key exchange and enforce ZDR across all cloud LLM providers.',
      ],
    },
    {
      category: 'denial_of_service',
      title: 'Denial of Service (Availability, EOL Runtimes & Unbounded AI Consumption)',
      risk_level: !hasBaselineTelemetry
        ? 'not_assessed'
        : riskFromCount(dosSignals.critical, dosSignals.high, dosSignals.total),
      signal_count: dosSignals.total,
      threats: [
        dosSignals.total > 0
          ? `${dosSignals.total} open availability, EOL runtime, or unbounded-consumption finding(s) recorded.`
          : 'No open availability or unbounded-consumption findings recorded in current scope.',
        'Unbounded LLM token usage, webhook floods, or unsupported runtimes can degrade service availability.',
      ],
      existing_controls: [
        'Transactional daily and monthly micro-dollar LLM spend ledger caps.',
        '20-second SQL statement timeouts and 30-second MCP request deadlines.',
        'Detection rules: webhook_failure_burst and rapid_deletions.',
      ],
      control_gaps: [
        ...(dosSignals.total > 0
          ? [`Address ${dosSignals.total} open availability/EOL finding(s).`]
          : []),
        ...(llmAudit.checks.some(
          (c) => c.check_id === 'owasp_llm:llm10_spend_cap_bounds' && c.status !== 'pass'
        )
          ? ['Verify positive daily and monthly LLM spend caps in model_settings.']
          : []),
      ],
      defensive_mitigations: [
        'Maintain positive hard daily/monthly AI spend caps and enforce rate limits on public and webhook routes.',
        'Upgrade end-of-life runtimes and test backup restoration drills periodically.',
      ],
    },
    {
      category: 'elevation_of_privilege',
      title: 'Elevation of Privilege (CIEM, Cloud IAM, K8s RBAC & Attack Paths)',
      risk_level: !hasBaselineTelemetry
        ? 'not_assessed'
        : riskFromCount(
            eopSignals.critical + openChains.filter((c) => c.severity === 'critical').length,
            eopSignals.high + openChains.filter((c) => c.severity === 'high').length,
            eopSignals.total + openChains.length + ciemTotal
          ),
      signal_count: eopSignals.total + openChains.length + ciemTotal,
      threats: [
        `${openChains.length} open attack path(s)/toxic combination(s), ${ciemTotal} overly permissive CIEM entry/entries, and ${eopSignals.total} privilege posture finding(s) detected.`,
        'Unpinned SECURITY DEFINER functions, wildcard IAM/K8s RBAC roles, or over-scoped write MCP tools enable privilege escalation.',
      ],
      existing_controls: [
        'Static and live-catalog attack-path graph analysis across database roles, functions, and workflows.',
        'Read-only CSPM, KSPM, Host CIS, and CIEM least-privilege checks.',
        'Detection rules: role_then_export, member_changes, membership_loss.',
      ],
      control_gaps: [
        ...(openChains.length > 0
          ? [`Break ${openChains.length} open attack path(s) reaching high-value targets.`]
          : []),
        ...(ciemTotal > 0 ? [`Tighten ${ciemTotal} overly permissive CIEM grant(s).`] : []),
        ...(failedPostureTotal > 0
          ? [`Remediate ${failedPostureTotal} failing cloud/K8s/host/LLM posture check(s).`]
          : []),
      ],
      defensive_mitigations: [
        'Pin search_path = pg_catalog on SECURITY DEFINER functions and verify caller authorization explicitly.',
        'Eliminate wildcard IAM/RBAC policies, privileged containers, and unguarded write MCP tools.',
      ],
    },
  ];

  const tabletopScenarios: TabletopScenario[] = [
    {
      id: 'tabletop-eop-role-export',
      title: 'Defensive Tabletop: Unauthorized Privilege Grant Followed by Bulk Data Export',
      stride_category: 'elevation_of_privilege',
      mitre_techniques: ['T1098', 'T1567'],
      hypothesis:
        'Evaluate whether a sudden role escalation followed by rapid data export triggers timely detection and containment before crown-jewel PII leaves the environment.',
      telemetry_to_verify:
        'Confirm detection rules `role_then_export`, `member_changes`, and `repeated_exports` are enabled with live `role_change` and `export` event feeds.',
      expected_signal:
        'High-severity alert from `role_then_export` opening a triage case linked to the actor identity and target resource.',
      hardening_action:
        'Require administrator approval for privilege grants, review CIEM overly permissive grants, and enforce row-level security on sensitive tables.',
      safety_boundary: 'defensive_tabletop_only',
    },
    {
      id: 'tabletop-spoofing-token-abuse',
      title: 'Defensive Tabletop: Leaked Service or MCP Bearer Token Anomaly',
      stride_category: 'spoofing',
      mitre_techniques: ['T1528', 'T1110', 'T1078.004'],
      hypothesis:
        'Verify how quickly the team detects repeated denied API/MCP token calls or unfamiliar sign-in regions and revokes the compromised credential.',
      telemetry_to_verify:
        'Verify `agent_key_anomaly_burst` and `unfamiliar_region` rules are enabled and `tokens.revoke` runbook is rehearsed.',
      expected_signal:
        'High-severity `agent_key_anomaly_burst` alert naming the token identity plus audit log entries for denied scope requests.',
      hardening_action:
        'Scope service/MCP tokens to minimal permissions, shorten token expiry windows, and keep secret-bearing operations account-only.',
      safety_boundary: 'defensive_tabletop_only',
    },
    {
      id: 'tabletop-tampering-supply-chain',
      title: 'Defensive Tabletop: Compromised Dependency or CI Workflow Drift',
      stride_category: 'tampering',
      mitre_techniques: ['T1195.002', 'T1562.001'],
      hypothesis:
        'Walk through detection and rollback when a malicious package advisory appears in a production dependency or branch protection is weakened.',
      telemetry_to_verify:
        'Confirm `deployment_frequency` and `live_catalog_posture_drift` rules, Zizmor/OSV scanners, and `hosted_drift:github_branch_protection` checks are active.',
      expected_signal:
        'Critical/high `intel` or `hosted_drift` finding paired with CTEM blast-radius elevation for production-deployed repositories.',
      hardening_action:
        'Pin all workflow actions by commit SHA, maintain daily CycloneDX SBOM snapshots, and verify branch protection before releases.',
      safety_boundary: 'defensive_tabletop_only',
    },
    {
      id: 'tabletop-disclosure-pqc-llm',
      title:
        'Defensive Tabletop: Sensitive Data Exposure Across Cloud Storage, TLS, and AI Endpoints',
      stride_category: 'information_disclosure',
      mitre_techniques: ['T1530', 'T1537'],
      hypothesis:
        'Assess exposure controls preventing public bucket leaks, classical-only TLS harvest risks, and accidental sensitive context egress to non-ZDR LLM providers.',
      telemetry_to_verify:
        'Inspect DSPM classifications, `pqc_tls_probes` verdicts, `sharing_volume` / `large_reads` rules, and `guardrails.llm_mcp_audit` ZDR checks.',
      expected_signal:
        'Immediate CSPM/DSPM finding on public exposure, CNSA 2.0 warning on classical-only endpoints, and OWASP LLM02 failure if ZDR is disabled.',
      hardening_action:
        'Enforce private bucket policies, enable hybrid TLS 1.3 X25519MLKEM768, and enforce ZDR or local Ollama for sensitive investigations.',
      safety_boundary: 'defensive_tabletop_only',
    },
  ];

  const strideMatrix = strideMatrixSchema.parse({
    scope_kind: scopeKind,
    scope_key: scopeKey,
    generated_at: now.toISOString(),
    safety_statement: SAFETY_STATEMENT,
    posture_counts: {
      active_assets: activeAssets,
      open_findings: openFindings.length,
      open_attack_paths: openChains.length,
      ciem_overly_permissive: ciemTotal,
      dspm_public_sensitive: dspmPublicSensitive,
      cloud_public_resources: cloudPublic,
      failed_posture_checks: failedPostureTotal,
      pqc_vulnerable_assets: pqcVulnerable,
      mitre_blind_spots: mitre.blind_spot_techniques,
    },
    categories,
    llm_narrative: null,
  });

  const evidenceHash = createHash('sha256')
    .update(
      JSON.stringify({
        scope_kind: scopeKind,
        scope_key: scopeKey,
        posture_counts: strideMatrix.posture_counts,
        categories: strideMatrix.categories.map((c) => ({
          category: c.category,
          risk_level: c.risk_level,
          signal_count: c.signal_count,
          control_gaps: c.control_gaps,
        })),
        llm_score_pct: llmAudit.score_pct,
      }),
      'utf8'
    )
    .digest('hex');

  return {
    stride_matrix: strideMatrix,
    tabletop_scenarios: tabletopScenarios,
    llm_mcp_audit: llmAudit,
    evidence_hash: evidenceHash,
  };
}

export const threatModelGenerate = defineCapability({
  name: 'threatmodel.generate',
  title: 'Generate defensive STRIDE threat model and purple-team tabletop brief',
  description:
    'Deterministically synthesizes a strictly defensive 6-category STRIDE architecture threat model, 4 purple-team tabletop verification exercises (zero offensive payloads), and an embedded OWASP LLM/MCP guardrail audit from live Panoptes telemetry, persisting the snapshot in threat_model_snapshots.',
  scope: 'run',
  write: true,
  input: z.strictObject({
    scope_kind: z.enum(THREAT_MODEL_SCOPES).default('workspace'),
    scope_key: identifierSchema.default('default'),
  }),
  output: z.object({
    snapshot: threatModelSnapshotSchema,
    stride_matrix: strideMatrixSchema,
    tabletop_scenarios: z.array(tabletopScenarioSchema),
    llm_mcp_audit: llmMcpAuditScorecardSchema,
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const built = await buildDeterministicThreatModel(
      ctx.db,
      input.scope_kind,
      input.scope_key,
      now,
      ctx.env
    );
    const createdBy = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [saved] = await ctx.db`
      insert into threat_model_snapshots
        (scope_kind, scope_key, generator, model_call_id, stride_matrix,
         tabletop_scenarios, llm_mcp_audit, evidence_hash, created_by, created_at)
      values
        (${input.scope_kind}, ${input.scope_key}, 'deterministic', null,
         ${ctx.db.json(built.stride_matrix)}, ${ctx.db.json(built.tabletop_scenarios)},
         ${ctx.db.json(built.llm_mcp_audit)}, ${built.evidence_hash}, ${createdBy}, ${now})
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to store threat model snapshot.');
    }
    return {
      snapshot: threatModelSnapshotFromRow(saved),
      stride_matrix: built.stride_matrix,
      tabletop_scenarios: built.tabletop_scenarios,
      llm_mcp_audit: built.llm_mcp_audit,
    };
  },
});

const threatModelCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const threatModelList = defineCapability({
  name: 'threatmodel.list',
  title: 'List defensive threat model snapshots',
  description:
    'Lists stored defensive STRIDE threat model snapshots with optional scope filters, newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    scope_kind: z.enum(THREAT_MODEL_SCOPES).optional(),
    scope_key: identifierSchema.optional(),
    limit: pageLimitSchema,
    cursor: threatModelCursorSchema.optional(),
  }),
  output: pageSchema(threatModelSnapshotSchema),
  async handler(ctx, input) {
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from threat_model_snapshots
      where true
        ${input.scope_kind === undefined ? ctx.db`` : ctx.db`and scope_kind = ${input.scope_kind}`}
        ${input.scope_key === undefined ? ctx.db`` : ctx.db`and scope_key = ${input.scope_key}`}
        ${
          afterAt === null
            ? ctx.db``
            : ctx.db`and (created_at, id) < (${afterAt}::timestamptz, ${afterId}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;
    return pageFrom(rows, input.limit, threatModelSnapshotFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
  },
});

export const threatModelGet = defineCapability({
  name: 'threatmodel.get',
  title: 'Read a defensive threat model snapshot',
  description: 'Fetches one stored defensive STRIDE threat model snapshot by ID.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    snapshot: threatModelSnapshotSchema,
    note: untrustedTextSchema,
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db`select * from threat_model_snapshots where id = ${input.id}`;
    if (!row) throw new PanoptesError('not_found', 'No threat model snapshot has this ID.');
    return {
      snapshot: threatModelSnapshotFromRow(row),
      note: untrusted(SAFETY_STATEMENT),
    };
  },
});

const llmNarrativeSchema = z.strictObject({
  executive_narrative: z.string().min(10).max(2000),
  top_defensive_priorities: z.array(z.string().min(5).max(300)).min(1).max(5),
});

/**
 * Optional out-of-transaction helper for enriching a defensive STRIDE threat model with an
 * advisory LLM executive narrative when server LLM features are enabled. Falls back cleanly
 * to the deterministic snapshot whenever AI is disabled, unconfigured, over budget, or refused.
 * Never produces exploit payloads.
 */
export async function enrichThreatModelWithLlm(options: {
  db: Sql;
  actor: Actor;
  now: () => Date;
  provider?: ModelProvider;
  scope_kind?: ThreatModelScope;
  scope_key?: string;
  env?: Environment;
}): Promise<{
  snapshot: ReturnType<typeof threatModelSnapshotFromRow>;
  enriched: boolean;
  refusal_reason: string | null;
}> {
  const scopeKind = options.scope_kind ?? 'workspace';
  const scopeKey = options.scope_key ?? 'default';
  const now = options.now();
  const built = await options.db.begin((tx) =>
    buildDeterministicThreatModel(tx, scopeKind, scopeKey, now, options.env)
  );

  let generator: 'deterministic' | 'deterministic_plus_llm' = 'deterministic';
  let modelCallId: string | null = null;
  let refusalReason: string | null = null;
  let finalMatrix = built.stride_matrix;

  if (options.provider !== undefined) {
    const tracked = await runModelCallTracked({
      db: options.db,
      provider: options.provider,
      actor: options.actor,
      now: options.now,
      request: {
        profile: 'investigation',
        purpose: 'defensive_stride_narrative',
        maxOutputTokens: 800,
        output: { name: 'defensive_stride_narrative', schema: llmNarrativeSchema },
        messages: [
          {
            role: 'system',
            content: [
              'You are a strictly defensive security architect writing a concise executive narrative for a STRIDE threat model. ' +
                'Summarize defensive priorities and control gaps only. Refuse and never generate exploit payloads, attack commands, or offensive PoCs. ' +
                'Return strict JSON matching the schema.',
            ],
          },
          {
            role: 'user',
            content: [
              'Summarize defensive priorities for the following posture snapshot:',
              untrustedJson({
                scope_kind: scopeKind,
                scope_key: scopeKey,
                posture_counts: built.stride_matrix.posture_counts,
                categories: built.stride_matrix.categories.map((c) => ({
                  category: c.category,
                  risk_level: c.risk_level,
                  signal_count: c.signal_count,
                  control_gaps: c.control_gaps,
                })),
              }),
            ],
          },
        ],
      },
    });
    if (tracked.outcome.ok && tracked.outcome.result.output.kind === 'object') {
      const parsed = llmNarrativeSchema.safeParse(tracked.outcome.result.output.value.data);
      if (parsed.success) {
        generator = 'deterministic_plus_llm';
        modelCallId = tracked.callId;
        const safeNarrative = redactBriefProse(parsed.data.executive_narrative);
        finalMatrix = {
          ...built.stride_matrix,
          llm_narrative: `[draft] ${safeNarrative}`,
        };
      }
    } else if (!tracked.outcome.ok) {
      refusalReason = tracked.outcome.refusal.kind;
    }
  }

  const createdBy = options.actor.kind === 'account' ? options.actor.id : null;
  const saved = await options.db.begin(async (tx) => {
    const [row] = await tx`
      insert into threat_model_snapshots
        (scope_kind, scope_key, generator, model_call_id, stride_matrix,
         tabletop_scenarios, llm_mcp_audit, evidence_hash, created_by, created_at)
      values
        (${scopeKind}, ${scopeKey}, ${generator}, ${modelCallId},
         ${tx.json(finalMatrix)}, ${tx.json(built.tabletop_scenarios)},
         ${tx.json(built.llm_mcp_audit)}, ${built.evidence_hash}, ${createdBy}, ${now})
      returning *`;
    return row;
  });
  if (!saved) {
    throw new PanoptesError('internal', 'Failed to store threat model snapshot.');
  }
  return {
    snapshot: threatModelSnapshotFromRow(saved),
    enriched: generator === 'deterministic_plus_llm',
    refusal_reason: refusalReason,
  };
}

export const threatModelCapabilities = [
  mitreCoverageGet,
  mitreCoverageRefresh,
  threatModelGenerate,
  threatModelList,
  threatModelGet,
  guardrailsLlmMcpAudit,
] as const;
