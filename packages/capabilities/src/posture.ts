// The repository posture checks as a reader sees them: which checks the scanner makes for a
// watched GitHub repository, and what each one last said. The scanner files a failed check as a
// finding (source `posture`, rule `dependabot:<check>` or `github:<check>`, on `repo:<name>`) and
// names the checks it could not run in its job result; this reads both. It asks GitHub nothing.

import {
  PanoptesError,
  FINDING_STATUSES,
  SEVERITIES,
  mcpToolEntrySchema,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';
import { githubRepoOf, repoNameSchema } from './repos.js';
import { DEPENDABOT_CHECK } from './scan-queue.js';
import { STALE_AFTER_MS } from './scans.js';

/** The Dependabot checks, in the order the scanner makes them. */
export const DEPENDABOT_CHECK_NAMES = [
  'alerts_enabled',
  'security_updates',
  'config_parses',
  'manifests_covered',
  'alerts_not_matched',
  'matches_not_alerted',
  'prs_against_main',
] as const;
/** The repository settings checks, in the order the scanner makes them. */
export const GITHUB_SETTINGS_CHECK_NAMES = [
  'main_protected',
  'staging_protected',
  'actions_token',
  'actions_allowed',
  'deploy_keys_write',
  'visibility',
  'secret_scanning',
  'outside_collaborators',
] as const;

/** Every posture check with the rule its finding is filed under. */
export const POSTURE_CHECKS = [
  ...DEPENDABOT_CHECK_NAMES.map((check) => ({
    check,
    group: 'dependabot' as const,
    rule_id: `dependabot:${check}`,
  })),
  ...GITHUB_SETTINGS_CHECK_NAMES.map((check) => ({
    check,
    group: 'github' as const,
    rule_id: `github:${check}`,
  })),
] as const;

export const POSTURE_STATES = ['failed', 'passed', 'not_run', 'unknown'] as const;

const checkSchema = z.object({
  check: z.string(),
  group: z.enum(['dependabot', 'github']),
  rule_id: z.string(),
  /**
   * `failed`: the check's finding is not fixed. `not_run`: the last finished check could not make
   * it and says why. `passed`: the last finished check made it and no finding is open. `unknown`:
   * no check of the repository has finished.
   */
  state: z.enum(POSTURE_STATES),
  /** Why the last finished check did not run this one. Scanner-written; may quote a status. */
  reason: untrustedTextSchema.nullable(),
  /** The check's own finding when it is not fixed, with the status a person may have given it. */
  finding: z
    .object({
      id: z.guid(),
      status: z.enum(FINDING_STATUSES),
      severity: z.enum(SEVERITIES),
      last_seen_at: z.date(),
    })
    .nullable(),
});

const repoPostureSchema = z.object({
  repo: repoNameSchema,
  /** When the last check of the repository finished, or null. */
  checked_at: z.date().nullable(),
  /** No check finished in the last 24 hours (or none ever). */
  stale: z.boolean(),
  checks: z.array(checkSchema),
});

const reasonsSchema = z
  .object({
    not_run_reasons: z.record(z.string(), z.string()).catch({}),
    settings_not_run_reasons: z.record(z.string(), z.string()).catch({}),
  })
  .catch({ not_run_reasons: {}, settings_not_run_reasons: {} });

const repoRowSchema = z.object({ name: z.string(), url: z.string() });
const jobRowSchema = z.object({ repo: z.string(), finished_at: z.date(), result: z.unknown() });
const findingRowSchema = z.object({
  repo: z.string(),
  rule_id: z.string(),
  id: z.guid(),
  status: z.enum(FINDING_STATUSES),
  severity: z.enum(SEVERITIES),
  last_seen_at: z.date(),
});

export const postureChecks = defineCapability({
  name: 'posture.checks',
  title: 'List repository posture checks',
  description:
    'For each watched GitHub repository (or the one named), every Dependabot and repository settings check the scanner makes, with what the last finished check said: failed (its finding is not fixed; the finding id, severity and status are given, so a finding a person suppressed or accepted still shows), passed, not run (with the scanner-written reason, returned as untrusted text) or unknown when no check has finished. Says when the last check finished and whether that is more than 24 hours ago. Repositories that are not on github.com have no posture checks and are left out; naming one is not found. Asks GitHub nothing.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ repo: repoNameSchema.optional() }),
  output: z.object({ items: z.array(repoPostureSchema) }),
  async handler(ctx, input) {
    const now = ctx.now();
    const watched = (
      await ctx.db`
        select name, url from repos
        where ${input.repo === undefined ? ctx.db`true` : ctx.db`name = ${input.repo}`}
        order by name limit 500`
    )
      .map((row) => repoRowSchema.parse(row))
      .filter((repo) => githubRepoOf(repo.url) !== undefined);
    if (input.repo !== undefined && watched.length === 0)
      throw new PanoptesError('not_found', 'No watched GitHub repository has this name.');
    const names = watched.map((repo) => repo.name);
    // The newest finished check of each repository. A job that found the repository paused or
    // gone did nothing (its result is `skipped`), so it is not a check and says nothing passed.
    const jobs = (
      await ctx.db`
        select distinct on (payload->>'repo') payload->>'repo' as repo, finished_at, result
        from scan_jobs
        where kind = ${DEPENDABOT_CHECK} and state = 'done' and finished_at is not null
          and result ? 'checks_passed'
          and payload->>'repo' = any(${names}::text[])
        order by payload->>'repo', finished_at desc, id desc`
    ).map((row) => jobRowSchema.parse(row));
    const findings = (
      await ctx.db`
        select substr(a.key, 6) as repo, f.rule_id, f.id, f.status, f.severity, f.last_seen_at
        from findings f join assets a on a.id = f.asset_id
        where f.source = 'posture' and f.status <> 'fixed'
          and a.key = any(${names.map((name) => 'repo:' + name)}::text[])
          and f.rule_id = any(${POSTURE_CHECKS.map((check) => check.rule_id)}::text[])`
    ).map((row) => findingRowSchema.parse(row));
    return {
      items: watched.map((repo) => {
        const job = jobs.find((row) => row.repo === repo.name);
        const reasons = reasonsSchema.parse(job?.result ?? {});
        return {
          repo: repo.name,
          checked_at: job?.finished_at ?? null,
          stale: job === undefined || now.getTime() - job.finished_at.getTime() > STALE_AFTER_MS,
          checks: POSTURE_CHECKS.map((check) => {
            const finding = findings.find(
              (row) => row.repo === repo.name && row.rule_id === check.rule_id
            );
            const why = (
              check.group === 'dependabot'
                ? reasons.not_run_reasons
                : reasons.settings_not_run_reasons
            )[check.check];
            const notRun = job !== undefined && why !== undefined;
            return {
              ...check,
              state:
                finding !== undefined
                  ? ('failed' as const)
                  : job === undefined
                    ? ('unknown' as const)
                    : notRun
                      ? ('not_run' as const)
                      : ('passed' as const),
              reason: notRun ? untrusted(why.slice(0, 500)) : null,
              finding:
                finding === undefined
                  ? null
                  : {
                      id: finding.id,
                      status: finding.status,
                      severity: finding.severity,
                      last_seen_at: finding.last_seen_at,
                    },
            };
          }),
        };
      }),
    };
  },
});

/** The most AI findings returned. */
const AI_FINDINGS_MAX = 200;

const aiProjectSchema = z
  .object({
    functions: z.array(z.unknown()).default([]),
    keys: z.array(z.unknown()).default([]),
    tools: z.array(z.object({ access: z.string() }).loose()).default([]),
    switches: z.array(z.unknown()).default([]),
  })
  .loose();

const aiBranchStateSchema = z
  .object({
    commit: z.string().nullable().catch(null),
    scanned_at: z.string().nullable().catch(null),
    complete: z.boolean().nullable().catch(null),
    projects: z.array(aiProjectSchema).catch([]),
    mcp_tools: z.array(mcpToolEntrySchema).catch([]),
  })
  .loose();

export const postureAi = defineCapability({
  name: 'posture.ai',
  title: 'Read the AI posture',
  description:
    "Lists, for each enabled repository's branches, the AI surface its last code scan read: edge " +
    'functions that call a model provider and which, provider keys by secret name (never a ' +
    'value), the tools a model or an agent key reaches with read or write and what each needs, ' +
    'MCP tools and CLI credential hygiene findings, the switches that turn the surface off (live ' +
    'values are not exposed), and what could not be read. Also the counts and the open AI, MCP ' +
    'and agent CLI posture findings.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    branches: z.array(
      z.object({
        repo: z.string(),
        branch: z.string(),
        commit: z.string().nullable(),
        scanned_at: z.string().nullable(),
        complete: z.boolean().nullable(),
        projects: z.array(untrustedTextSchema),
        mcp_tools: z.array(mcpToolEntrySchema),
      })
    ),
    counts: z.object({
      functions: z.int(),
      keys: z.int(),
      tools_read: z.int(),
      tools_write: z.int(),
      switches: z.int(),
      mcp_tools: z.int(),
    }),
    findings: z.array(
      z.object({
        id: z.guid(),
        rule_id: z.string(),
        severity: z.enum(SEVERITIES),
        status: z.enum(FINDING_STATUSES),
        title: untrustedTextSchema,
        asset_key: z.string(),
      })
    ),
  }),
  async handler(ctx) {
    const { db } = ctx;
    const rows = await db<{ name: string; ai_state: Record<string, unknown> }[]>`
      select name, ai_state from repos where enabled order by name collate "C"`;
    const branches = [];
    const counts = {
      functions: 0,
      keys: 0,
      tools_read: 0,
      tools_write: 0,
      switches: 0,
      mcp_tools: 0,
    };
    for (const row of rows) {
      for (const [branch, raw] of Object.entries(row.ai_state).sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0
      )) {
        const state = aiBranchStateSchema.safeParse(raw);
        if (!state.success) continue;
        for (const project of state.data.projects) {
          counts.functions += project.functions.length;
          counts.keys += project.keys.length;
          counts.switches += project.switches.length;
          for (const tool of project.tools) {
            if (tool.access === 'write') counts.tools_write += 1;
            else counts.tools_read += 1;
          }
        }
        counts.mcp_tools += state.data.mcp_tools.length;
        branches.push({
          repo: row.name,
          branch,
          commit: state.data.commit,
          scanned_at: state.data.scanned_at,
          complete: state.data.complete,
          projects: state.data.projects.map((project) => untrustedJson(project)),
          mcp_tools: state.data.mcp_tools,
        });
      }
    }
    const found = await db<
      {
        id: string;
        rule_id: string;
        severity: (typeof SEVERITIES)[number];
        status: (typeof FINDING_STATUSES)[number];
        title: string;
        asset_key: string;
      }[]
    >`
      select f.id, f.rule_id, f.severity, f.status, f.title, a.key as asset_key
      from findings f join assets a on a.id = f.asset_id
      where (f.rule_id like 'panoptes:ai-%' or f.rule_id like 'panoptes:mcp-%' or f.rule_id like 'panoptes:cli-%')
        and f.status in ('open', 'awaiting_promotion')
      order by array_position(${SEVERITIES}::text[], f.severity) desc, f.last_seen_at desc, f.id
      limit ${AI_FINDINGS_MAX}`;
    return {
      branches,
      counts,
      findings: found.map((row) => ({ ...row, title: untrusted(row.title) })),
    };
  },
});

export const postureCapabilities = [postureChecks, postureAi] as const;
