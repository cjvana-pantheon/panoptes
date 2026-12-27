// Distribution-aware open-source license policy and auditable scoped ignore-rule capabilities:
//   licenses.policy_list, licenses.policy_upsert,
//   licenses.ignore_list, licenses.ignore_upsert, licenses.ignore_revoke,
//   licenses.evaluate_sbom
import {
  BUILT_IN_LICENSE_POLICY,
  DEFAULT_LICENSE_ACTIONS_BY_CONTEXT,
  DISTRIBUTION_CONTEXTS,
  type DistributionContext,
  LICENSE_EVALUATION_STATUSES,
  LICENSE_IGNORE_RULE_DEFAULT_DAYS,
  LICENSE_IGNORE_RULE_MAX_DAYS,
  LICENSE_POLICY_ACTIONS,
  LICENSE_POLICY_SCOPES,
  LICENSE_POLICY_SOURCES,
  LICENSE_TARGET_STAGES,
  LICENSE_TIERS,
  type LicenseComponentInput,
  type LicenseIgnoreRuleRecord,
  type LicensePolicyAction,
  type LicensePolicyInput,
  type LicensePolicyRecord,
  type LicensePolicySource,
  type LicenseTier,
  PanoptesError,
  type SbomLicenseRead,
  evaluateLicensePolicy,
  isRepoName,
  licenseIgnoreRuleFromRow,
  licenseIgnoreRuleSchema,
  licenseListEntryProblem,
  licensePatternProblem,
  licenseRulePatternProblem,
  licensePolicyFromRow,
  licensePolicySchema,
  matchLicenseGlob,
  readSbomLicenses,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Actor, defineCapability, storedTextSchema } from './define.js';

const DAY_MS = 86_400_000;
const ACTIVE_RULES_MAX = 2_000;
const VIOLATIONS_MAX = 500;

/** The policy in force for a repository or service, with the ignore rules that go with it. */
export interface EffectiveLicensePolicy {
  readonly source: LicensePolicySource;
  readonly policy_id: string | null;
  readonly policy: LicensePolicyInput;
  readonly rules: readonly LicenseIgnoreRuleRecord[];
}

interface PolicyTarget {
  readonly repo: string | null;
  readonly service_id?: string | null;
}

/** The active stored policy for a target: the service's, then the repository's, then the org's. */
async function storedPolicyFor(
  db: Sql | TransactionSql,
  target: PolicyTarget
): Promise<LicensePolicyRecord | null> {
  const rows = await db`
    select * from license_policies
    where active = true
      and (
        (scope_kind = 'repo' and lower(scope_target) = lower(${target.repo ?? ''}))
        or (scope_kind = 'service' and lower(scope_target) = lower(${target.service_id ?? ''}))
        or (scope_kind = 'org' and scope_target = '*')
      )`;
  const stored = rows.map((row) => licensePolicyFromRow(row));
  return (
    (['service', 'repo', 'org'] as const)
      .map((kind) => stored.find((policy) => policy.scope_kind === kind))
      .find((policy) => policy !== undefined) ?? null
  );
}

const inputOf = (stored: LicensePolicyRecord | null): LicensePolicyInput =>
  stored === null ? BUILT_IN_LICENSE_POLICY : policyInputOf(stored);

/**
 * The stored policy for a target, or the built-in one where none is stored. The desk, the scanner
 * and the CI gate all read it here.
 */
export async function effectiveLicensePolicy(
  db: Sql | TransactionSql,
  target: PolicyTarget,
  at: Date
): Promise<EffectiveLicensePolicy> {
  const chosen = await storedPolicyFor(db, target);
  const rules = await db`
    select * from license_ignore_rules
    where revoked_at is null and expires_at > ${at}
      and (policy_id is null or policy_id = ${chosen?.id ?? null}::uuid)
    order by created_at asc, id asc
    limit ${ACTIVE_RULES_MAX}`;
  return {
    source: chosen?.scope_kind ?? 'built_in',
    policy_id: chosen?.id ?? null,
    policy: inputOf(chosen),
    rules: rules.map((row) => licenseIgnoreRuleFromRow(row)),
  };
}

function policyInputOf(record: LicensePolicyRecord): LicensePolicyInput {
  return {
    distribution_context: record.distribution_context,
    tier_actions: tierActionsOf(record),
    allow_licenses: record.allow_licenses,
    deny_licenses: record.deny_licenses,
    first_party_packages: record.first_party_packages,
  };
}

function tierActionsOf(record: LicensePolicyRecord): Record<LicenseTier, LicensePolicyAction> {
  return {
    permissive: record.permissive_action,
    weak_copyleft: record.weak_copyleft_action,
    strong_copyleft: record.strong_copyleft_action,
    network_copyleft: record.network_copyleft_action,
    prohibited: record.prohibited_action,
    unknown: record.unknown_action,
  };
}

/** What one scan learned about the rules in force for its repository. */
export interface LicenseRuleUse {
  readonly hits: ReadonlyMap<string, number>;
  /** Only from a scan that reads a repository's whole inventory. */
  readonly coverage?: {
    readonly repo_id: string;
    /** Rules for which every package they could match was read. */
    readonly evaluated: ReadonlySet<string>;
    /** The other rules in force: something they could match was not read. */
    readonly unread: ReadonlySet<string>;
  };
}

/**
 * Adds an evaluation to the rules' counters, with only the columns `panoptes_scanner` may update.
 * Rows are taken in id order so that two scans at once can't deadlock.
 */
export async function recordLicenseRuleUse(
  db: Sql | TransactionSql,
  use: LicenseRuleUse,
  at: Date
): Promise<void> {
  const evaluated = use.coverage?.evaluated ?? new Set<string>();
  const unread = use.coverage?.unread ?? new Set<string>();
  const repo = use.coverage?.repo_id ?? '';
  for (const id of [...new Set([...use.hits.keys(), ...evaluated, ...unread])].sort()) {
    const hits = use.hits.get(id) ?? 0;
    await db`
      update license_ignore_rules
      set hit_count = least(hit_count::bigint + ${hits}::int, 2147483647)::int,
          last_hit_at = case when ${hits}::int > 0
            then greatest(last_hit_at, ${at}::timestamptz) else last_hit_at end,
          last_evaluated_at = case when ${evaluated.has(id)}
            then greatest(last_evaluated_at, ${at}::timestamptz) else last_evaluated_at end,
          evaluated_on = case
            when ${evaluated.has(id)}
              then evaluated_on || jsonb_build_object(${repo}::text, ${at}::timestamptz)
            when ${unread.has(id)} then evaluated_on - ${repo}::text
            else evaluated_on end
      where id = ${id}::uuid
        and (${hits}::int > 0 or ${evaluated.has(id)} or evaluated_on ? ${repo}::text)`;
  }
}

/**
 * The rules that match nothing: every enabled repository a rule covers was read for it, at least
 * one, and no scan ever counted a hit.
 */
async function unusedRules(
  db: TransactionSql,
  rules: readonly LicenseIgnoreRuleRecord[],
  now: Date
): Promise<Set<string>> {
  const candidates = rules.filter(
    (rule) =>
      rule.revoked_at === null &&
      rule.expires_at.getTime() > now.getTime() &&
      rule.hit_count === 0 &&
      Object.keys(rule.evaluated_on).length > 0
  );
  if (candidates.length === 0) return new Set();
  const repos = await db<{ id: string; name: string }[]>`
    select id, name from repos where enabled order by name`;
  const policies = await db<{ id: string; scope_kind: string; target: string }[]>`
    select id, scope_kind, lower(scope_target) as target from license_policies
    where active and scope_kind in ('org', 'repo')`;
  const policyFor = new Map(policies.map((policy) => [policy.target, policy.id]));
  return new Set(
    candidates
      .filter((rule) => {
        const covered = repos.filter(
          (repo) =>
            (rule.policy_id === null ||
              rule.policy_id === (policyFor.get(repo.name.toLowerCase()) ?? policyFor.get('*'))) &&
            (rule.repo_pattern === null || matchLicenseGlob(rule.repo_pattern, repo.name))
        );
        return (
          covered.length > 0 && covered.every((repo) => Object.hasOwn(rule.evaluated_on, repo.id))
        );
      })
      .map((rule) => rule.id)
  );
}

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

const spdxIdEntrySchema = storedTextSchema(1, 100);

export const licensesPolicyList = defineCapability({
  name: 'licenses.policy_list',
  title: 'List open-source license policies',
  description:
    'Lists configured distribution-aware open-source license policies (org default, per-repo, ' +
    'and per-service) and their 6-tier action mappings.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    scope_kind: z.enum(LICENSE_POLICY_SCOPES).optional(),
    include_inactive: z.boolean().default(false),
  }),
  output: z.object({
    as_of: z.date(),
    items: z.array(licensePolicySchema),
  }),
  async handler(ctx, input) {
    const rows = await ctx.db`
      select * from license_policies
      where (${input.scope_kind ?? null}::text is null or scope_kind = ${input.scope_kind ?? null})
        and (${input.include_inactive}::boolean or active = true)
      order by scope_kind asc, scope_target asc`;
    return {
      as_of: ctx.now(),
      items: rows.map((row) => licensePolicyFromRow(row)),
    };
  },
});

const actionInput = z.enum(LICENSE_POLICY_ACTIONS).optional();

function assertListEntries(entries: readonly string[] | undefined, list: 'allow' | 'deny'): void {
  for (const entry of entries ?? []) {
    const problem = licenseListEntryProblem(entry, list);
    if (problem !== null) {
      throw new PanoptesError('invalid_input', `${list}_licenses "${entry}": ${problem}`);
    }
  }
}

function assertPatterns(field: string, patterns: readonly string[]): void {
  for (const pattern of patterns) {
    const problem = licensePatternProblem(pattern);
    if (problem !== null) {
      throw new PanoptesError(
        'invalid_input',
        `${field}: ${problem}, with ? for any other character`
      );
    }
  }
}

/** The target as the desk knows it, so a policy can't be saved for something it never matches. */
async function resolveScopeTarget(
  db: TransactionSql,
  kind: (typeof LICENSE_POLICY_SCOPES)[number],
  raw: string
): Promise<string> {
  const target = raw.trim();
  if (kind === 'org') {
    if (target !== '*')
      throw new PanoptesError('invalid_input', 'org scope policy must use scope_target "*"');
    return target;
  }
  if (kind === 'service') {
    if (!z.guid().safeParse(target).success)
      throw new PanoptesError('invalid_input', 'service scope policy must use the service id');
    const [service] = await db<{ id: string }[]>`
      select id from services where id = ${target}::uuid`;
    if (!service) throw new PanoptesError('not_found', 'service not found');
    return service.id;
  }
  if (!isRepoName(target))
    throw new PanoptesError(
      'invalid_input',
      'repo scope policy must use a repository name such as demo/shop'
    );
  const [watched] = await db<{ name: string }[]>`
    select name from repos where lower(name) = lower(${target}) order by name limit 1`;
  return watched?.name ?? target;
}

export const licensesPolicyUpsert = defineCapability({
  name: 'licenses.policy_upsert',
  title: 'Create or update an open-source license policy',
  description:
    'Creates or updates a distribution-aware open-source license policy for the organization (*), ' +
    'a repository (owner/repo), or a service id. On an update every field left out keeps its ' +
    'stored value; a new distribution_context moves the tier actions that were at the old ' +
    "context's defaults to the new one's. A new policy starts from the one that judged its target " +
    'until then (for a repository or a service the organization policy, else the built-in one), and ' +
    'a list you send replaces the inherited one. A service policy replaces the repository policy ' +
    'for that service, so it can be looser than the repository one where you leave a field out. ' +
    "first_party_packages names the organization's own packages, which may be unlicensed. " +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    scope_kind: z.enum(LICENSE_POLICY_SCOPES),
    scope_target: storedTextSchema(1, 200),
    distribution_context: z.enum(DISTRIBUTION_CONTEXTS).optional(),
    permissive_action: actionInput,
    weak_copyleft_action: actionInput,
    strong_copyleft_action: actionInput,
    network_copyleft_action: actionInput,
    prohibited_action: actionInput,
    unknown_action: actionInput,
    allow_licenses: z.array(spdxIdEntrySchema).max(100).optional(),
    deny_licenses: z.array(spdxIdEntrySchema).max(100).optional(),
    first_party_packages: z.array(storedTextSchema(1, 200)).max(100).optional(),
    active: z.boolean().optional(),
    notes: storedTextSchema(1, 1000).nullable().optional(),
  }),
  output: licensePolicySchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const target = await resolveScopeTarget(ctx.db, input.scope_kind, input.scope_target);
    assertListEntries(input.allow_licenses, 'allow');
    assertListEntries(input.deny_licenses, 'deny');
    assertPatterns('first_party_packages', input.first_party_packages ?? []);
    if (input.first_party_packages?.some((glob) => !/[a-z0-9]/i.test(glob))) {
      throw new PanoptesError(
        'invalid_input',
        'first_party_packages must name packages, not every package'
      );
    }
    const now = ctx.now();
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(
      ${`license_policy:${input.scope_kind}:${target.toLowerCase()}`}::text, 0))`;
    const [row] = await ctx.db`
      select * from license_policies
      where scope_kind = ${input.scope_kind} and lower(scope_target) = lower(${target})
      for update`;
    const stored = row === undefined ? null : licensePolicyFromRow(row);

    const base = inputOf(stored ?? (await storedPolicyFor(ctx.db, { repo: null })));
    const context: DistributionContext = input.distribution_context ?? base.distribution_context;
    const defaults = DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[context];
    const oldDefaults = DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[base.distribution_context];
    const given: Record<LicenseTier, LicensePolicyAction | undefined> = {
      permissive: input.permissive_action,
      weak_copyleft: input.weak_copyleft_action,
      strong_copyleft: input.strong_copyleft_action,
      network_copyleft: input.network_copyleft_action,
      prohibited: input.prohibited_action,
      unknown: input.unknown_action,
    };
    const actionFor = (tier: LicenseTier): LicensePolicyAction => {
      const kept = base.tier_actions[tier] ?? oldDefaults[tier];
      return given[tier] ?? (kept === oldDefaults[tier] ? defaults[tier] : kept);
    };
    const merged = {
      scope_kind: input.scope_kind,
      scope_target: target,
      distribution_context: context,
      permissive_action: actionFor('permissive'),
      weak_copyleft_action: actionFor('weak_copyleft'),
      strong_copyleft_action: actionFor('strong_copyleft'),
      network_copyleft_action: actionFor('network_copyleft'),
      prohibited_action: actionFor('prohibited'),
      unknown_action: actionFor('unknown'),
      allow_licenses: [...(input.allow_licenses ?? base.allow_licenses)],
      deny_licenses: [...(input.deny_licenses ?? base.deny_licenses)],
      first_party_packages: [...(input.first_party_packages ?? base.first_party_packages ?? [])],
      active: input.active ?? stored?.active ?? true,
      notes: input.notes === undefined ? (stored?.notes?.text ?? null) : input.notes,
      updated_at: now,
    };
    const [saved] =
      stored === null
        ? await ctx.db`
            insert into license_policies ${ctx.db({ ...merged, created_by: adminId, created_at: now })}
            returning *`
        : await ctx.db`
            update license_policies set ${ctx.db(merged)} where id = ${stored.id}::uuid
            returning *`;
    return licensePolicyFromRow(saved);
  },
});

const ignoreRuleItemSchema = licenseIgnoreRuleSchema.extend({
  zero_match_warning: z.boolean(),
});

export const licensesIgnoreList = defineCapability({
  name: 'licenses.ignore_list',
  title: 'List scoped license ignore rules',
  description:
    'Lists scoped open-source license ignore rules with the hit counters the scanner keeps. ' +
    'zero_match_warning marks an active rule that never matched although the registry check has ' +
    'read every package it could match in every enabled repository it covers. Only a rule for ' +
    'the npm, cargo or pypi ecosystem can carry it. SBOM evaluations and CI runs are not counted, ' +
    'so a rule that only matters to one of them can carry it too.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    include_revoked: z.boolean().default(false),
    policy_id: z.guid().optional(),
  }),
  output: z.object({
    as_of: z.date(),
    items: z.array(ignoreRuleItemSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const rows = await ctx.db`
      select * from license_ignore_rules
      where (${input.include_revoked}::boolean or revoked_at is null)
        and (${input.policy_id ?? null}::uuid is null or policy_id = ${input.policy_id ?? null}::uuid)
      order by created_at desc`;
    const rules = rows.map((row) => licenseIgnoreRuleFromRow(row));
    const unused = await unusedRules(ctx.db, rules, now);
    return {
      as_of: now,
      items: rules.map((rule) => ({ ...rule, zero_match_warning: unused.has(rule.id) })),
    };
  },
});

export const licensesIgnoreUpsert = defineCapability({
  name: 'licenses.ignore_upsert',
  title: 'Create a scoped license ignore rule',
  description:
    'Adds an auditable scoped ignore rule for a specific repository, package, ecosystem, ' +
    'license, or path glob with a mandatory rationale. A license_pattern names one license and ' +
    'waives only that one. The rule expires in 90 days unless expires_at says otherwise, at most ' +
    '365 days ahead. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    policy_id: z.guid().nullable().optional(),
    repo_pattern: storedTextSchema(1, 200).nullable().optional(),
    package_pattern: storedTextSchema(1, 200).nullable().optional(),
    ecosystem: storedTextSchema(1, 64).nullable().optional(),
    license_pattern: storedTextSchema(1, 200).nullable().optional(),
    path_pattern: storedTextSchema(1, 300).nullable().optional(),
    target_stage: z.enum(LICENSE_TARGET_STAGES).default('all'),
    ticket_ref: storedTextSchema(1, 120).nullable().optional(),
    rationale: storedTextSchema(3, 2000),
    approved_by: storedTextSchema(1, 200).nullable().optional(),
    expires_at: z.iso.datetime({ offset: true }).optional(),
  }),
  output: licenseIgnoreRuleSchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const trimOrNull = (val: string | null | undefined): string | null => {
      if (val === undefined || val === null) return null;
      const trimmed = val.trim();
      return trimmed === '' ? null : trimmed;
    };
    const repoPattern = trimOrNull(input.repo_pattern);
    const packagePattern = trimOrNull(input.package_pattern);
    const ecosystem = trimOrNull(input.ecosystem);
    const licensePattern = trimOrNull(input.license_pattern);
    const pathPattern = trimOrNull(input.path_pattern);
    const rationale = input.rationale.trim();
    if (rationale.length < 3) {
      throw new PanoptesError(
        'invalid_input',
        'rationale must contain at least 3 non-whitespace characters'
      );
    }
    const criteria = [repoPattern, packagePattern, ecosystem, licensePattern, pathPattern];
    assertPatterns(
      'ignore rule pattern',
      criteria.filter((pattern) => pattern !== null)
    );
    if (!criteria.some((pattern) => pattern !== null && /[a-z0-9]/i.test(pattern))) {
      throw new PanoptesError(
        'invalid_input',
        'provide at least one scope criterion (repo, package, ecosystem, license, or path pattern) that is not blank or only a wildcard'
      );
    }
    if (licensePattern !== null) {
      const problem = licenseRulePatternProblem(licensePattern);
      if (problem !== null) throw new PanoptesError('invalid_input', problem);
    }
    if (input.policy_id !== undefined && input.policy_id !== null) {
      const [exists] = await ctx.db<{ id: string }[]>`
        select id from license_policies where id = ${input.policy_id}::uuid`;
      if (!exists) {
        throw new PanoptesError('not_found', 'license policy not found');
      }
    }
    const now = ctx.now();
    const expiresAt =
      input.expires_at === undefined
        ? new Date(now.getTime() + LICENSE_IGNORE_RULE_DEFAULT_DAYS * DAY_MS)
        : new Date(input.expires_at);
    const days = (expiresAt.getTime() - now.getTime()) / DAY_MS;
    if (!(days > 0 && days <= LICENSE_IGNORE_RULE_MAX_DAYS)) {
      throw new PanoptesError(
        'invalid_input',
        `expires_at must be in the future and at most ${String(LICENSE_IGNORE_RULE_MAX_DAYS)} days ahead`
      );
    }
    const [saved] = await ctx.db`
      insert into license_ignore_rules (
        policy_id, repo_pattern, package_pattern, ecosystem, license_pattern, path_pattern,
        target_stage, ticket_ref, rationale, approved_by, expires_at, created_by, created_at
      )
      values (
        ${input.policy_id ?? null}::uuid,
        ${repoPattern},
        ${packagePattern},
        ${ecosystem},
        ${licensePattern},
        ${pathPattern},
        ${input.target_stage},
        ${trimOrNull(input.ticket_ref)},
        ${rationale},
        ${trimOrNull(input.approved_by)},
        ${expiresAt},
        ${adminId}::uuid,
        ${now}
      )
      returning *`;
    return licenseIgnoreRuleFromRow(saved);
  },
});

export const licensesIgnoreRevoke = defineCapability({
  name: 'licenses.ignore_revoke',
  title: 'Revoke a scoped license ignore rule',
  description:
    'Soft-revokes a scoped open-source license ignore rule while preserving its audit history. ' +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: licenseIgnoreRuleSchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const [updated] = await ctx.db`
      update license_ignore_rules
      set revoked_at = coalesce(revoked_at, ${now}),
          revoked_by = coalesce(revoked_by, ${adminId}::uuid)
      where id = ${input.id}::uuid
      returning *`;
    if (!updated) throw new PanoptesError('not_found', 'license ignore rule not found');
    return licenseIgnoreRuleFromRow(updated);
  },
});

const evaluatedComponentOutputSchema = z.object({
  name: untrustedTextSchema,
  version: untrustedTextSchema,
  ecosystem: z.string().nullable(),
  license: untrustedTextSchema,
  deciding_license: untrustedTextSchema,
  tier: z.enum(LICENSE_TIERS),
  action: z.enum(['allow', 'warn', 'deny', 'ignored']),
  matched_ignore_rule_id: z.guid().nullable(),
  reason: z.string(),
});

/** Why an evaluation is not a whole one. */
const EVALUATION_GAPS = [
  'no_input',
  'unknown_repo',
  'unsupported_document',
  'no_components',
  'no_license_data',
  'component_count_mismatch',
  'document_too_large',
  'ecosystem_without_licenses',
  'mostly_without_license',
] as const;
type EvaluationGap = (typeof EVALUATION_GAPS)[number];

export const licensesEvaluateSbom = defineCapability({
  name: 'licenses.evaluate_sbom',
  title: 'Evaluate SBOM or components against license policy',
  description:
    'Evaluates a stored SBOM snapshot (by sbom_snapshot_id) or an inline component list against ' +
    'the effective distribution-aware license policy (a named service, then the repository, then ' +
    'the organization, then the built-in one) and the active scoped ignore rules, returning ' +
    'violations, tier counts and matched ignore rules. Omit distribution_context to apply saved ' +
    'tier actions. An explicit context previews its default tier actions, even when it matches ' +
    'the saved context. passed is true only when status is ' +
    'evaluated and nothing is denied. An empty, unsupported or partial document is not_run or ' +
    'incomplete, with status_reason, and so are a repository the desk does not know, an ecosystem ' +
    'none of whose components has a license, and a list in which more components lack a license ' +
    "than have one. Read-only, so it does not move the rules' hit counters.",
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    sbom_snapshot_id: z.guid().optional(),
    repo: storedTextSchema(1, 200).optional(),
    service_id: z.guid().optional(),
    distribution_context: z.enum(DISTRIBUTION_CONTEXTS).optional(),
    stage: z.enum(['code', 'runtime']).default('code'),
    components: z
      .array(
        z.strictObject({
          name: storedTextSchema(1, 200),
          version: storedTextSchema(0, 120),
          ecosystem: storedTextSchema(1, 64).nullable().optional(),
          license: storedTextSchema(0, 4_000).nullable(),
          path: storedTextSchema(1, 400).nullable().optional(),
        })
      )
      .max(2000)
      .optional(),
  }),
  output: z.object({
    as_of: z.date(),
    policy_id: z.guid().nullable(),
    policy_source: z.enum(LICENSE_POLICY_SOURCES),
    distribution_context: z.enum(DISTRIBUTION_CONTEXTS),
    status: z.enum(LICENSE_EVALUATION_STATUSES),
    status_reason: z.enum(EVALUATION_GAPS).nullable(),
    passed: z.boolean(),
    total_components: z.int().min(0),
    without_license: z.int().min(0),
    ecosystems_without_licenses: z.array(untrustedTextSchema),
    document: z
      .object({
        recorded_components: z.int().min(0),
        entries: z.int().min(0),
        not_packages: z.int().min(0),
      })
      .nullable(),
    counts: z.object({
      allow: z.int().min(0),
      warn: z.int().min(0),
      deny: z.int().min(0),
      ignored: z.int().min(0),
    }),
    by_tier: z.object({
      permissive: z.int().min(0),
      weak_copyleft: z.int().min(0),
      strong_copyleft: z.int().min(0),
      network_copyleft: z.int().min(0),
      prohibited: z.int().min(0),
      unknown: z.int().min(0),
    }),
    violations: z.array(evaluatedComponentOutputSchema),
    violations_truncated: z.boolean(),
    matched_ignore_rule_ids: z.array(z.guid()),
    unmatched_active_ignore_rule_ids: z.array(z.guid()),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    if (input.sbom_snapshot_id !== undefined && input.components !== undefined) {
      throw new PanoptesError(
        'invalid_input',
        'send sbom_snapshot_id or components, not both; one of them would be ignored'
      );
    }
    let repo = input.repo ?? null;
    let components: readonly LicenseComponentInput[] = (input.components ?? []).map((c) => ({
      name: c.name,
      version: c.version,
      ecosystem: c.ecosystem ?? null,
      license: c.license,
      path: c.path ?? null,
      stage: input.stage,
    }));
    let read: SbomLicenseRead | null = null;
    let recorded = 0;

    if (input.sbom_snapshot_id !== undefined) {
      const [snap] = await ctx.db<
        { repo: string | null; component_count: number; document: unknown }[]
      >`
        select r.name as repo, s.component_count, s.document
        from sbom_snapshots s
        left join repos r on r.id = s.repo_id
        where s.id = ${input.sbom_snapshot_id}::uuid`;
      if (!snap) throw new PanoptesError('not_found', 'SBOM snapshot not found');
      if (repo !== null && snap.repo !== null && repo.toLowerCase() !== snap.repo.toLowerCase()) {
        throw new PanoptesError('invalid_input', 'the snapshot belongs to another repository');
      }
      repo = snap.repo ?? repo;
      recorded = snap.component_count;
      read = readSbomLicenses(snap.document, input.stage);
      components = read.components;
    }

    const effective = await effectiveLicensePolicy(
      ctx.db,
      { repo, service_id: input.service_id ?? null },
      now
    );
    // An explicit choice previews the context's default tier actions, even for the saved context.
    const policy: LicensePolicyInput =
      input.distribution_context === undefined
        ? effective.policy
        : {
            ...effective.policy,
            distribution_context: input.distribution_context,
            tier_actions: {},
          };

    const partial = read !== null && (read.truncated || read.entries !== recorded);
    const evaluated = evaluateLicensePolicy(components, policy, effective.rules, {
      repo,
      now,
      incomplete: partial,
    });
    // A mistyped name would be judged by the wrong policy.
    const unknownRepo =
      repo !== null && effective.source !== 'repo' && !(await isWatched(ctx.db, repo));
    let gap: EvaluationGap | null;
    if (unknownRepo) gap = 'unknown_repo';
    else if (components.length === 0) {
      if (read?.format === 'unsupported') gap = 'unsupported_document';
      else gap = read !== null || input.components !== undefined ? 'no_components' : 'no_input';
    } else if (evaluated.gap === 'partial_input') {
      gap = read?.truncated === true ? 'document_too_large' : 'component_count_mismatch';
    } else gap = evaluated.gap;
    const violations = [
      ...evaluated.violations.filter((v) => v.action === 'deny'),
      ...evaluated.violations.filter((v) => v.action !== 'deny'),
    ];

    return {
      as_of: now,
      policy_id: effective.policy_id,
      policy_source: effective.source,
      distribution_context: evaluated.distribution_context,
      status: unknownRepo && evaluated.status === 'evaluated' ? 'incomplete' : evaluated.status,
      status_reason: gap,
      passed: evaluated.passed && !unknownRepo,
      total_components: evaluated.total_components,
      without_license: evaluated.without_license,
      ecosystems_without_licenses: evaluated.ecosystems_without_licenses.map((name) =>
        untrusted(name)
      ),
      document:
        read === null
          ? null
          : {
              recorded_components: recorded,
              entries: read.entries,
              not_packages: read.not_packages,
            },
      counts: evaluated.counts,
      by_tier: evaluated.by_tier,
      violations: violations.slice(0, VIOLATIONS_MAX).map((v) => ({
        name: untrusted(v.name),
        version: untrusted(v.version),
        ecosystem: v.ecosystem,
        license: untrusted(v.license),
        deciding_license: untrusted(v.deciding_license),
        tier: v.tier,
        action: v.action,
        matched_ignore_rule_id: v.matched_ignore_rule_id,
        reason: v.reason,
      })),
      violations_truncated: violations.length > VIOLATIONS_MAX,
      matched_ignore_rule_ids: [...evaluated.matched_ignore_rule_ids],
      unmatched_active_ignore_rule_ids: [...evaluated.unmatched_active_ignore_rule_ids],
    };
  },
});

async function isWatched(db: TransactionSql, repo: string): Promise<boolean> {
  const [row] = await db`select 1 from repos where lower(name) = lower(${repo}) limit 1`;
  return row !== undefined;
}

export const licensePolicyCapabilities = [
  licensesPolicyList,
  licensesPolicyUpsert,
  licensesIgnoreList,
  licensesIgnoreUpsert,
  licensesIgnoreRevoke,
  licensesEvaluateSbom,
] as const;
