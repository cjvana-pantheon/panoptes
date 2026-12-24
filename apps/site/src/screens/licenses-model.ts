// What the license policy screen reads, edits and checks before it sends anything.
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
  type LicensePolicyAction,
  type LicensePolicyScope,
  type LicensePolicySource,
  type LicenseTargetStage,
  type LicenseTier,
  isRepoName,
  licenseListEntryProblem,
  licensePatternProblem,
  licenseRulePatternProblem,
} from '@panoptes/core';
import { z } from 'zod';
import type { Tone } from './parity-ui.js';
import { outside } from './workflow-ui.js';

const action = z.enum(LICENSE_POLICY_ACTIONS);
export const policySchema = z
  .object({
    id: z.guid(),
    scope_kind: z.enum(LICENSE_POLICY_SCOPES),
    scope_target: z.string(),
    distribution_context: z.enum(DISTRIBUTION_CONTEXTS),
    permissive_action: action,
    weak_copyleft_action: action,
    strong_copyleft_action: action,
    network_copyleft_action: action,
    prohibited_action: action,
    unknown_action: action,
    allow_licenses: z.array(z.string()),
    deny_licenses: z.array(z.string()),
    first_party_packages: z.array(z.string()),
    active: z.boolean(),
    notes: outside.nullable(),
    updated_at: z.string(),
  })
  .transform(
    ({
      permissive_action: permissive,
      weak_copyleft_action: weak_copyleft,
      strong_copyleft_action: strong_copyleft,
      network_copyleft_action: network_copyleft,
      prohibited_action: prohibited,
      unknown_action: unknown,
      ...policy
    }) => ({
      ...policy,
      tier_actions: {
        permissive,
        weak_copyleft,
        strong_copyleft,
        network_copyleft,
        prohibited,
        unknown,
      },
    })
  );
export type Policy = z.output<typeof policySchema>;
export const policiesSchema = z.object({ items: z.array(policySchema) });

export const ruleSchema = z.object({
  id: z.guid(),
  policy_id: z.guid().nullable(),
  repo_pattern: z.string().nullable(),
  package_pattern: z.string().nullable(),
  ecosystem: z.string().nullable(),
  license_pattern: z.string().nullable(),
  path_pattern: z.string().nullable(),
  target_stage: z.enum(LICENSE_TARGET_STAGES),
  ticket_ref: outside.nullable(),
  rationale: outside,
  approved_by: outside.nullable(),
  expires_at: z.string(),
  revoked_at: z.string().nullable(),
  hit_count: z.int(),
  last_hit_at: z.string().nullable(),
  zero_match_warning: z.boolean(),
});
export type Rule = z.output<typeof ruleSchema>;
export const rulesSchema = z.object({ as_of: z.string(), items: z.array(ruleSchema) });

export const snapshotSchema = z.object({
  id: z.guid(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  image_ref: z.string().nullable(),
  format: z.string(),
  generator: z.string(),
  component_count: z.int(),
  created_at: z.string(),
});
export type Snapshot = z.output<typeof snapshotSchema>;
export const serviceSchema = z.object({ id: z.guid(), name: outside });

const tierCounts = z.record(z.enum(LICENSE_TIERS), z.int());
export const evaluationSchema = z.object({
  policy_source: z.enum(LICENSE_POLICY_SOURCES),
  distribution_context: z.enum(DISTRIBUTION_CONTEXTS),
  status: z.enum(LICENSE_EVALUATION_STATUSES),
  status_reason: z.string().nullable(),
  passed: z.boolean(),
  total_components: z.int(),
  without_license: z.int(),
  ecosystems_without_licenses: z.array(outside),
  counts: z.object({ allow: z.int(), warn: z.int(), deny: z.int(), ignored: z.int() }),
  by_tier: tierCounts,
  violations: z.array(
    z.object({
      name: outside,
      version: outside,
      ecosystem: z.string().nullable(),
      license: outside,
      deciding_license: outside,
      tier: z.enum(LICENSE_TIERS),
      action: z.enum(['allow', 'warn', 'deny', 'ignored']),
      reason: z.string(),
    })
  ),
  violations_truncated: z.boolean(),
});
export type Evaluation = z.output<typeof evaluationSchema>;

export const TIER_TEXT: Record<LicenseTier, { title: string; examples: string }> = {
  permissive: { title: 'Permissive', examples: 'MIT, Apache-2.0, BSD' },
  weak_copyleft: { title: 'Weak copyleft', examples: 'LGPL, MPL, EPL' },
  strong_copyleft: { title: 'Strong copyleft', examples: 'GPL, EUPL, OSL' },
  network_copyleft: { title: 'Network copyleft', examples: 'AGPL, RPL, CPAL' },
  prohibited: { title: 'Not open source', examples: 'SSPL, BUSL, Commons Clause' },
  unknown: { title: 'Unknown', examples: 'No license, or one that is not recognized' },
};
export const ACTION_TEXT: Record<LicensePolicyAction | 'ignored', string> = {
  allow: 'Allow',
  warn: 'Needs review',
  deny: 'Deny',
  ignored: 'Waived',
};
export const ACTION_TONE: Record<LicensePolicyAction | 'ignored', Tone> = {
  allow: 'go',
  warn: 'warn',
  deny: 'stop',
  ignored: 'neutral',
};
export const CONTEXT_TEXT: Record<DistributionContext, string> = {
  saas_internal: 'Hosted service',
  distributed_customer: 'Shipped to customers',
  open_source_library: 'Published open source',
  internal_only: 'Internal use only',
};
export const SOURCE_TEXT: Record<LicensePolicySource, string> = {
  service: 'Service policy',
  repo: 'Repository policy',
  org: 'Organization policy',
  built_in: 'Built-in policy',
};
export const SCOPE_TEXT: Record<LicensePolicyScope, string> = {
  org: 'Organization',
  repo: 'Repository',
  service: 'Service',
};
export const STAGE_TEXT: Record<LicenseTargetStage, string> = {
  all: 'Code and running software',
  code: 'Code only',
  runtime: 'Running software only',
};
const GAP_TEXT: Record<string, string> = {
  no_input: 'There was nothing to check.',
  unknown_repo: 'Panoptes does not watch this repository and has no policy for it.',
  unsupported_document: 'This document is not a CycloneDX or SPDX 2 list of packages.',
  no_components: 'The document lists no packages.',
  no_license_data: 'No package in the list has a license.',
  component_count_mismatch: 'The stored document does not hold every package it was saved with.',
  document_too_large: 'The document is too large to read in full.',
  ecosystem_without_licenses: 'No package of at least one ecosystem has a license.',
  mostly_without_license: 'More packages lack a license than have one.',
};
export const gapText = (reason: string | null): string =>
  reason === null ? '' : (GAP_TEXT[reason] ?? 'The check did not cover the whole list.');

export const BUILT_IN_ACTIONS =
  DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[BUILT_IN_LICENSE_POLICY.distribution_context];

export interface PolicyDraft {
  readonly scope_kind: LicensePolicyScope;
  readonly scope_target: string;
  readonly distribution_context: DistributionContext;
  readonly tier_actions: Record<LicenseTier, LicensePolicyAction>;
  readonly allow: string;
  readonly deny: string;
  readonly first_party: string;
  readonly active: boolean;
  readonly notes: string;
}

/** The stored policy, or a new one that starts where the server would start it. */
export function policyDraft(stored: Policy | null, org: Policy | null): PolicyDraft {
  const base = stored ?? (org?.active === true ? org : null);
  const context = base?.distribution_context ?? BUILT_IN_LICENSE_POLICY.distribution_context;
  return {
    scope_kind: stored?.scope_kind ?? 'org',
    scope_target: stored?.scope_target ?? '*',
    distribution_context: context,
    tier_actions: { ...DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[context], ...base?.tier_actions },
    allow: (base?.allow_licenses ?? []).join('\n'),
    deny: (base?.deny_licenses ?? []).join('\n'),
    first_party: (base?.first_party_packages ?? []).join('\n'),
    active: stored?.active ?? true,
    notes: stored?.notes?.text ?? '',
  };
}

/** Moves the actions that sat at the old use's defaults to the new one's, as the server does. */
export function withContext(draft: PolicyDraft, next: DistributionContext): PolicyDraft {
  const before = DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[draft.distribution_context];
  const after = DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[next];
  const moved = LICENSE_TIERS.map((tier) => [
    tier,
    draft.tier_actions[tier] === before[tier] ? after[tier] : draft.tier_actions[tier],
  ]);
  return {
    ...draft,
    distribution_context: next,
    tier_actions: Object.fromEntries(moved) as PolicyDraft['tier_actions'],
  };
}

/** One entry per line. A comma can be part of a license name, so it does not separate entries. */
export const entriesOf = (text: string): string[] => [
  ...new Set(
    text
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '')
  ),
];

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1) + '.';
const firstProblem = (
  text: string,
  longest: number,
  problemOf: (entry: string) => string | null
): string | undefined => {
  const entries = entriesOf(text);
  if (entries.length > 100) return 'Use at most 100 entries.';
  for (const entry of entries) {
    const problem =
      entry.length > longest ? `use at most ${String(longest)} characters` : problemOf(entry);
    if (problem !== null) return `"${entry.slice(0, 60)}": ${sentence(problem)}`;
  }
  return undefined;
};

export type Problems<Field extends string> = Partial<Record<Field, string>>;
const problems = <Field extends string>(
  found: Record<Field, string | undefined>
): Problems<Field> =>
  Object.fromEntries(
    Object.entries(found).filter(([, problem]) => problem !== undefined)
  ) as Problems<Field>;

export type PolicyField = 'scope_target' | 'allow' | 'deny' | 'first_party';
export function policyProblems(
  draft: PolicyDraft,
  taken: readonly Pick<Policy, 'scope_kind' | 'scope_target'>[]
): Problems<PolicyField> {
  const target = draft.scope_target.trim();
  const exists = taken.some(
    (policy) =>
      policy.scope_kind === draft.scope_kind &&
      policy.scope_target.toLowerCase() === target.toLowerCase()
  );
  let scope: string | undefined;
  if (exists) scope = 'A policy is already stored for this. Edit that one instead.';
  else if (draft.scope_kind === 'service' && target === '') scope = 'Choose a service.';
  else if (draft.scope_kind === 'repo' && !isRepoName(target))
    scope = 'Use a repository name such as acme/shop.';
  return problems({
    scope_target: scope,
    allow: firstProblem(draft.allow, 100, (entry) => licenseListEntryProblem(entry, 'allow')),
    deny: firstProblem(draft.deny, 100, (entry) => licenseListEntryProblem(entry, 'deny')),
    first_party: firstProblem(
      draft.first_party,
      200,
      (entry) =>
        licensePatternProblem(entry) ??
        (/[a-z0-9]/i.test(entry) ? null : 'name packages, not every package')
    ),
  });
}

/** Every field, so what is stored is what the form showed. */
export const policyInput = (draft: PolicyDraft) => ({
  scope_kind: draft.scope_kind,
  scope_target: draft.scope_target.trim(),
  distribution_context: draft.distribution_context,
  permissive_action: draft.tier_actions.permissive,
  weak_copyleft_action: draft.tier_actions.weak_copyleft,
  strong_copyleft_action: draft.tier_actions.strong_copyleft,
  network_copyleft_action: draft.tier_actions.network_copyleft,
  prohibited_action: draft.tier_actions.prohibited,
  unknown_action: draft.tier_actions.unknown,
  allow_licenses: entriesOf(draft.allow),
  deny_licenses: entriesOf(draft.deny),
  first_party_packages: entriesOf(draft.first_party),
  active: draft.active,
  notes: draft.notes.trim() || null,
});

export const RULE_PATTERNS = [
  'package_pattern',
  'license_pattern',
  'ecosystem',
  'repo_pattern',
  'path_pattern',
] as const;
export type RulePattern = (typeof RULE_PATTERNS)[number];
export const RULE_PATTERN_TEXT: Record<RulePattern, string> = {
  package_pattern: 'Package',
  license_pattern: 'License',
  ecosystem: 'Ecosystem',
  repo_pattern: 'Repository',
  path_pattern: 'Path',
};
export type RuleDraft = Record<RulePattern | 'rationale' | 'ticket_ref' | 'approved_by', string> & {
  readonly target_stage: LicenseTargetStage;
  readonly policy_id: string;
  /** A local calendar day; the rule holds until that day ends. */
  readonly expires_on: string;
};

const pad = (value: number) => String(value).padStart(2, '0');
export function dayFrom(now: Date, days: number): string {
  const day = new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
  return `${String(day.getFullYear())}-${pad(day.getMonth() + 1)}-${pad(day.getDate())}`;
}
export const lastRuleDay = (now: Date): string => dayFrom(now, LICENSE_IGNORE_RULE_MAX_DAYS - 1);
export const endOfDay = (day: string): Date => new Date(`${day}T23:59:59`);

export const ruleDraft = (now: Date): RuleDraft => ({
  package_pattern: '',
  license_pattern: '',
  ecosystem: '',
  repo_pattern: '',
  path_pattern: '',
  rationale: '',
  ticket_ref: '',
  approved_by: '',
  target_stage: 'all',
  policy_id: '',
  expires_on: dayFrom(now, LICENSE_IGNORE_RULE_DEFAULT_DAYS),
});

export type RuleField = RulePattern | 'rationale' | 'expires_on' | 'scope';
export function ruleProblems(draft: RuleDraft, now: Date): Problems<RuleField> {
  const pattern = (name: RulePattern) => {
    const value = draft[name].trim();
    const problem = value === '' ? null : licensePatternProblem(value);
    return problem === null ? undefined : sentence(problem);
  };
  const license = draft.license_pattern.trim();
  const expression = license === '' ? null : licenseRulePatternProblem(license);
  const day = /^\d{4}-\d{2}-\d{2}$/.test(draft.expires_on) ? draft.expires_on : null;
  const inRange = day !== null && day >= dayFrom(now, 0) && day <= lastRuleDay(now);
  return problems({
    package_pattern: pattern('package_pattern'),
    ecosystem: pattern('ecosystem'),
    repo_pattern: pattern('repo_pattern'),
    path_pattern: pattern('path_pattern'),
    license_pattern:
      pattern('license_pattern') ?? (expression === null ? undefined : sentence(expression)),
    scope: RULE_PATTERNS.some((name) => /[a-z0-9]/i.test(draft[name]))
      ? undefined
      : 'Name at least one package, license, ecosystem, repository or path.',
    rationale:
      draft.rationale.trim().length < 3 ? 'Say why this license is acceptable here.' : undefined,
    expires_on: inRange
      ? undefined
      : `Choose a day from today to ${String(LICENSE_IGNORE_RULE_MAX_DAYS - 1)} days ahead.`,
  });
}

export function ruleInput(draft: RuleDraft) {
  const given = (value: string) => value.trim() || null;
  return {
    package_pattern: given(draft.package_pattern),
    license_pattern: given(draft.license_pattern),
    ecosystem: given(draft.ecosystem),
    repo_pattern: given(draft.repo_pattern),
    path_pattern: given(draft.path_pattern),
    target_stage: draft.target_stage,
    policy_id: draft.policy_id || null,
    rationale: draft.rationale.trim(),
    ticket_ref: given(draft.ticket_ref),
    approved_by: given(draft.approved_by),
    expires_at: endOfDay(draft.expires_on).toISOString(),
  };
}

export type RuleState = 'active' | 'expired' | 'revoked';
export function ruleState(rule: Pick<Rule, 'revoked_at' | 'expires_at'>, asOf: string): RuleState {
  if (rule.revoked_at !== null) return 'revoked';
  return Date.parse(rule.expires_at) <= Date.parse(asOf) ? 'expired' : 'active';
}

/** Which part of the policy decided, and which license when a package names several. */
export function whyText(
  row: Pick<Evaluation['violations'][number], 'license' | 'deciding_license' | 'tier' | 'reason'>
): string {
  const listed = row.reason === 'on the deny list of the policy';
  const why = listed ? 'On the deny list' : `Policy for ${TIER_TEXT[row.tier].title.toLowerCase()}`;
  const several = row.license.text !== '' && row.deciding_license.text !== row.license.text;
  return several ? `${why}, because of ${row.deciding_license.text}` : why;
}

export interface Verdict {
  readonly tone: Tone;
  readonly title: string;
  readonly detail: string;
}
/** Only a whole evaluation with nothing denied reads as a pass. */
export function verdictOf(result: Evaluation): Verdict {
  const denied = result.counts.deny;
  const deniedText = `${String(denied)} ${denied === 1 ? 'package is' : 'packages are'} denied.`;
  if (result.status === 'not_run')
    return { tone: 'neutral', title: 'Not checked', detail: gapText(result.status_reason) };
  if (result.status === 'incomplete')
    return {
      tone: denied > 0 ? 'stop' : 'warn',
      title: 'Incomplete, not a pass',
      detail: [gapText(result.status_reason), denied > 0 ? deniedText : ''].join(' ').trim(),
    };
  if (!result.passed) return { tone: 'stop', title: 'Denied', detail: deniedText };
  return {
    tone: result.counts.warn > 0 ? 'warn' : 'go',
    title: result.counts.warn > 0 ? 'Allowed, with packages to review' : 'Allowed',
    detail:
      result.counts.warn > 0
        ? `${String(result.counts.warn)} of ${String(result.total_components)} need a review.`
        : `Every license in the list is allowed (${String(result.total_components)} checked).`,
  };
}
