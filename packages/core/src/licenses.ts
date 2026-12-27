// Distribution-aware license policy: which action a component's licenses get, the scoped ignore
// rules that waive one, and the license facts read out of CycloneDX and SPDX documents. The names
// and tiers themselves are in license-names.ts.
import { z } from 'zod';
import {
  type LicenseLeaf,
  type LicenseNode,
  type LicenseTier,
  TIER_RISK_ORDER,
  isUnversionedFamily,
  leafName,
  licenseLeaves,
  licenseNameToId,
  licensesNamedIn,
  namesNoLicense,
  parseLicense,
  tierOfLeaf,
  tierOfLicense,
  withMeanings,
} from './license-names.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export * from './license-names.js';

export const LICENSE_POLICY_ACTIONS = ['allow', 'warn', 'deny'] as const;
export type LicensePolicyAction = (typeof LICENSE_POLICY_ACTIONS)[number];

export const DISTRIBUTION_CONTEXTS = [
  'saas_internal',
  'distributed_customer',
  'open_source_library',
  'internal_only',
] as const;
export type DistributionContext = (typeof DISTRIBUTION_CONTEXTS)[number];

export const LICENSE_POLICY_SCOPES = ['org', 'repo', 'service'] as const;
export type LicensePolicyScope = (typeof LICENSE_POLICY_SCOPES)[number];

export const LICENSE_TARGET_STAGES = ['all', 'code', 'runtime'] as const;
export type LicenseTargetStage = (typeof LICENSE_TARGET_STAGES)[number];

/** `not_run`: nothing was read. `incomplete`: some of it is known to be missing. Neither passes. */
export const LICENSE_EVALUATION_STATUSES = ['evaluated', 'incomplete', 'not_run'] as const;
export type LicenseEvaluationStatus = (typeof LICENSE_EVALUATION_STATUSES)[number];

/** Why an evaluation is not whole: what was not there to read, or what the caller left out. */
export const LICENSE_EVALUATION_GAPS = [
  'no_license_data',
  'partial_input',
  'ecosystem_without_licenses',
  'mostly_without_license',
] as const;
export type LicenseEvaluationGap = (typeof LICENSE_EVALUATION_GAPS)[number];

const ACTION_SEVERITY_ORDER: Readonly<Record<LicensePolicyAction, number>> = Object.freeze({
  allow: 0,
  warn: 1,
  deny: 2,
});

export type LicenseTierActions = Readonly<Record<LicenseTier, LicensePolicyAction>>;

export const DEFAULT_LICENSE_ACTIONS_BY_CONTEXT: Readonly<
  Record<DistributionContext, LicenseTierActions>
> = Object.freeze({
  saas_internal: {
    permissive: 'allow',
    weak_copyleft: 'allow',
    strong_copyleft: 'allow',
    network_copyleft: 'deny',
    prohibited: 'deny',
    unknown: 'warn',
  },
  distributed_customer: {
    permissive: 'allow',
    weak_copyleft: 'warn',
    strong_copyleft: 'deny',
    network_copyleft: 'deny',
    prohibited: 'deny',
    unknown: 'warn',
  },
  open_source_library: {
    permissive: 'allow',
    weak_copyleft: 'warn',
    strong_copyleft: 'deny',
    network_copyleft: 'deny',
    prohibited: 'deny',
    unknown: 'warn',
  },
  internal_only: {
    permissive: 'allow',
    weak_copyleft: 'allow',
    strong_copyleft: 'allow',
    network_copyleft: 'warn',
    prohibited: 'deny',
    unknown: 'warn',
  },
});

/** The longest an ignore rule may run before someone has to decide again. */
export const LICENSE_IGNORE_RULE_MAX_DAYS = 365;
export const LICENSE_IGNORE_RULE_DEFAULT_DAYS = 90;

/** Where an effective policy came from; `built_in` when none is stored. */
export const LICENSE_POLICY_SOURCES = ['service', 'repo', 'org', 'built_in'] as const;
export type LicensePolicySource = (typeof LICENSE_POLICY_SOURCES)[number];

/** Simple safe glob matcher supporting `*` and `?` without backtracking regex risk. */
export function matchLicenseGlob(pattern: string, value: string): boolean {
  const p = pattern.trim().toLowerCase();
  const v = value.trim().toLowerCase();
  if (p === '') return false;
  if (p === '*') return true;
  let pi = 0;
  let vi = 0;
  let starPi = -1;
  let starVi = 0;
  while (vi < v.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === v[vi])) {
      pi += 1;
      vi += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starPi = pi;
      starVi = vi;
      pi += 1;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      starVi += 1;
      vi = starVi;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi += 1;
  return pi === p.length;
}

export interface LicenseComponentInput {
  readonly name: string;
  readonly version: string;
  readonly ecosystem?: string | null;
  /** One license field: an SPDX expression, a name, a URL or prose. */
  readonly license: string | null;
  /** Every license declared, when there are several; each is read on its own and all of them bind. */
  readonly licenses?: readonly string[];
  /** What the document says its LicenseRefs stand for, by lower-case id. */
  readonly meanings?: ReadonlyMap<string, readonly string[]>;
  readonly path?: string | null;
  /** Every location the component was found at, when more than one is known. */
  readonly paths?: readonly string[];
  readonly stage?: 'code' | 'runtime';
}

export interface LicensePolicyInput {
  readonly distribution_context: DistributionContext;
  readonly tier_actions: Partial<LicenseTierActions>;
  readonly allow_licenses: readonly string[];
  readonly deny_licenses: readonly string[];
  /** Name globs of the organisation's own packages, which may be unlicensed. */
  readonly first_party_packages?: readonly string[];
}

/**
 * The policy where none is stored: the context that restricts the most, so a repository nobody
 * configured is reported on rather than passed. The desk, the scanner and the CI gate share it.
 */
export const BUILT_IN_LICENSE_POLICY: LicensePolicyInput = Object.freeze({
  distribution_context: 'distributed_customer',
  tier_actions: {},
  allow_licenses: [],
  deny_licenses: [],
  first_party_packages: [],
});

export interface LicenseIgnoreRuleInput {
  readonly id: string;
  readonly repo_pattern: string | null;
  readonly package_pattern: string | null;
  readonly ecosystem: string | null;
  readonly license_pattern: string | null;
  readonly path_pattern: string | null;
  readonly target_stage: LicenseTargetStage;
  readonly expires_at: Date | null;
  readonly revoked_at: Date | null;
}

export interface EvaluatedLicenseComponent {
  readonly name: string;
  readonly version: string;
  readonly ecosystem: string | null;
  readonly license: string;
  /** The one license the action came from, as SPDX writes it. */
  readonly deciding_license: string;
  readonly tier: LicenseTier;
  readonly action: LicensePolicyAction | 'ignored';
  readonly matched_ignore_rule_id: string | null;
  readonly reason: string;
}

export interface LicensePolicyEvaluation {
  readonly distribution_context: DistributionContext;
  readonly status: LicenseEvaluationStatus;
  readonly gap: LicenseEvaluationGap | null;
  readonly passed: boolean;
  readonly total_components: number;
  /** Components that name no license at all. */
  readonly without_license: number;
  /** Ecosystems none of whose components had a license, as when the source doesn't cover them. */
  readonly ecosystems_without_licenses: readonly string[];
  readonly counts: Readonly<Record<LicensePolicyAction | 'ignored', number>>;
  readonly by_tier: Readonly<Record<LicenseTier, number>>;
  readonly violations: readonly EvaluatedLicenseComponent[];
  readonly components: readonly EvaluatedLicenseComponent[];
  readonly matched_ignore_rule_ids: readonly string[];
  /** Rules in force for this repository and stage that matched nothing here. */
  readonly unmatched_active_ignore_rule_ids: readonly string[];
}

const ECOSYSTEM_ALIASES: Readonly<Record<string, string>> = {
  'crates.io': 'cargo',
  go: 'golang',
  packagist: 'composer',
  rubygems: 'gem',
  debian: 'deb',
  ubuntu: 'deb',
  alpine: 'apk',
  'red hat': 'rpm',
  'rocky linux': 'rpm',
  almalinux: 'rpm',
};

/** One name per ecosystem: package URL types, OSV's names and registry names all differ. */
export function normalizeLicenseEcosystem(ecosystem: string): string {
  const name = ecosystem.trim().toLowerCase().split(':')[0]!;
  return ECOSYSTEM_ALIASES[name] ?? name;
}

const withoutSuffix = (id: string): string =>
  id.toLowerCase().replace(/(?:-(?:only|or-later))?\+?$/, '');

interface LicenseEntry {
  readonly text: string;
  readonly glob: string;
  /** The entry's canonical id, when it isn't a glob. */
  readonly id: string | null;
  readonly exception: string | null;
}

function licenseEntry(entry: string): LicenseEntry {
  const text = entry.trim();
  const at = text.search(/\swith\s/i);
  const name = at === -1 ? text : text.slice(0, at).trimEnd();
  const node = /[*?]/.test(entry) ? null : licenseNameToId(name);
  return {
    text,
    glob: name,
    id: node?.id ?? null,
    exception: node?.exception ?? (at === -1 ? null : text.slice(at + ' with '.length).trim()),
  };
}

/**
 * Whether a glob takes in a license that a name holds and leaves out a strictest one, as `GPL-*`
 * does with "GPL-3.0-SSPL-1.0". A glob that takes in none was written for the name itself.
 */
function coversOnlyPart(glob: string, leaf: LicenseLeaf): boolean {
  const named = licensesNamedIn(leaf).map((license) => ({
    risk: TIER_RISK_ORDER[tierOfLeaf(license)],
    covered: (isUnversionedFamily(license.id) ? [license.id, `${license.id}-`] : [license.id]).some(
      (id) => matchLicenseGlob(glob, id)
    ),
  }));
  const strictest = Math.max(...named.map(({ risk }) => risk));
  return (
    named.some(({ covered }) => covered) &&
    named.some(({ risk, covered }) => risk === strictest && !covered)
  );
}

/**
 * Whether an allow-list or ignore-rule entry covers a leaf: the same license under any name for
 * it, or a glob over its id. An entry with no WITH clause never covers an id that has one, since
 * the clause can add a restriction, and a glob covers a name that holds several licenses only with
 * the strictest of them; `*` alone covers everything.
 */
function entryCovers(entry: LicenseEntry, leaf: LicenseLeaf): boolean {
  if (entry.glob === '*' && entry.exception === null) return true;
  if (leaf.kind === 'text') {
    return matchLicenseGlob(entry.text, leafName(leaf)) && !coversOnlyPart(entry.text, leaf);
  }
  if (entry.exception === null) {
    if (leaf.exception !== null) return false;
  } else if (leaf.exception === null || !matchLicenseGlob(entry.exception, leaf.exception)) {
    return false;
  }
  if (entry.id !== null) return entry.id.toLowerCase() === leaf.id.toLowerCase();
  return (
    (matchLicenseGlob(entry.glob, leaf.id) || matchLicenseGlob(entry.glob, leaf.written)) &&
    !coversOnlyPart(entry.glob, leaf)
  );
}

/**
 * Whether a deny-list entry covers a leaf. Wider than an allow entry on purpose: one id denies its
 * whole version (-only, -or-later, `+`, with or without an exception), and a license named with no
 * version is denied by an entry for any version of it.
 */
function entryDenies(entry: LicenseEntry, leaf: LicenseLeaf): boolean {
  if (leaf.kind === 'text') return matchLicenseGlob(entry.text, leafName(leaf));
  if (entry.exception !== null) {
    if (leaf.exception === null || !matchLicenseGlob(entry.exception, leaf.exception)) return false;
  } else if (leaf.exception !== null && matchLicenseGlob(entry.id ?? entry.glob, leaf.exception)) {
    return true;
  }
  const held = withoutSuffix(leaf.id);
  if (entry.id === null) {
    return [leaf.id, leaf.written, ...(isUnversionedFamily(held) ? [`${held}-`] : [])].some(
      (name) => matchLicenseGlob(entry.glob, name)
    );
  }
  const wanted = withoutSuffix(entry.id);
  return (
    wanted === held ||
    (isUnversionedFamily(held) && wanted.startsWith(`${held}-`)) ||
    (isUnversionedFamily(wanted) && held.startsWith(`${wanted}-`))
  );
}

/**
 * Why a policy can't use a pattern or a name, or null when it can. The CI gate's script carries
 * printable ASCII only, and the scanner and the gate must judge by the same policy.
 */
export function licensePatternProblem(pattern: string): string | null {
  return /^[\x20-\x7e]+$/.test(pattern) ? null : 'use printable ASCII characters only';
}

/**
 * Why a policy list can't use an entry, or null when it can. An entry names one license: an id,
 * an alias, a LicenseRef, or the exact text a registry records. Only a deny list takes globs.
 */
export function licenseListEntryProblem(entry: string, list: 'allow' | 'deny'): string | null {
  const unusable = licensePatternProblem(entry);
  if (unusable !== null) {
    return list === 'deny' ? `${unusable}, with ? for any other character` : unusable;
  }
  if (/[*?]/.test(entry)) {
    if (list === 'allow') return 'an allow list takes exact licenses, not globs';
    return /[A-Za-z0-9]/.test(entry) ? null : 'a glob must hold part of a license id';
  }
  if (namesNoLicense(entry)) return 'the entry names no license; use the unknown tier action';
  const node = parseLicense(entry);
  return node.kind === 'and' || node.kind === 'or'
    ? 'an entry names one license, not an expression'
    : null;
}

/** Why an ignore rule can't use a license pattern, or null when it can. */
export function licenseRulePatternProblem(pattern: string): string | null {
  const node = parseLicense(pattern.replace(/[*?]/g, ''));
  return / (?:AND|OR) /i.test(pattern) || node.kind === 'and' || node.kind === 'or'
    ? 'a license pattern names one license, not an expression; add a rule for each'
    : null;
}

interface LeafVerdict {
  readonly leaf: LicenseLeaf;
  readonly tier: LicenseTier;
  readonly action: LicensePolicyAction;
  readonly basis: 'tier' | 'deny_list' | 'allow_list' | 'first_party' | 'ignored';
}
interface NodeVerdict {
  readonly action: LicensePolicyAction;
  /** The licenses that bind: every part of an AND, the chosen branch of an OR. */
  readonly leaves: readonly LeafVerdict[];
}

function judgeNode(node: LicenseNode, judge: (leaf: LicenseLeaf) => LeafVerdict): NodeVerdict {
  if (node.kind === 'id' || node.kind === 'text') {
    const verdict = judge(node);
    return { action: verdict.action, leaves: [verdict] };
  }
  const parts = node.parts.map((part) => judgeNode(part, judge));
  const rank = (verdict: NodeVerdict): number => ACTION_SEVERITY_ORDER[verdict.action];
  if (node.kind === 'and') {
    const worst = parts.reduce((a, b) => (rank(b) > rank(a) ? b : a));
    return { action: worst.action, leaves: parts.flatMap((part) => part.leaves) };
  }
  const risks = node.parts.map((part) => TIER_RISK_ORDER[tierOfLicense(part)]);
  let best = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const step = rank(parts[i]!) - rank(parts[best]!) || risks[i]! - risks[best]!;
    if (step < 0) best = i;
  }
  return parts[best]!;
}

/** Among equal actions a license proven restricted explains it better than one nobody recognised. */
const EXPLAINS: Readonly<Record<LicenseTier, number>> = { ...TIER_RISK_ORDER, unknown: 0.5 };
function decidingLeaf(verdict: NodeVerdict): LeafVerdict {
  return verdict.leaves
    .filter((leaf) => leaf.action === verdict.action)
    .reduce((a, b) => (EXPLAINS[b.tier] > EXPLAINS[a.tier] ? b : a));
}

interface CompiledRule {
  readonly rule: LicenseIgnoreRuleInput;
  readonly license: LicenseEntry | null;
}

function ruleInForce(
  rule: LicenseIgnoreRuleInput,
  repo: string | null,
  stage: 'code' | 'runtime',
  now: Date
): boolean {
  if (rule.revoked_at !== null) return false;
  if (rule.expires_at !== null && rule.expires_at.getTime() <= now.getTime()) return false;
  if (rule.target_stage !== 'all' && rule.target_stage !== stage) return false;
  return rule.repo_pattern === null || (repo !== null && matchLicenseGlob(rule.repo_pattern, repo));
}

/** Whether a rule's package, ecosystem and path criteria all hold for a component. */
function ruleCoversComponent(
  rule: LicenseIgnoreRuleInput,
  component: Omit<LicenseComponentInput, 'license' | 'licenses'>
): boolean {
  if (rule.package_pattern !== null && !matchLicenseGlob(rule.package_pattern, component.name)) {
    return false;
  }
  if (
    rule.ecosystem !== null &&
    (!component.ecosystem ||
      normalizeLicenseEcosystem(rule.ecosystem) !== normalizeLicenseEcosystem(component.ecosystem))
  ) {
    return false;
  }
  if (rule.path_pattern === null) return true;
  // A copy of the package outside the ignored path still ships.
  const paths = component.paths ?? (component.path ? [component.path] : []);
  return paths.length > 0 && paths.every((path) => matchLicenseGlob(rule.path_pattern!, path));
}

export type LicenseEvaluator = (component: LicenseComponentInput) => {
  readonly row: EvaluatedLicenseComponent;
  /** Every rule in force that covers a license the policy didn't allow. */
  readonly matched: readonly string[];
  /** Whether there was a license to judge, or someone decided about the package without one. */
  readonly answered: boolean;
};

export interface LicenseRuleScope {
  readonly repo?: string | null;
  readonly now?: Date;
}

/** Judges components one at a time against one policy and its ignore rules. */
export function licenseEvaluator(
  policy: LicensePolicyInput,
  ignoreRules: readonly LicenseIgnoreRuleInput[] = [],
  scope: LicenseRuleScope = {}
): LicenseEvaluator {
  const now = scope.now ?? new Date();
  const repo = scope.repo ?? null;
  const actions: LicenseTierActions = {
    ...DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[policy.distribution_context],
    ...Object.fromEntries(
      Object.entries(policy.tier_actions).filter(([, action]) => action !== undefined)
    ),
  };
  const denied = policy.deny_licenses.map(licenseEntry);
  const allowed = policy.allow_licenses.map(licenseEntry);
  const firstParty = policy.first_party_packages ?? [];
  const compile = (stage: 'code' | 'runtime'): CompiledRule[] =>
    ignoreRules
      .filter((rule) => ruleInForce(rule, repo, stage, now))
      .map((rule) => ({
        rule,
        license: rule.license_pattern === null ? null : licenseEntry(rule.license_pattern),
      }));
  const rules = { code: compile('code'), runtime: compile('runtime') };

  const judge = (leaf: LicenseLeaf, own: boolean): LeafVerdict => {
    const tier = tierOfLeaf(leaf);
    if (denied.length > 0) {
      const named = [leaf, ...licensesNamedIn(leaf)];
      if (denied.some((entry) => named.some((license) => entryDenies(entry, license))))
        return { leaf, tier, action: 'deny', basis: 'deny_list' };
    }
    if (allowed.some((entry) => entryCovers(entry, leaf)))
      return { leaf, tier, action: 'allow', basis: 'allow_list' };
    if (own && (tier === 'unknown' || /^(?:UNLICENSED|PROPRIETARY)$/.test(leafName(leaf))))
      return { leaf, tier, action: 'allow', basis: 'first_party' };
    return { leaf, tier, action: actions[tier], basis: 'tier' };
  };

  return (component) => {
    const parsed = parseLicense(component.licenses ?? component.license);
    const node =
      component.meanings === undefined ? parsed : withMeanings(parsed, component.meanings);
    const named = !(component.licenses ?? [component.license]).every(namesNoLicense);
    const own = firstParty.some((glob) => matchLicenseGlob(glob, component.name));
    const plain = judgeNode(node, (leaf) => judge(leaf, own));
    const deciding = decidingLeaf(plain);
    const row = {
      name: component.name,
      version: component.version,
      ecosystem: component.ecosystem ?? null,
      license: component.license?.trim() || component.licenses?.join(' AND ') || 'UNKNOWN',
      deciding_license: leafName(deciding.leaf),
      tier: deciding.tier,
      action: plain.action,
      matched_ignore_rule_id: null,
      reason:
        deciding.basis === 'deny_list'
          ? 'on the deny list of the policy'
          : deciding.basis === 'allow_list'
            ? 'on the allow list of the policy'
            : deciding.basis === 'first_party'
              ? 'unlicensed first-party package'
              : `${deciding.tier} under ${policy.distribution_context} policy`,
    };
    const answered = named || deciding.basis === 'first_party';
    if (plain.action === 'allow') return { row, matched: [], answered };

    const objections = licenseLeaves(node).filter((leaf) => judge(leaf, own).action !== 'allow');
    const matching = rules[component.stage ?? 'code'].filter(
      ({ rule, license }) =>
        ruleCoversComponent(rule, component) &&
        (license === null || objections.some((leaf) => entryCovers(license, leaf)))
    );
    if (matching.length === 0) return { row, matched: [], answered };
    const matched = matching.map(({ rule }) => rule.id);
    const waived = judgeNode(node, (leaf) => {
      const verdict = judge(leaf, own);
      return verdict.action !== 'allow' &&
        matching.some(({ license }) => license === null || entryCovers(license, leaf))
        ? { ...verdict, action: 'allow', basis: 'ignored' }
        : verdict;
    });
    if (waived.action !== 'allow') {
      const left = decidingLeaf(waived);
      return {
        row: {
          ...row,
          deciding_license: leafName(left.leaf),
          tier: left.tier,
          action: waived.action,
          reason:
            left.basis === 'deny_list'
              ? 'on the deny list of the policy'
              : `${left.tier} under ${policy.distribution_context} policy`,
        },
        matched,
        answered,
      };
    }
    const used =
      matching.find(({ license }) => license === null || entryCovers(license, deciding.leaf)) ??
      matching[0]!;
    return {
      row: {
        ...row,
        action: 'ignored',
        matched_ignore_rule_id: used.rule.id,
        reason: `Suppressed by scoped ignore rule ${used.rule.id}`,
      },
      matched,
      answered: true,
    };
  };
}

/**
 * The rules in force for a repository and stage. With `component`, only those whose package,
 * ecosystem and path criteria it meets, which is what a component nobody could read may have hit.
 */
export function licenseRulesInForce(
  ignoreRules: readonly LicenseIgnoreRuleInput[],
  stage: 'code' | 'runtime',
  scope: LicenseRuleScope = {},
  component?: Omit<LicenseComponentInput, 'license' | 'licenses'>
): string[] {
  const now = scope.now ?? new Date();
  return ignoreRules
    .filter(
      (rule) =>
        ruleInForce(rule, scope.repo ?? null, stage, now) &&
        (component === undefined || ruleCoversComponent(rule, component))
    )
    .map((rule) => rule.id);
}

/**
 * Evaluates SBOM or lockfile components against a policy and its scoped ignore rules. It does not
 * pass when it judged nothing, when the caller knows the list is partial, when no component of one
 * ecosystem had a license, or when more components lack one than have one. A component without a
 * license counts as judged when an ignore rule waives it or it is a first-party package.
 */
export function evaluateLicensePolicy(
  components: readonly LicenseComponentInput[],
  policy: LicensePolicyInput,
  ignoreRules: readonly LicenseIgnoreRuleInput[] = [],
  options: LicenseRuleScope & { readonly incomplete?: boolean } = {}
): LicensePolicyEvaluation {
  const evaluate = licenseEvaluator(policy, ignoreRules, options);
  const counts: Record<LicensePolicyAction | 'ignored', number> = {
    allow: 0,
    warn: 0,
    deny: 0,
    ignored: 0,
  };
  const byTier: Record<LicenseTier, number> = {
    permissive: 0,
    weak_copyleft: 0,
    strong_copyleft: 0,
    network_copyleft: 0,
    prohibited: 0,
    unknown: 0,
  };
  const matched = new Set<string>();
  const evaluated: EvaluatedLicenseComponent[] = [];
  let withoutLicense = 0;
  let judged = 0;
  const ecosystems = new Map<string, boolean>();
  for (const component of components) {
    const { row, matched: rules, answered } = evaluate(component);
    if (answered) judged += 1;
    const ecosystem = normalizeLicenseEcosystem(component.ecosystem ?? '');
    // `pkg:generic` is the package URL type for things that belong to no ecosystem.
    if (ecosystem !== '' && ecosystem !== 'generic') {
      ecosystems.set(ecosystem, (ecosystems.get(ecosystem) ?? false) || answered);
    }
    if ((component.licenses ?? [component.license]).every(namesNoLicense)) withoutLicense += 1;
    counts[row.action] += 1;
    byTier[row.tier] += 1;
    for (const id of rules) matched.add(id);
    evaluated.push(row);
  }
  const stages = new Set(components.map((component) => component.stage ?? 'code'));
  const inForce = [...stages].flatMap((stage) => licenseRulesInForce(ignoreRules, stage, options));
  const unread = [...ecosystems].filter(([, any]) => !any).map(([ecosystem]) => ecosystem);
  const gap: LicenseEvaluationGap | null =
    judged === 0
      ? 'no_license_data'
      : options.incomplete === true
        ? 'partial_input'
        : unread.length > 0
          ? 'ecosystem_without_licenses'
          : judged * 2 < evaluated.length
            ? 'mostly_without_license'
            : null;
  return {
    distribution_context: policy.distribution_context,
    status: gap === null ? 'evaluated' : gap === 'no_license_data' ? 'not_run' : 'incomplete',
    gap,
    passed: gap === null && counts.deny === 0,
    total_components: evaluated.length,
    without_license: withoutLicense,
    ecosystems_without_licenses: unread.sort(),
    counts,
    by_tier: byTier,
    violations: evaluated.filter((row) => row.action === 'deny' || row.action === 'warn'),
    components: evaluated,
    matched_ignore_rule_ids: [...matched],
    unmatched_active_ignore_rule_ids: [...new Set(inForce)].filter((id) => !matched.has(id)),
  };
}

const tierActionsSchema = z.object({
  permissive: z.enum(LICENSE_POLICY_ACTIONS),
  weak_copyleft: z.enum(LICENSE_POLICY_ACTIONS),
  strong_copyleft: z.enum(LICENSE_POLICY_ACTIONS),
  network_copyleft: z.enum(LICENSE_POLICY_ACTIONS),
  prohibited: z.enum(LICENSE_POLICY_ACTIONS),
  unknown: z.enum(LICENSE_POLICY_ACTIONS),
});

/** The policy a CI run judges by, as the desk hands it over. */
export const licenseGatePolicySchema = z.object({
  source: z.enum(LICENSE_POLICY_SOURCES),
  policy_id: z.guid().nullable(),
  distribution_context: z.enum(DISTRIBUTION_CONTEXTS),
  tier_actions: tierActionsSchema,
  allow_licenses: z.array(z.string()),
  deny_licenses: z.array(z.string()),
  first_party_packages: z.array(z.string()),
});
export type LicenseGatePolicy = z.output<typeof licenseGatePolicySchema>;

/** An ignore rule as a CI run needs it: what it matches, and none of the text written about it. */
export const licenseGateRuleSchema = z.object({
  id: z.guid(),
  repo_pattern: z.string().nullable(),
  package_pattern: z.string().nullable(),
  ecosystem: z.string().nullable(),
  license_pattern: z.string().nullable(),
  path_pattern: z.string().nullable(),
  target_stage: z.enum(LICENSE_TARGET_STAGES),
  expires_at: z.date(),
});

export function licenseGatePolicy(
  source: LicensePolicySource,
  policyId: string | null,
  policy: LicensePolicyInput
): LicenseGatePolicy {
  return {
    source,
    policy_id: policyId,
    distribution_context: policy.distribution_context,
    tier_actions: {
      ...DEFAULT_LICENSE_ACTIONS_BY_CONTEXT[policy.distribution_context],
      ...policy.tier_actions,
    },
    allow_licenses: [...policy.allow_licenses],
    deny_licenses: [...policy.deny_licenses],
    first_party_packages: [...(policy.first_party_packages ?? [])],
  };
}

const SBOM_MAX_COMPONENTS = 50_000;
const SBOM_MAX_NESTING = 32;

export interface SbomLicenseRead {
  readonly format: 'cyclonedx' | 'spdx_2' | 'unsupported';
  /** Named entries at the top level of the document, packages or not. */
  readonly entries: number;
  /** Entries that are not packages (the scanned image, its operating system, a lockfile). */
  readonly not_packages: number;
  readonly truncated: boolean;
  readonly components: readonly LicenseComponentInput[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const textOf = (value: unknown): string => (typeof value === 'string' ? value.trim() : '');
const purlEcosystem = (purl: string): string | null =>
  /^pkg:([a-z0-9+.-]+)\//i.exec(purl)?.[1]?.toLowerCase() ?? null;

function cyclonedxLicenses(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).flatMap((entry) => {
    const license = isRecord(entry.license) ? entry.license : {};
    const named =
      textOf(entry.expression) || textOf(license.id) || textOf(license.name) || textOf(license.url);
    return named === '' ? [] : [named];
  });
}

const LOCATION_PROPERTY_RE = /^(?:syft:location:\d+:path|aquasecurity:trivy:FilePath|SrcFile)$/;

/** Where Syft, Trivy or cdxgen found the component, from its properties and evidence. */
function cyclonedxLocations(component: Record<string, unknown>): string[] {
  const properties = Array.isArray(component.properties) ? component.properties : [];
  const evidence = isRecord(component.evidence) ? component.evidence : {};
  const occurrences = Array.isArray(evidence.occurrences) ? evidence.occurrences : [];
  const found = [
    ...properties
      .filter(isRecord)
      .filter((property) => LOCATION_PROPERTY_RE.test(textOf(property.name)))
      .map((property) => textOf(property.value)),
    ...occurrences.filter(isRecord).map((occurrence) => textOf(occurrence.location)),
  ];
  return [...new Set(found.filter((path) => path !== ''))];
}

const NOT_PACKAGE_TYPES = new Set([
  'operating-system',
  'file',
  'cryptographic-asset',
  'data',
  'device',
  'platform',
]);
/** Trivy lists each lockfile and package database as a component of its own. */
function isTrivyTarget(component: Record<string, unknown>): boolean {
  return (
    Array.isArray(component.properties) &&
    component.properties
      .filter(isRecord)
      .some((property) => textOf(property.name) === 'aquasecurity:trivy:Class')
  );
}

/** How much of a license text is read for its name: a title and its version, not its terms. */
const LICENSE_TITLE_LENGTH = 200;

/** What an SPDX 2.x document says each of its LicenseRefs is: a name, and the head of its text. */
function spdxMeanings(document: Record<string, unknown>): Map<string, readonly string[]> {
  const infos = Array.isArray(document.hasExtractedLicensingInfos)
    ? document.hasExtractedLicensingInfos.filter(isRecord)
    : [];
  return new Map(
    infos.map((info) => [
      textOf(info.licenseId).toLowerCase(),
      [
        textOf(info.name),
        textOf(info.extractedText)
          .slice(0, 4_000)
          .replace(/\s+/g, ' ')
          .slice(0, LICENSE_TITLE_LENGTH),
      ].filter((text) => !namesNoLicense(text)),
    ])
  );
}

function groupedName(group: string, name: string, ecosystem: string | null): string {
  if (group === '' || name.startsWith(`${group}/`) || name.startsWith(`${group}:`)) return name;
  return `${group}${ecosystem === 'maven' ? ':' : '/'}${name}`;
}

/**
 * Reads component licenses from a CycloneDX document or an SPDX 2.x JSON document, nested
 * components included. Anything else (SPDX 3 among it) is `unsupported`, never an empty success.
 */
export function readSbomLicenses(
  document: unknown,
  stage: 'code' | 'runtime' = 'code'
): SbomLicenseRead {
  const components: LicenseComponentInput[] = [];
  let notPackages = 0;
  let truncated = false;
  const add = (component: LicenseComponentInput): void => {
    if (components.length >= SBOM_MAX_COMPONENTS) truncated = true;
    else components.push(component);
  };
  const licensed = (licenses: readonly string[]) => ({
    license:
      licenses.length > 1
        ? licenses.map((entry) => `(${entry})`).join(' AND ')
        : (licenses[0] ?? null),
    ...(licenses.length > 1 ? { licenses } : {}),
  });
  const located = (paths: readonly string[], fallback: string) => ({
    path: paths[0] ?? (fallback || null),
    ...(paths.length > 1 ? { paths } : {}),
  });

  if (
    isRecord(document) &&
    (Array.isArray(document.components) || document.bomFormat === 'CycloneDX')
  ) {
    const read = (list: unknown, depth: number): number => {
      if (!Array.isArray(list)) return 0;
      if (depth > SBOM_MAX_NESTING) {
        truncated ||= list.length > 0;
        return 0;
      }
      let entries = 0;
      for (const component of list.filter(isRecord)) {
        const name = textOf(component.name);
        if (name !== '') {
          entries += 1;
          const purl = textOf(component.purl);
          const ecosystem = purlEcosystem(purl);
          const licenses = cyclonedxLicenses(component.licenses);
          if (
            licenses.length === 0 &&
            purl === '' &&
            (NOT_PACKAGE_TYPES.has(textOf(component.type)) || isTrivyTarget(component))
          ) {
            notPackages += 1;
          } else {
            add({
              name: groupedName(textOf(component.group), name, ecosystem),
              version: textOf(component.version),
              ecosystem,
              ...licensed(licenses),
              ...located(cyclonedxLocations(component), purl),
              stage,
            });
          }
        }
        read(component.components, depth + 1);
      }
      return entries;
    };
    const entries = read(document.components, 0);
    return { format: 'cyclonedx', entries, not_packages: notPackages, truncated, components };
  }

  if (isRecord(document) && Array.isArray(document.packages)) {
    let entries = 0;
    const meanings = spdxMeanings(document);
    for (const pkg of document.packages.filter(isRecord)) {
      const name = textOf(pkg.name);
      if (name === '') continue;
      entries += 1;
      const license =
        [textOf(pkg.licenseConcluded), textOf(pkg.licenseDeclared)].find(
          (value) => !namesNoLicense(value)
        ) ?? null;
      if (
        license === null &&
        /^(?:CONTAINER|OPERATING[-_]SYSTEM|FILE)$/i.test(textOf(pkg.primaryPackagePurpose))
      ) {
        notPackages += 1;
        continue;
      }
      const references = Array.isArray(pkg.externalRefs) ? pkg.externalRefs.filter(isRecord) : [];
      const purl = textOf(
        references.find((reference) => textOf(reference.referenceType) === 'purl')?.referenceLocator
      );
      const download = textOf(pkg.downloadLocation);
      const sources = /^acquired package info from [^:]*: (\/.*)$/.exec(
        textOf(pkg.sourceInfo)
      )?.[1];
      add({
        name,
        version: textOf(pkg.versionInfo),
        ecosystem: purlEcosystem(purl),
        license,
        ...(meanings.size > 0 ? { meanings } : {}),
        ...located(sources?.split(', ') ?? [], namesNoLicense(download) ? '' : download),
        stage,
      });
    }
    return { format: 'spdx_2', entries, not_packages: notPackages, truncated, components };
  }
  return { format: 'unsupported', entries: 0, not_packages: 0, truncated: false, components: [] };
}

/** The component license rows of `readSbomLicenses`, for callers that need no coverage. */
export function extractSbomLicenseComponents(
  document: unknown,
  stage: 'code' | 'runtime' = 'code'
): LicenseComponentInput[] {
  return [...readSbomLicenses(document, stage).components];
}

const uuid = z.guid();
const time = z.date();
const text = z.string();
const flag = z.boolean();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const licensePolicyRow = z.object({
  id: uuid,
  scope_kind: z.enum(LICENSE_POLICY_SCOPES),
  scope_target: text,
  distribution_context: z.enum(DISTRIBUTION_CONTEXTS),
  permissive_action: z.enum(LICENSE_POLICY_ACTIONS),
  weak_copyleft_action: z.enum(LICENSE_POLICY_ACTIONS),
  strong_copyleft_action: z.enum(LICENSE_POLICY_ACTIONS),
  network_copyleft_action: z.enum(LICENSE_POLICY_ACTIONS),
  prohibited_action: z.enum(LICENSE_POLICY_ACTIONS),
  unknown_action: z.enum(LICENSE_POLICY_ACTIONS),
  allow_licenses: z.array(text),
  deny_licenses: z.array(text),
  first_party_packages: z.array(text),
  active: flag,
  notes: text.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const licensePolicySchema = licensePolicyRow.extend({ notes: optionalOutside });
export type LicensePolicyRecord = z.output<typeof licensePolicySchema>;
export function licensePolicyFromRow(input: unknown): LicensePolicyRecord {
  const row = licensePolicyRow.parse(input);
  return licensePolicySchema.parse({
    ...row,
    notes: row.notes !== null ? untrusted(row.notes) : null,
  });
}

const licenseIgnoreRuleRow = z.object({
  id: uuid,
  policy_id: uuid.nullable(),
  repo_pattern: text.nullable(),
  package_pattern: text.nullable(),
  ecosystem: text.nullable(),
  license_pattern: text.nullable(),
  path_pattern: text.nullable(),
  target_stage: z.enum(LICENSE_TARGET_STAGES),
  ticket_ref: text.nullable(),
  rationale: text,
  approved_by: text.nullable(),
  expires_at: time,
  revoked_at: time.nullable(),
  revoked_by: uuid.nullable(),
  hit_count: z.int().min(0),
  last_hit_at: time.nullable(),
  last_evaluated_at: time.nullable(),
  /** By repository id, when a scan last read everything the rule could match there. */
  evaluated_on: z.record(text, text),
  created_by: uuid.nullable(),
  created_at: time,
});
export const licenseIgnoreRuleSchema = licenseIgnoreRuleRow.extend({
  rationale: outside,
  ticket_ref: optionalOutside,
  approved_by: optionalOutside,
});
export type LicenseIgnoreRuleRecord = z.output<typeof licenseIgnoreRuleSchema>;
export function licenseIgnoreRuleFromRow(input: unknown): LicenseIgnoreRuleRecord {
  const row = licenseIgnoreRuleRow.parse(input);
  return licenseIgnoreRuleSchema.parse({
    ...row,
    rationale: untrusted(row.rationale),
    ticket_ref: row.ticket_ref !== null ? untrusted(row.ticket_ref) : null,
    approved_by: row.approved_by !== null ? untrusted(row.approved_by) : null,
  });
}

export const licensePolicyRecords = {
  license_policies: {
    row: licensePolicyRow,
    schema: licensePolicySchema,
    fromRow: licensePolicyFromRow,
    untrusted: ['notes'] as const,
  },
  license_ignore_rules: {
    row: licenseIgnoreRuleRow,
    schema: licenseIgnoreRuleSchema,
    fromRow: licenseIgnoreRuleFromRow,
    untrusted: ['rationale', 'ticket_ref', 'approved_by'] as const,
  },
} as const;
