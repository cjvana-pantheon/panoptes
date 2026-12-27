// Judges the licence of a package that ships, by the repository's stored license policy and its
// ignore rules. The registry check, the pull request scan and the package-lock.json check share
// it, so one package gets one answer whichever of them reads it.
import type { EffectiveLicensePolicy, LicenseRuleUse } from '@panoptes/capabilities';
import {
  BUILT_IN_LICENSE_POLICY,
  type LicenseComponentInput,
  type LicensePolicySource,
  type LicenseTier,
  licenseEvaluator,
  licenseRulesInForce,
  namesNoLicense,
  normalizeLicenseEcosystem,
} from '@panoptes/core';

export interface LicenceProblem {
  /** `unknown`: no licence the platform can read. `copyleft` also covers use-restricted terms. */
  readonly kind: 'copyleft' | 'unknown';
  readonly severity: 'medium' | 'low';
  /** What follows the package's name in a title. */
  readonly ships: string;
  /** What the policy says of it, for a description. */
  readonly ruling: string;
  readonly evidence: {
    readonly licence_tier: LicenseTier;
    readonly policy_action: 'warn' | 'deny';
    readonly policy_source: LicensePolicySource;
  };
}

export type ShippedPackage = Omit<LicenseComponentInput, 'license' | 'licenses' | 'stage'>;

export interface LicenceJudge {
  /** The problem with a package's licence, or null when the policy or a rule allows it. */
  judge(pkg: ShippedPackage, licence: string | null): LicenceProblem | null;
  /**
   * Notes a package this scan did not judge, with its licence when that is known: a rule it could
   * have matched is not called unused.
   */
  passOver(pkg: ShippedPackage, licence?: string | null): void;
  /**
   * Why a policy or ignore rule waived a package this scan judged, or null without a waiver.
   * Without a version, any version of the package answers.
   */
  waived(pkg: LicencePackage): string | null;
  /** The same answer for facts a stored finding holds, without counting it as a rule's hit. */
  wouldWaive(pkg: ShippedPackage, licence: string | null): string | null;
  /**
   * The rules' hits, and for a scan of a repository's whole inventory which rules it read
   * everything for. `complete` is false when part of the inventory is missing.
   */
  use(inventory?: { readonly repo_id: string; readonly complete: boolean }): LicenseRuleUse;
}

export interface LicencePackage {
  readonly ecosystem?: string | null;
  readonly name: string;
  readonly version?: string;
}

/** The package a stored licence finding is about, or null for a finding of another kind. */
export function licencePackageOf(
  ruleId: string,
  evidence: {
    readonly ecosystem: string | null;
    readonly package: string | null;
    readonly version: string | null;
  }
): LicencePackage | null {
  const registry = ruleId.startsWith('supply:licence_');
  if (!registry && !ruleId.startsWith('panoptes:licence-')) return null;
  const name = evidence.package ?? '';
  // A registry finding is about one version, a package-lock.json one about the package.
  return registry
    ? { ecosystem: evidence.ecosystem, name, version: evidence.version ?? '' }
    : { ecosystem: 'npm', name };
}

/** The ecosystems `supply.check` reads. A rule for any other could match what it never sees. */
const REGISTRY_ECOSYSTEMS = new Set(['npm', 'cargo', 'pypi']);

const REFERS_ELSEWHERE_RE = /^SEE LICEN[CS]E IN\b/i;
const SHIPS: Readonly<Record<LicenseTier, string>> = {
  permissive: 'ships under a permissive licence flagged by policy',
  weak_copyleft: 'ships under a copyleft licence',
  strong_copyleft: 'ships under a copyleft licence',
  network_copyleft: 'ships under a network copyleft licence',
  prohibited: 'ships under a licence that restricts its use',
  unknown: 'names a licence the platform does not recognise',
};

export function licenceJudge(
  effective: Pick<EffectiveLicensePolicy, 'source' | 'policy' | 'rules'>,
  scope: { readonly repo: string | null; readonly now: Date }
): LicenceJudge {
  const builtIn = effective.source === 'built_in';
  const evaluate = licenseEvaluator(effective.policy, effective.rules, scope);
  const hits = new Map<string, number>();
  const passedOver = new Set<string>();
  const waived = new Map<string, string>();
  const keyOf = (pkg: Pick<ShippedPackage, 'ecosystem' | 'name'>, version: string | null): string =>
    JSON.stringify([pkg.ecosystem ?? '', pkg.name, version]);
  const waiverOf = ({ row }: ReturnType<typeof evaluate>): string | null => {
    // A rule can waive even a permissive license on the deny list. An ordinary switch to a
    // permissive license without a rule still resolves the finding.
    if (row.action !== 'ignored' && (row.action !== 'allow' || row.tier === 'permissive'))
      return null;
    const rule = effective.rules.find(({ id }) => id === row.matched_ignore_rule_id);
    const licence = row.deciding_license.slice(0, 200);
    return rule === undefined
      ? `The ${effective.source} license policy allows ${licence}: ${row.reason}.`
      : `License ignore rule ${rule.id} waives ${licence} until ${rule.expires_at.toISOString().slice(0, 10)}.`;
  };
  return {
    judge(pkg, licence) {
      const evaluated = evaluate({ ...pkg, license: licence });
      const { row, matched } = evaluated;
      for (const id of matched) hits.set(id, (hits.get(id) ?? 0) + 1);
      if (row.action === 'allow' || row.action === 'ignored') {
        const waiver = waiverOf(evaluated);
        if (waiver !== null) {
          waived.set(keyOf(pkg, pkg.version), waiver);
          waived.set(keyOf(pkg, null), waiver);
        }
        return null;
      }
      const absent =
        namesNoLicense(licence) ||
        row.deciding_license === 'UNLICENSED' ||
        (row.tier === 'unknown' && REFERS_ELSEWHERE_RE.test(licence ?? ''));
      const unknown = absent || row.tier === 'unknown';
      const verb = row.action === 'deny' ? 'denies it' : 'asks for a review of it';
      return {
        kind: unknown ? 'unknown' : 'copyleft',
        // Only a policy someone wrote raises an unreadable licence above low.
        severity: unknown && (row.action !== 'deny' || builtIn) ? 'low' : 'medium',
        ships: absent ? 'ships with no licence the platform can read' : SHIPS[row.tier],
        ruling: builtIn
          ? `No license policy is stored for the repository, and the built-in one ${verb}.`
          : `The ${effective.source} license policy ${verb}.`,
        evidence: {
          licence_tier: row.tier,
          policy_action: row.action,
          policy_source: effective.source,
        },
      };
    },
    passOver(pkg, licence) {
      const met =
        licence === undefined
          ? licenseRulesInForce(effective.rules, 'code', scope, pkg)
          : evaluate({ ...pkg, license: licence }).matched;
      for (const id of met) passedOver.add(id);
    },
    waived: (pkg) => waived.get(keyOf(pkg, pkg.version ?? null)) ?? null,
    wouldWaive: (pkg, licence) => waiverOf(evaluate({ ...pkg, license: licence })),
    use(inventory) {
      if (inventory === undefined) return { hits };
      const inForce = licenseRulesInForce(effective.rules, 'code', scope);
      const readable = new Set(
        effective.rules
          .filter(
            ({ ecosystem }) =>
              ecosystem !== null && REGISTRY_ECOSYSTEMS.has(normalizeLicenseEcosystem(ecosystem))
          )
          .map(({ id }) => id)
      );
      const wasRead = (id: string): boolean =>
        inventory.complete && readable.has(id) && !passedOver.has(id);
      return {
        hits,
        coverage: {
          repo_id: inventory.repo_id,
          evaluated: new Set(inForce.filter(wasRead)),
          unread: new Set(inForce.filter((id) => !wasRead(id))),
        },
      };
    },
  };
}

/** The judge where no policy could be stored: a caller with no database. */
export function builtInLicenceJudge(): LicenceJudge {
  return licenceJudge(
    { source: 'built_in', policy: BUILT_IN_LICENSE_POLICY, rules: [] },
    { repo: null, now: new Date() }
  );
}
