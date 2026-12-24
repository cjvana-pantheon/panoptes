// The CI license gate's evaluation: OSV-Scanner's package list with each package's licenses, judged
// by the repository's license policy as the desk handed it over, or by the built-in one. It runs
// inside the scanner image because the gate script on the CI host has no classifier of its own.

import {
  BUILT_IN_LICENSE_POLICY,
  type LicenseComponentInput,
  type LicenseEvaluationGap,
  type LicenseEvaluationStatus,
  type LicensePolicyAction,
  type LicensePolicySource,
  type LicenseTier,
  evaluateLicensePolicy,
  licenseGatePolicySchema,
  licenseGateRuleSchema,
} from '@panoptes/core';
import { posix } from 'node:path';
import { z } from 'zod';
import { boundText, normalizeTreePath } from './types.js';

export const LICENSE_GATE_REPORT_VERSION = 1;
/** Every denied package is listed; packages that only need a review are, up to this many. */
export const LICENSE_GATE_MAX_WARNINGS = 500;

const policyBundleSchema = z.object({
  license_policy: licenseGatePolicySchema,
  license_ignore_rules: z.array(
    licenseGateRuleSchema.extend({
      expires_at: z.iso.datetime({ offset: true }).transform((time) => new Date(time)),
    })
  ),
});

const packageSchema = z.object({
  package: z.object({
    name: z.string().min(1),
    version: z.string().optional(),
    ecosystem: z.string().optional(),
  }),
  licenses: z.array(z.string()).nullish(),
  dependency_groups: z.array(z.string()).nullish(),
});
const resultSchema = z.object({
  source: z.object({ path: z.string().min(1) }),
  packages: z.array(z.unknown()).nullish(),
});
const reportSchema = z.object({
  results: z.array(z.unknown()).nullish(),
  license_summary: z.array(z.object({ count: z.int().min(0) })).nullish(),
});

/** Why the gate has no whole answer. */
export type LicenseGateGap =
  | 'no_report'
  | 'unreadable_report'
  | 'invalid_policy'
  | 'no_packages'
  | 'partial_report'
  | Exclude<LicenseEvaluationGap, 'partial_input'>;

export interface LicenseGateFinding {
  readonly action: 'deny' | 'warn';
  readonly tier: LicenseTier;
  readonly license: string;
  readonly package: string;
  readonly version: string;
  readonly ecosystem: string;
  readonly path: string;
}

export interface LicenseGateReport {
  readonly version: typeof LICENSE_GATE_REPORT_VERSION;
  readonly status: LicenseEvaluationStatus;
  readonly reason: LicenseGateGap | null;
  readonly policy_source: LicensePolicySource;
  readonly distribution_context: string;
  readonly packages: number;
  /** Packages only development or tests use, which don't ship and are not judged. */
  readonly development_only: number;
  readonly without_license: number;
  readonly ecosystems_without_licenses: readonly string[];
  readonly counts: Readonly<Record<LicensePolicyAction | 'ignored', number>>;
  readonly findings: readonly LicenseGateFinding[];
  readonly findings_truncated: boolean;
}

const DEVELOPMENT_GROUPS = new Set(['dev', 'development', 'test']);
function developmentOnly(groups: readonly string[]): boolean {
  const names = groups.map((group) => group.toLowerCase());
  return (
    names.some((name) => DEVELOPMENT_GROUPS.has(name)) &&
    names.every((name) => DEVELOPMENT_GROUPS.has(name) || name === 'optional')
  );
}

const NOTHING: Pick<
  LicenseGateReport,
  | 'packages'
  | 'development_only'
  | 'without_license'
  | 'ecosystems_without_licenses'
  | 'counts'
  | 'findings'
  | 'findings_truncated'
> = {
  packages: 0,
  development_only: 0,
  without_license: 0,
  ecosystems_without_licenses: [],
  counts: { allow: 0, warn: 0, deny: 0, ignored: 0 },
  findings: [],
  findings_truncated: false,
};

/**
 * Judges an OSV-Scanner report made with `--licenses --all-packages`. `policy` is the desk's bundle,
 * or undefined for the built-in policy; `report` is undefined when the engine left none. `rootDir`
 * is where the engine saw the scanned directory, and `workspace` that directory's own path in the
 * repository, which is what the ignore rules' path patterns are written against.
 */
export function licenseGateReport(input: {
  readonly report: unknown;
  readonly policy: unknown;
  readonly repo: string | null;
  readonly rootDir: string;
  readonly workspace?: string;
  readonly now: Date;
}): LicenseGateReport {
  const bundle =
    input.policy === undefined ? undefined : policyBundleSchema.safeParse(input.policy);
  const policy = bundle?.data?.license_policy ?? BUILT_IN_LICENSE_POLICY;
  const base = {
    version: LICENSE_GATE_REPORT_VERSION,
    policy_source: bundle?.data?.license_policy.source ?? 'built_in',
    distribution_context: policy.distribution_context,
  } as const;
  const notRun = (reason: LicenseGateGap): LicenseGateReport => ({
    ...base,
    ...NOTHING,
    status: 'not_run',
    reason,
  });
  if (bundle?.success === false) return notRun('invalid_policy');
  if (input.report === undefined) return notRun('no_report');
  const report = reportSchema.safeParse(input.report);
  if (!report.success) return notRun('unreadable_report');

  const workspace = input.workspace ?? '.';
  const shipped: LicenseComponentInput[] = [];
  const files: string[] = [];
  let packages = 0;
  let developmentPackages = 0;
  let licensesListed = 0;
  let partial = false;
  for (const raw of report.data.results ?? []) {
    const result = resultSchema.safeParse(raw);
    if (!result.success) {
      partial = true;
      continue;
    }
    const file = normalizeTreePath(result.data.source.path, input.rootDir);
    for (const rawPackage of result.data.packages ?? []) {
      const parsed = packageSchema.safeParse(rawPackage);
      if (!parsed.success) {
        partial = true;
        continue;
      }
      const licenses = parsed.data.licenses ?? [];
      packages += 1;
      licensesListed += licenses.length;
      if (developmentOnly(parsed.data.dependency_groups ?? [])) {
        developmentPackages += 1;
        continue;
      }
      shipped.push({
        name: parsed.data.package.name,
        version: parsed.data.package.version ?? '',
        ecosystem: parsed.data.package.ecosystem ?? null,
        license: licenses.length > 0 ? licenses.join(' AND ') : null,
        ...(licenses.length > 1 ? { licenses } : {}),
        path: file === undefined ? null : posix.join(workspace, file),
        stage: 'code',
      });
      files.push(file ?? 'repository');
    }
  }
  if (packages === 0) return notRun(partial ? 'unreadable_report' : 'no_packages');
  if (licensesListed === 0) return { ...notRun('no_license_data'), packages };
  // The summary counts every package OSV-Scanner read, so a larger total means some were left out.
  const summarised = (report.data.license_summary ?? []).reduce((sum, row) => sum + row.count, 0);
  partial ||= summarised > licensesListed;

  const evaluated = evaluateLicensePolicy(
    shipped,
    policy,
    (bundle?.data?.license_ignore_rules ?? []).map((rule) => ({ ...rule, revoked_at: null })),
    { repo: input.repo, now: input.now, incomplete: partial }
  );
  const listed = evaluated.components.flatMap((row, index): LicenseGateFinding[] =>
    row.action === 'deny' || row.action === 'warn'
      ? [
          {
            action: row.action,
            tier: row.tier,
            license: boundText(row.deciding_license, 200),
            package: boundText(row.name, 200),
            version: boundText(row.version, 120),
            ecosystem: boundText(row.ecosystem ?? 'unknown', 80),
            path: files[index] ?? 'repository',
          },
        ]
      : []
  );
  const denied = listed.filter((finding) => finding.action === 'deny');
  const warned = listed.filter((finding) => finding.action === 'warn');
  // A repository that ships nothing has nothing to judge.
  const gap = shipped.length === 0 && !partial ? null : evaluated.gap;
  return {
    ...base,
    status: gap === null ? 'evaluated' : evaluated.status,
    reason: gap === 'partial_input' ? 'partial_report' : gap,
    packages,
    development_only: developmentPackages,
    without_license: evaluated.without_license,
    ecosystems_without_licenses: evaluated.ecosystems_without_licenses
      .slice(0, 20)
      .map((ecosystem) => boundText(ecosystem, 40)),
    counts: evaluated.counts,
    findings: [...denied, ...warned.slice(0, LICENSE_GATE_MAX_WARNINGS)],
    findings_truncated: warned.length > LICENSE_GATE_MAX_WARNINGS,
  };
}
