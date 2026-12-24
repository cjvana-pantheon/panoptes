// What a locked version's registry facts file, as rules over one version at a time. Every rule id
// starts `supply:`, on the repository's asset, source scanner (as `eol:` rides it), so no other
// job's closing touches them. Each finding quotes the registry's own words as outside text.
import type { LicenceJudge, ShippedPackage } from './licence.js';

export type SupplyRule =
  | 'supply:deprecated'
  | 'supply:yanked'
  | 'supply:removed'
  | 'supply:new_release'
  | 'supply:install_script_added'
  | 'supply:publisher_changed'
  | 'supply:security_fix'
  | 'supply:licence_copyleft'
  | 'supply:licence_unknown';

export interface Locked {
  ecosystem: 'npm' | 'cargo' | 'pypi';
  package: string;
  version: string;
  /** An importer names it. */
  direct: boolean;
  /** Some lockfile reaches it through a prod dependency (unknown counts as prod). */
  prod: boolean;
  /** No lockfile licence check covers it. */
  judgeLicence: boolean;
  /** The lockfiles that hold it, for ignore rules scoped to a path. */
  lockfiles?: readonly string[];
}

/** The registry_versions columns a judgement reads. */
export interface Cached {
  outcome: 'ok' | 'not_run';
  deprecated: string | null;
  yanked: boolean;
  yank_reason: string | null;
  removed: 'version_removed' | 'security_placeholder' | null;
  licence: string | null;
  publisher: string | null;
  install_script: boolean | null;
  published_at: Date | null;
  risk_read: boolean;
  previous_version: string | null;
  previous_install_script: boolean | null;
  previous_publisher: string | null;
}

export interface Signal {
  rule: SupplyRule;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  remediation: string;
  evidence: Record<string, string | number | boolean | null>;
}

const REGISTRY_NAMES = { npm: 'npm', cargo: 'crates.io', pypi: 'PyPI' } as const;
const DAY_MS = 86_400_000;

export function shippedPackage(
  locked: Pick<Locked, 'ecosystem' | 'package' | 'version' | 'lockfiles'>
): ShippedPackage {
  return {
    name: locked.package,
    version: locked.version,
    ecosystem: locked.ecosystem,
    paths: locked.lockfiles ?? [],
  };
}

export function judgeVersion(
  locked: Locked,
  cached: Cached,
  options: { now: Date; newDays: number; isNew: boolean; licences: LicenceJudge }
): Signal[] {
  if (cached.outcome !== 'ok') return [];
  const signals: Signal[] = [];
  const registry = REGISTRY_NAMES[locked.ecosystem];
  const named = `${locked.package} ${locked.version}`;
  const base = {
    ecosystem: locked.ecosystem,
    package: locked.package,
    version: locked.version,
    registry,
  };
  if (cached.deprecated !== null) {
    signals.push({
      rule: 'supply:deprecated',
      severity: 'low',
      title: `${named} is deprecated on npm`,
      description: `npm marks ${named} deprecated. Its publisher's message: ${cached.deprecated}`,
      remediation: 'Read the message, and move to the version or package it names.',
      evidence: { ...base, message: cached.deprecated },
    });
  }
  if (cached.yanked) {
    signals.push({
      rule: 'supply:yanked',
      severity: 'medium',
      title: `${named} was yanked from ${registry}`,
      description:
        cached.yank_reason === null
          ? `${registry} lists ${named} as yanked and gives no reason.`
          : `${registry} lists ${named} as yanked. The reason given: ${cached.yank_reason}`,
      remediation: 'Move to a version that is not yanked.',
      evidence: { ...base, reason: cached.yank_reason },
    });
  }
  if (cached.removed === 'security_placeholder') {
    signals.push({
      rule: 'supply:removed',
      severity: 'critical',
      title: `${locked.package} was replaced on npm by its security placeholder`,
      description:
        `npm serves only its 0.0.1-security holding version of ${locked.package} now; npm publishes ` +
        `it in place of a package it removed for security, most often malware. The locked ` +
        `version ${locked.version} is no longer served.`,
      remediation:
        'Remove the package, rotate any secret the machines that installed it could read, and ' +
        'check what its install scripts did.',
      evidence: { ...base, removed: 'security_placeholder' },
    });
  } else if (cached.removed === 'version_removed') {
    signals.push({
      rule: 'supply:removed',
      severity: 'medium',
      title: `${named} is no longer served by ${registry}`,
      description: `${registry} still lists ${locked.package} but no longer serves ${locked.version}.`,
      remediation: 'Move to a version the registry still serves, and find out why it was removed.',
      evidence: { ...base, removed: 'version_removed' },
    });
  }
  if (options.isNew) {
    const age =
      cached.published_at === null
        ? null
        : (options.now.getTime() - cached.published_at.getTime()) / DAY_MS;
    if (age !== null && age < options.newDays) {
      signals.push({
        rule: 'supply:new_release',
        severity: 'low',
        title: `${named} was published ${String(Math.max(0, Math.floor(age)))} days ago`,
        description:
          `${named} came into the repository within ${String(options.newDays)} days of its ` +
          `release on ${registry}. A compromised release is usually found within days.`,
        remediation: 'Hold the upgrade a few days, or read what changed in this release.',
        evidence: { ...base, published_at: cached.published_at?.toISOString() ?? null },
      });
    }
    if (
      cached.risk_read &&
      cached.install_script === true &&
      cached.previous_install_script === false
    ) {
      signals.push({
        rule: 'supply:install_script_added',
        severity: 'medium',
        title: `${named} adds an install script`,
        description:
          `${named} runs a script when it is installed, and the release before it ` +
          `(${cached.previous_version ?? 'unknown'}) did not.`,
        remediation: 'Read the script before the upgrade lands, or install with scripts disabled.',
        evidence: { ...base, previous_version: cached.previous_version },
      });
    }
    if (
      cached.risk_read &&
      cached.publisher !== null &&
      cached.previous_publisher !== null &&
      cached.publisher !== cached.previous_publisher
    ) {
      signals.push({
        rule: 'supply:publisher_changed',
        severity: 'medium',
        title: `${named} was published by another account than the release before it`,
        description:
          `${registry} names ${cached.publisher} as the publisher of ${named}, and ` +
          `${cached.previous_publisher} of the release before it (${cached.previous_version ?? 'unknown'}).`,
        remediation:
          'Check that the new publisher belongs to the project before the upgrade lands.',
        evidence: {
          ...base,
          publisher: cached.publisher,
          previous_publisher: cached.previous_publisher,
          previous_version: cached.previous_version,
        },
      });
    }
  }
  if (locked.prod && locked.judgeLicence && cached.removed === null) {
    const problem = options.licences.judge(shippedPackage(locked), cached.licence);
    if (problem !== null) {
      const evidence = { ...base, licence: cached.licence, ...problem.evidence };
      const source =
        cached.licence === null
          ? `${registry} records no licence for ${named}.`
          : `${registry} names its licence: ${cached.licence}.`;
      signals.push({
        rule: problem.kind === 'unknown' ? 'supply:licence_unknown' : 'supply:licence_copyleft',
        severity: problem.severity,
        title: `${named} ${problem.ships}`,
        description: `${source} ${problem.ruling}`,
        remediation:
          problem.kind === 'unknown'
            ? "Read the package's licence, and replace it or record the decision."
            : 'Check the licence against how the app is used and distributed, replace the package, ' +
              'or record the decision.',
        evidence,
      });
    }
  }
  return signals;
}
