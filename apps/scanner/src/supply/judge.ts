// What a locked version's registry facts file, as rules over one version at a time. Every rule id
// starts `supply:`, on the repository's asset, source scanner (as `eol:` rides it), so no other
// job's closing touches them. Each finding quotes the registry's own words as outside text.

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

/** SPDX ids (and their -only, -or-later variants) whose terms reach the code that ships them. */
const COPYLEFT = /^(A?GPL|LGPL|SSPL|EUPL|OSL|CPAL|MPL|EPL|CDDL)-/i;

/**
 * Whether an SPDX expression binds the user to copyleft terms: every OR alternative holds a
 * copyleft id (an AND joins them, so one is enough within an alternative).
 */
export function isCopyleft(expression: string): boolean {
  const alternatives = expression.replace(/[()]/g, ' ').split(/\s+OR\s+/i);
  return alternatives.every((alternative) =>
    alternative.split(/\s+(?:AND|WITH)\s+/i).some((id) => COPYLEFT.test(id.trim()))
  );
}

/** Whether a licence field names no licence the platform can read. */
export function unknownLicence(value: unknown): boolean {
  if (typeof value !== 'string' || value.trim() === '') return true;
  return /^(UNLICENSED|UNKNOWN|NOASSERTION|SEE LICEN[CS]E IN\b)/i.test(value.trim());
}

/** A licence name (an SPDX expression, or a classifier's name) under copyleft terms. */
export function copyleftLicence(licence: string): boolean {
  if (isCopyleft(licence)) return true;
  if (/\bOR\b/.test(licence)) return false;
  return /General Public Licen[cs]e|\bA?GPLv?\d|Affero|Mozilla Public Licen[cs]e|Eclipse Public Licen[cs]e|European Union Public Licen[cs]e/i.test(
    licence
  );
}

export function judgeVersion(
  locked: Locked,
  cached: Cached,
  options: { now: Date; newDays: number; isNew: boolean }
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
    if (cached.licence === null || unknownLicence(cached.licence)) {
      signals.push({
        rule: 'supply:licence_unknown',
        severity: 'low',
        title: `${named} ships with no licence ${registry} names`,
        description: `${registry} records no licence the platform can read for ${named}.`,
        remediation: "Read the package's licence, and replace it or record the decision.",
        evidence: { ...base, licence: cached.licence },
      });
    } else if (copyleftLicence(cached.licence)) {
      signals.push({
        rule: 'supply:licence_copyleft',
        severity: 'medium',
        title: `${named} ships under a copyleft licence`,
        description: `${registry} names its licence: ${cached.licence}.`,
        remediation:
          'Check the licence against how the app is used and distributed, replace the package, ' +
          'or record the decision.',
        evidence: { ...base, licence: cached.licence },
      });
    }
  }
  return signals;
}
