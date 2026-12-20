// Zero-Day Supply-Chain "Intent-Drift" Scanner orchestrator, native SARIF 2.1.0 exporter,
// and pull-request diff scanning adapter. Deterministic-first, zero external runtime
// dependencies, low-noise, and pure ASCII.

import { createHash } from 'node:crypto';
import {
  type CapabilityExtractionOptions,
  type CapabilityProfile,
  type IntentDriftFinding,
  type IntentDriftRuleId,
  type IntentDriftSeverity,
  type PackageMetadata,
  type SourceFileInput,
  analyzeIntentDrift,
  extractCapabilitiesFromDirectory,
  extractCapabilitiesFromFiles,
} from './capabilities.js';
import {
  type DependencyDelta,
  type LockfileEcosystem,
  type LockfileKind,
  type LockedPackage,
  detectLockfileKind,
  diffLockfiles,
  diffParsedLockfiles,
  ecosystemForLockfileKind,
  parseLockfile,
  reconstructBeforeFromPatch,
} from './lockfile-diff.js';
import { type TyposquatMatch, detectTyposquat } from './typosquat.js';

export * from './lockfile-diff.js';
export * from './capabilities.js';
export * from './typosquat.js';

export const INTENT_DRIFT_SCANNER_NAME = 'Panoptes Intent-Drift';
export const INTENT_DRIFT_SCANNER_ID = 'panoptes-intent-drift';
export const INTENT_DRIFT_SCANNER_VERSION = '1.0.0';
export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';

export interface LockfilePairInput {
  file: string;
  kind?: LockfileKind;
  beforeText?: string | null;
  afterText: string;
}

export interface PackageDiffInput {
  ecosystem: LockfileEcosystem;
  name: string;
  file?: string;
  beforeVersion: string | null;
  afterVersion: string;
  beforeFiles?: readonly SourceFileInput[];
  afterFiles?: readonly SourceFileInput[];
  beforeProfile?: CapabilityProfile | null;
  afterProfile?: CapabilityProfile | null;
  beforeMetadata?: PackageMetadata;
  afterMetadata?: PackageMetadata;
  delta?: DependencyDelta;
}

export interface IntentDriftScanInput {
  lockfiles?: readonly LockfilePairInput[];
  packages?: readonly PackageDiffInput[];
  deltas?: readonly DependencyDelta[];
  existingDependencies?: Partial<Record<LockfileEcosystem, readonly string[]>>;
  allowedRegistryHosts?: readonly string[];
  trustedActionOwners?: readonly string[];
  typosquatAllowlist?: Partial<Record<LockfileEcosystem, readonly string[]>>;
  extractionOptions?: CapabilityExtractionOptions;
}

export interface IntentDriftSummary {
  totalDeltas: number;
  totalFindings: number;
  bySeverity: Record<IntentDriftSeverity, number>;
  byRule: Record<string, number>;
}

export interface IntentDriftReport {
  scanner: typeof INTENT_DRIFT_SCANNER_ID;
  version: string;
  deltas: readonly DependencyDelta[];
  findings: readonly IntentDriftFinding[];
  summary: IntentDriftSummary;
}

export interface DirectoryPackageDiffInput {
  ecosystem: LockfileEcosystem;
  name: string;
  file?: string;
  beforeVersion: string | null;
  afterVersion: string;
  beforeDir?: string | null;
  afterDir: string;
  beforeMetadata?: PackageMetadata;
  afterMetadata?: PackageMetadata;
  delta?: DependencyDelta;
}

export interface SarifReportingDescriptor {
  id: IntentDriftRuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: {
    'security-severity': string;
    precision: 'high';
    tags: readonly string[];
  };
}

export interface SarifResult {
  ruleId: IntentDriftRuleId;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: readonly [
    {
      physicalLocation: {
        artifactLocation: { uri: string };
        region: { startLine: number; startColumn: number };
      };
    },
  ];
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: {
    'security-severity': string;
    cwes: readonly string[];
    ecosystem: LockfileEcosystem;
    package: string;
    anchor: string;
    evidence: Record<string, unknown>;
  };
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: readonly [
    {
      tool: {
        driver: {
          name: string;
          version: string;
          informationUri: string;
          rules: readonly SarifReportingDescriptor[];
        };
      };
      invocations: readonly [{ executionSuccessful: true }];
      results: readonly SarifResult[];
    },
  ];
}

const SEVERITY_RANK: Readonly<Record<IntentDriftSeverity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SARIF_LEVEL: Readonly<Record<IntentDriftSeverity, 'error' | 'warning' | 'note'>> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SARIF_SECURITY_SEVERITY: Readonly<Record<IntentDriftSeverity, string>> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
};

export const INTENT_DRIFT_RULE_CATALOG: readonly SarifReportingDescriptor[] = [
  {
    id: 'intent-drift-same-version-hash-mutation',
    name: 'SameVersionHashMutation',
    shortDescription: {
      text: 'Locked dependency mutated its integrity hash or artifact source without changing version',
    },
    fullDescription: {
      text:
        'A dependency or pinned GitHub Action kept the exact same version identifier while its ' +
        'cryptographic integrity digest, tarball URL, or pinned commit SHA changed. This pattern ' +
        'indicates registry tampering, force-republish, or upstream tag repointing.',
    },
    help: {
      text:
        'Block the update, compare the before/after artifact digests against upstream releases, ' +
        'and pin to a verified immutable digest or commit SHA.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '9.5',
      precision: 'high',
      tags: ['security', 'supply-chain', 'zero-day', 'CWE-829', 'CWE-494'],
    },
  },
  {
    id: 'intent-drift-patch-install-script',
    name: 'PatchInstallScriptIntroduced',
    shortDescription: {
      text: 'Patch or minor dependency update newly introduces an install-time lifecycle script',
    },
    fullDescription: {
      text:
        'A patch, minor, prerelease, or same-version update introduced a preinstall, install, ' +
        'postinstall, prepare, build.rs, setup.py cmdclass, or composite shell execution hook ' +
        'that was absent in the previous version.',
    },
    help: {
      text:
        'Hold the upgrade and inspect the script diff before installing. Enforce --ignore-scripts ' +
        'or explicit build-script allowlists in CI and developer workstations.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '9.5',
      precision: 'high',
      tags: ['security', 'supply-chain', 'zero-day', 'CWE-506', 'CWE-829'],
    },
  },
  {
    id: 'intent-drift-trojan-trifecta',
    name: 'TrojanTrifectaCapabilities',
    shortDescription: {
      text: 'Dependency combines credential/environment harvesting with network egress or process execution',
    },
    fullDescription: {
      text:
        'The package newly combines environment or credential-file harvesting (process.env, ' +
        'os.environ, ~/.ssh, ~/.aws, ~/.npmrc, CI tokens) with outbound network egress or child ' +
        'process execution -- the behavioral signature of supply-chain credential stealers.',
    },
    help: {
      text:
        'Do not merge or install this release. Audit the full source diff offline and rotate any ' +
        'credentials present on machines that executed the package.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '9.5',
      precision: 'high',
      tags: ['security', 'supply-chain', 'zero-day', 'CWE-506', 'CWE-1357'],
    },
  },
  {
    id: 'intent-drift-stealth-capability-escalation',
    name: 'StealthCapabilityEscalation',
    shortDescription: {
      text: 'Patch update adds unexpected execution, egress, eval, native binary, or obfuscation capabilities',
    },
    fullDescription: {
      text:
        'A patch, prerelease, or same-version update introduced process execution, network egress, ' +
        'dynamic code evaluation, native binary artifacts, or high-entropy obfuscated code into a ' +
        'package that previously lacked those behavioral capabilities.',
    },
    help: {
      text:
        'Inspect the upstream source diff and release notes to confirm whether the newly added ' +
        'capability is intentional and authorized.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.0',
      precision: 'high',
      tags: ['security', 'supply-chain', 'zero-day', 'CWE-506', 'CWE-1357'],
    },
  },
  {
    id: 'intent-drift-registry-or-provenance-regression',
    name: 'RegistryOrProvenanceRegression',
    shortDescription: {
      text: 'Dependency regressed registry origin, SLSA provenance attestation, or publisher identity',
    },
    fullDescription: {
      text:
        'A dependency switched from a canonical package registry (npm, crates.io, PyPI) to an ' +
        'untrusted host or direct URL/git source, dropped a previously verified SLSA/Sigstore ' +
        'provenance attestation, or changed publisher unexpectedly.',
    },
    help: {
      text:
        'Confirm the package originates from the canonical registry or an approved mirror, verify ' +
        'maintainer transfer announcements, and require provenance attestations.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.0',
      precision: 'high',
      tags: ['security', 'supply-chain', 'zero-day', 'CWE-829', 'CWE-1357'],
    },
  },
  {
    id: 'intent-drift-action-floating-or-retargeted',
    name: 'GitHubActionFloatingOrRetargeted',
    shortDescription: {
      text: 'GitHub Action uses a mutable floating tag/branch, owner transfer, or unexpected SHA change',
    },
    fullDescription: {
      text:
        'A GitHub Actions workflow reference was retargeted to a different repository owner, ' +
        'downgraded from a 40-character commit SHA to a mutable tag/branch, introduced without ' +
        'SHA pinning, or changed SHA without a documented version tag bump.',
    },
    help: {
      text:
        'Pin every GitHub Action to an immutable 40-character commit SHA with a version comment ' +
        'and verify owner transfers before merging.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.0',
      precision: 'high',
      tags: ['security', 'supply-chain', 'github-actions', 'CWE-829', 'CWE-1357'],
    },
  },
  {
    id: 'intent-drift-typosquat-dependency',
    name: 'TyposquatOrCombosquatDependency',
    shortDescription: {
      text: 'Newly added dependency resembles a canonical popular or internal package name',
    },
    fullDescription: {
      text:
        'A newly added dependency matches a popular ecosystem package or an existing repository ' +
        'dependency via Damerau-Levenshtein edit distance, delimiter removal/substitution, scope ' +
        'confusion, or combosquat affixes.',
    },
    help: {
      text:
        'Verify the exact package spelling, scope, and publisher against the canonical project ' +
        'documentation before installing.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.0',
      precision: 'high',
      tags: ['security', 'supply-chain', 'typosquatting', 'CWE-1357', 'CWE-506'],
    },
  },
];

function typosquatFinding(
  match: TyposquatMatch,
  file: string,
  version: string,
  line: number | null,
  hasRiskyCaps: boolean
): IntentDriftFinding {
  const severity: IntentDriftSeverity =
    hasRiskyCaps || (match.distance === 1 && match.reason === 'action_owner_typosquat')
      ? 'critical'
      : 'high';
  return {
    ruleId: 'intent-drift-typosquat-dependency',
    severity,
    title: `Potential ${match.reason === 'combosquat_affix' ? 'combosquat' : 'typosquat'} dependency "${match.candidate}" resembles "${match.target}"`,
    description:
      `Newly added ${match.ecosystem} dependency "${match.candidate}" (${version}) in ${file} ` +
      `closely resembles ${match.fromRepoCorpus ? 'existing repository dependency' : 'canonical package'} ` +
      `"${match.target}": ${match.detail}.`,
    remediation:
      `Verify whether "${match.target}" was intended instead of "${match.candidate}". Confirm ` +
      `upstream ownership and source repository before installing.`,
    ecosystem: match.ecosystem,
    package: match.candidate,
    file,
    line,
    anchor: `${file}:${match.ecosystem}/${match.candidate}@${version}#typosquat:${match.target}`,
    cwes: ['CWE-1357', 'CWE-506'],
    evidence: {
      ecosystem: match.ecosystem,
      package: match.candidate,
      version,
      resembles: match.target,
      reason: match.reason,
      edit_distance: match.distance,
      confidence: match.confidence,
      from_repo_corpus: match.fromRepoCorpus,
      has_risky_capabilities: hasRiskyCaps,
    },
  };
}

function buildSummary(
  deltas: readonly DependencyDelta[],
  findings: readonly IntentDriftFinding[]
): IntentDriftSummary {
  const bySeverity: Record<IntentDriftSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const byRule: Record<string, number> = {};
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] ?? 0) + 1;
  }
  return {
    totalDeltas: deltas.length,
    totalFindings: findings.length,
    bySeverity,
    byRule,
  };
}

/**
 * Runs the complete deterministic Intent-Drift supply-chain scan across lockfile/workflow pairs,
 * pre-computed deltas, and optional package-level source/capability diffs.
 */
export function scanIntentDrift(input: IntentDriftScanInput): IntentDriftReport {
  const allDeltas: DependencyDelta[] = [...(input.deltas ?? [])];
  const existingByEcosystem: Record<LockfileEcosystem, Set<string>> = {
    npm: new Set(input.existingDependencies?.npm ?? []),
    cargo: new Set(input.existingDependencies?.cargo ?? []),
    pypi: new Set(input.existingDependencies?.pypi ?? []),
    'github-actions': new Set(input.existingDependencies?.['github-actions'] ?? []),
  };

  for (const pair of input.lockfiles ?? []) {
    const kind = pair.kind ?? detectLockfileKind(pair.file);
    if (kind === null) continue;
    const eco = ecosystemForLockfileKind(kind);
    const beforePkgs =
      pair.beforeText !== undefined && pair.beforeText !== null && pair.beforeText.trim() !== ''
        ? parseLockfile(kind, pair.beforeText, pair.file)
        : [];
    for (const pkg of beforePkgs) existingByEcosystem[eco].add(pkg.name);
    const afterPkgs =
      pair.afterText.trim() !== '' ? parseLockfile(kind, pair.afterText, pair.file) : [];
    allDeltas.push(...diffParsedLockfiles(kind, beforePkgs, afterPkgs, pair.file));
  }

  const findings: IntentDriftFinding[] = [];
  const handledPackageKeys = new Set<string>();

  // 1. Evaluate package-level capability + metadata diffs first (richer evidence than lockfile alone).
  for (const pkg of input.packages ?? []) {
    const beforeProfile =
      pkg.beforeProfile !== undefined
        ? pkg.beforeProfile
        : pkg.beforeFiles !== undefined
          ? extractCapabilitiesFromFiles(pkg.beforeFiles, {
              ...input.extractionOptions,
              ...(pkg.beforeMetadata === undefined ? {} : { metadata: pkg.beforeMetadata }),
            })
          : null;
    const afterProfile =
      pkg.afterProfile !== undefined
        ? pkg.afterProfile
        : pkg.afterFiles !== undefined
          ? extractCapabilitiesFromFiles(pkg.afterFiles, {
              ...input.extractionOptions,
              ...(pkg.afterMetadata === undefined ? {} : { metadata: pkg.afterMetadata }),
            })
          : null;

    const file = pkg.file ?? pkg.delta?.file ?? `${pkg.ecosystem}/${pkg.name}`;
    handledPackageKeys.add(`${pkg.ecosystem}\0${pkg.name}\0${pkg.afterVersion}\0${file}`);

    findings.push(
      ...analyzeIntentDrift({
        ecosystem: pkg.ecosystem,
        packageName: pkg.name,
        file,
        beforeVersion: pkg.beforeVersion,
        afterVersion: pkg.afterVersion,
        ...(pkg.delta === undefined ? {} : { delta: pkg.delta }),
        ...(beforeProfile === null ? {} : { beforeCapabilities: beforeProfile }),
        ...(afterProfile === null ? {} : { afterCapabilities: afterProfile }),
        ...(pkg.beforeMetadata === undefined ? {} : { beforeMetadata: pkg.beforeMetadata }),
        ...(pkg.afterMetadata === undefined ? {} : { afterMetadata: pkg.afterMetadata }),
        ...(input.allowedRegistryHosts === undefined
          ? {}
          : { allowedRegistryHosts: input.allowedRegistryHosts }),
        ...(input.trustedActionOwners === undefined
          ? {}
          : { trustedActionOwners: input.trustedActionOwners }),
      })
    );

    // Check newly added packages for typosquatting as well.
    if (pkg.beforeVersion === null) {
      const typo = detectTyposquat(pkg.ecosystem, pkg.name, {
        existingDependencies: [...existingByEcosystem[pkg.ecosystem]],
        ...(input.typosquatAllowlist?.[pkg.ecosystem] === undefined
          ? {}
          : { allowlist: input.typosquatAllowlist[pkg.ecosystem] }),
      });
      if (typo !== null) {
        const hasRiskyCaps =
          afterProfile !== null &&
          (afterProfile.capabilities.has('lifecycle_install_script') ||
            afterProfile.capabilities.has('env_harvest') ||
            afterProfile.capabilities.has('process_exec'));
        findings.push(
          typosquatFinding(
            typo,
            file,
            pkg.afterVersion,
            pkg.delta?.after?.action?.line ?? null,
            hasRiskyCaps
          )
        );
      }
    }
  }

  // 2. Evaluate all lockfile & workflow deltas.
  for (const delta of allDeltas) {
    if (delta.kind === 'removed' || delta.after === null) continue;
    const key = `${delta.ecosystem}\0${delta.name}\0${delta.after.version}\0${delta.file}`;
    if (handledPackageKeys.has(key)) continue;

    findings.push(
      ...analyzeIntentDrift({
        ecosystem: delta.ecosystem,
        packageName: delta.name,
        file: delta.file,
        beforeVersion: delta.before?.version ?? null,
        afterVersion: delta.after.version,
        delta,
        ...(input.allowedRegistryHosts === undefined
          ? {}
          : { allowedRegistryHosts: input.allowedRegistryHosts }),
        ...(input.trustedActionOwners === undefined
          ? {}
          : { trustedActionOwners: input.trustedActionOwners }),
      })
    );

    if (delta.kind === 'added') {
      const typo = detectTyposquat(delta.ecosystem, delta.name, {
        existingDependencies: [...existingByEcosystem[delta.ecosystem]],
        ...(input.typosquatAllowlist?.[delta.ecosystem] === undefined
          ? {}
          : { allowlist: input.typosquatAllowlist[delta.ecosystem] }),
      });
      if (typo !== null) {
        findings.push(
          typosquatFinding(
            typo,
            delta.file,
            delta.after.version,
            delta.after.action?.line ?? null,
            delta.after.hasInstallScript === true
          )
        );
      }
    }
  }

  // Deduplicate deterministically and sort highest severity first.
  const deduped: IntentDriftFinding[] = [];
  const seen = new Set<string>();
  for (const finding of findings) {
    const fp = `${finding.ruleId}\0${finding.file}\0${finding.anchor}`;
    if (seen.has(fp)) continue;
    seen.add(fp);
    deduped.push(finding);
  }
  deduped.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.anchor.localeCompare(b.anchor);
  });

  return {
    scanner: INTENT_DRIFT_SCANNER_ID,
    version: INTENT_DRIFT_SCANNER_VERSION,
    deltas: allDeltas,
    findings: deduped,
    summary: buildSummary(allDeltas, deduped),
  };
}

/**
 * Convenience async runner that extracts symlink-safe capability profiles directly from
 * before/after unpacked directories on disk and runs `scanIntentDrift`.
 */
export async function scanIntentDriftDirectories(
  packages: readonly DirectoryPackageDiffInput[],
  options: Omit<IntentDriftScanInput, 'packages'> = {}
): Promise<IntentDriftReport> {
  const prepared: PackageDiffInput[] = [];
  for (const pkg of packages) {
    const beforeProfile =
      pkg.beforeDir !== undefined && pkg.beforeDir !== null
        ? await extractCapabilitiesFromDirectory(pkg.beforeDir, {
            ...options.extractionOptions,
            ...(pkg.beforeMetadata === undefined ? {} : { metadata: pkg.beforeMetadata }),
          })
        : null;
    const afterProfile = await extractCapabilitiesFromDirectory(pkg.afterDir, {
      ...options.extractionOptions,
      ...(pkg.afterMetadata === undefined ? {} : { metadata: pkg.afterMetadata }),
    });
    prepared.push({
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      ...(pkg.file === undefined ? {} : { file: pkg.file }),
      beforeVersion: pkg.beforeVersion,
      afterVersion: pkg.afterVersion,
      beforeProfile,
      afterProfile,
      ...(pkg.beforeMetadata === undefined ? {} : { beforeMetadata: pkg.beforeMetadata }),
      ...(pkg.afterMetadata === undefined ? {} : { afterMetadata: pkg.afterMetadata }),
      ...(pkg.delta === undefined ? {} : { delta: pkg.delta }),
    });
  }
  return scanIntentDrift({ ...options, packages: prepared });
}

function normalizeSarifUri(rawPath: string): string {
  let clean = rawPath.replaceAll('\\', '/').trim();
  while (clean.startsWith('./')) clean = clean.slice(2);
  while (clean.startsWith('/')) clean = clean.slice(1);
  // Strip control characters and unsafe URI characters while preserving valid workspace paths.
  let safe = '';
  for (let i = 0; i < clean.length; i += 1) {
    const code = clean.charCodeAt(i);
    const ch = clean[i] ?? '';
    if (code >= 32 && code <= 126 && !'<>%?#:\\'.includes(ch)) safe += ch;
  }
  const segments = safe.split('/').filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  return segments.length > 0 ? segments.join('/') : 'lockfile';
}

/**
 * Exports an `IntentDriftReport` as a standards-compliant SARIF 2.1.0 document compatible with
 * GitHub Code Scanning and Panoptes's own `intake-document` SARIF importer.
 */
export function intentDriftToSarif(report: IntentDriftReport): SarifLog {
  const ruleIndexById = new Map<IntentDriftRuleId, number>();
  INTENT_DRIFT_RULE_CATALOG.forEach((rule, index) => {
    ruleIndexById.set(rule.id, index);
  });

  const results: SarifResult[] = report.findings.map((finding) => {
    const ruleIndex = ruleIndexById.get(finding.ruleId) ?? 0;
    const uri = normalizeSarifUri(finding.file);
    const startLine = finding.line !== null && finding.line > 0 ? finding.line : 1;
    const hash = createHash('sha256')
      .update(`${finding.ruleId}\0${uri}\0${finding.anchor}`)
      .digest('hex')
      .slice(0, 32);

    return {
      ruleId: finding.ruleId,
      ruleIndex,
      level: SARIF_LEVEL[finding.severity],
      message: {
        text: `${finding.title}. ${finding.description}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine, startColumn: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: hash,
      },
      properties: {
        'security-severity': SARIF_SECURITY_SEVERITY[finding.severity],
        cwes: [...finding.cwes],
        ecosystem: finding.ecosystem,
        package: finding.package,
        anchor: finding.anchor,
        evidence: finding.evidence,
      },
    };
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: INTENT_DRIFT_SCANNER_NAME,
            version: report.version,
            informationUri: TOOL_INFO_URI,
            rules: INTENT_DRIFT_RULE_CATALOG,
          },
        },
        invocations: [{ executionSuccessful: true }],
        results,
      },
    ],
  };
}

export interface PullChangedFileInput {
  path: string;
  previousPath?: string | null;
  status: string;
  patch: string | null;
  afterText: string;
  beforeText?: string | null;
}

export interface PullBaseInventoryItem {
  ecosystem: string;
  package: string;
  version: string;
  sourcePath: string;
}

export interface PullIntentDriftOptions {
  files: readonly PullChangedFileInput[];
  baseInventory?: readonly PullBaseInventoryItem[];
  /** Whether the PR's base branch is watched/indexed in `baseInventory`. */
  baseWatched?: boolean;
  allowedRegistryHosts?: readonly string[];
  trustedActionOwners?: readonly string[];
  typosquatAllowlist?: readonly string[];
}

export interface PullIntentDriftReport extends IntentDriftReport {
  /** True when one or more modified/renamed lockfiles or workflows lacked exact before content. */
  incomplete: boolean;
  /** File paths whose before content was missing or could not be parsed cleanly. */
  missingBeforeFiles: readonly string[];
}

function mapInventoryEcosystem(raw: string): LockfileEcosystem | null {
  if (raw === 'npm') return 'npm';
  if (raw === 'cargo') return 'cargo';
  if (raw === 'pypi') return 'pypi';
  if (raw === 'github_actions' || raw === 'github-actions') return 'github-actions';
  return null;
}

function normalizeInventoryName(eco: LockfileEcosystem, raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (eco === 'pypi') return lower.replace(/[-_.]+/g, '-');
  if (eco === 'cargo') return lower.replace(/[-_]+/g, '-');
  if (eco === 'github-actions') {
    const parts = lower.split('/');
    if (parts.length >= 2) return `${parts[0] ?? ''}/${parts[1] ?? ''}`;
  }
  return lower;
}

/**
 * Runs a zero-network, deterministic Intent-Drift pass over the lockfiles and GitHub Actions
 * workflows modified by a pull request. Prefers caller-supplied `beforeText` (fetched from the
 * base commit) or reverses unified diff patches when available, and falls back to multi-version,
 * ecosystem-normalized base-branch inventory rows without flooding unwatched bases.
 */
export function scanPullIntentDrift(options: PullIntentDriftOptions): PullIntentDriftReport {
  const existingByEco: Record<LockfileEcosystem, Set<string>> = {
    npm: new Set(),
    cargo: new Set(),
    pypi: new Set(),
    'github-actions': new Set(),
  };

  interface BaseInventoryEntry {
    rawName: string;
    versions: Set<string>;
  }
  const baseByFile = new Map<string, Map<string, BaseInventoryEntry>>();

  for (const row of options.baseInventory ?? []) {
    const eco = mapInventoryEcosystem(row.ecosystem);
    if (eco === null) continue;
    existingByEco[eco].add(row.package);
    let fileMap = baseByFile.get(row.sourcePath);
    if (fileMap === undefined) {
      fileMap = new Map<string, BaseInventoryEntry>();
      baseByFile.set(row.sourcePath, fileMap);
    }
    const normName = normalizeInventoryName(eco, row.package);
    let entry = fileMap.get(normName);
    if (entry === undefined) {
      entry = { rawName: row.package, versions: new Set<string>() };
      fileMap.set(normName, entry);
    }
    entry.versions.add(row.version);
  }

  const deltas: DependencyDelta[] = [];
  const missingBeforeFiles: string[] = [];

  for (const file of options.files) {
    const kind = detectLockfileKind(file.path);
    if (kind === null) continue;
    const eco = ecosystemForLockfileKind(kind);

    let beforeText: string | null = null;
    if (file.beforeText !== undefined && file.beforeText !== null) {
      beforeText = file.beforeText;
    } else if (file.status === 'added') {
      beforeText = '';
    } else if (file.patch !== null) {
      beforeText = reconstructBeforeFromPatch(file.afterText, file.patch);
    }

    if (beforeText !== null) {
      try {
        const beforePkgs =
          beforeText.trim() === '' ? [] : parseLockfile(kind, beforeText, file.path);
        for (const pkg of beforePkgs) existingByEco[eco].add(pkg.name);
        deltas.push(...diffLockfiles(kind, beforeText, file.afterText, file.path));
      } catch {
        // Malformed lockfile or partial patch reconstruction is flagged incomplete so open findings do not close.
        missingBeforeFiles.push(file.path);
      }
      continue;
    }

    // Exact before snapshot is unavailable: record as incomplete so callers withhold auto-closure.
    missingBeforeFiles.push(file.path);

    let afterPkgs: LockedPackage[];
    try {
      afterPkgs = parseLockfile(kind, file.afterText, file.path);
    } catch {
      continue;
    }

    const baseVersions =
      file.status === 'renamed' &&
      file.previousPath !== undefined &&
      file.previousPath !== null &&
      file.previousPath !== ''
        ? (baseByFile.get(file.previousPath) ?? baseByFile.get(file.path))
        : baseByFile.get(file.path);

    if (options.baseWatched !== false && baseVersions !== undefined && baseVersions.size > 0) {
      const afterByNorm = new Map<string, { idx: number; pkg: LockedPackage }[]>();
      afterPkgs.forEach((pkg, idx) => {
        const norm = normalizeInventoryName(eco, pkg.name);
        const list = afterByNorm.get(norm) ?? [];
        list.push({ idx, pkg });
        afterByNorm.set(norm, list);
      });
      const matchedAfterIdx = new Set<number>();
      const syntheticBefore: LockedPackage[] = [];

      for (const [normName, entry] of baseVersions) {
        const candidates = afterByNorm.get(normName) ?? [];
        for (const version of entry.versions) {
          const match = candidates.find(
            (cand) =>
              !matchedAfterIdx.has(cand.idx) &&
              (cand.pkg.version === version ||
                (eco === 'github-actions' &&
                  (cand.pkg.action?.ref === version ||
                    cand.pkg.action?.versionComment === version)))
          );
          if (match !== undefined) {
            matchedAfterIdx.add(match.idx);
            syntheticBefore.push(match.pkg);
          } else {
            const nameForBefore =
              candidates[0]?.pkg.name ?? (eco === 'pypi' ? normName : entry.rawName);
            syntheticBefore.push({
              ecosystem: eco,
              name: nameForBefore,
              version,
              integrity: null,
              integrities: [],
              resolvedUrl: null,
              sourceHost: null,
              isGitOrUrl: false,
              hasInstallScript: null,
              dev: false,
              optional: false,
              direct: false,
              peerSignature: null,
              hasAttestation: null,
              file: file.path,
            });
          }
        }
      }
      deltas.push(...diffParsedLockfiles(kind, syntheticBefore, afterPkgs, file.path));
    } else if (eco === 'github-actions' && file.patch !== null) {
      // Bounded fallback for workflow files with un-reconstructable patches: diff only patch lines.
      const addedLinesText = file.patch
        .replaceAll('\r\n', '\n')
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.slice(1))
        .join('\n');
      const removedLinesText = file.patch
        .replaceAll('\r\n', '\n')
        .split('\n')
        .filter((l) => l.startsWith('-') && !l.startsWith('---'))
        .map((l) => l.slice(1))
        .join('\n');
      try {
        deltas.push(
          ...diffLockfiles('github-workflow', removedLinesText, addedLinesText, file.path)
        );
      } catch {
        // Ignore malformed patch excerpt.
      }
    }
    // When baseRef is unwatched or baseInventory has no entries for a modified file, do not emit
    // every pre-existing package in afterPkgs as `added` (avoids flooding 500 false findings).
  }

  const report = scanIntentDrift({
    deltas,
    existingDependencies: {
      npm: [...existingByEco.npm],
      cargo: [...existingByEco.cargo],
      pypi: [...existingByEco.pypi],
      'github-actions': [...existingByEco['github-actions']],
    },
    ...(options.allowedRegistryHosts === undefined
      ? {}
      : { allowedRegistryHosts: options.allowedRegistryHosts }),
    ...(options.trustedActionOwners === undefined
      ? {}
      : { trustedActionOwners: options.trustedActionOwners }),
    ...(options.typosquatAllowlist === undefined
      ? {}
      : {
          typosquatAllowlist: {
            npm: options.typosquatAllowlist,
            cargo: options.typosquatAllowlist,
            pypi: options.typosquatAllowlist,
            'github-actions': options.typosquatAllowlist,
          },
        }),
  });

  return {
    ...report,
    incomplete: missingBeforeFiles.length > 0,
    missingBeforeFiles,
  };
}
