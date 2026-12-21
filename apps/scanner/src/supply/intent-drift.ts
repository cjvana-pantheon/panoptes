// Zero-Day Supply-Chain "Intent-Drift" Scanner orchestrator, native SARIF 2.1.0 exporter,
// and pull-request diff scanning adapter. Deterministic-first, zero external runtime
// dependencies, low-noise, and pure ASCII.

import { createHash } from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import {
  type ExtractedRoute,
  type SourceFile as AuthSourceFile,
  extractRoutes,
  normalizeRoutePath,
} from '../auth-parity/extract-routes.js';
import { isInherentlyPublicRoute } from '../auth-parity/matrix.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../code/classification.js';
import {
  type ActionUpdateProvenance,
  type CapabilityExtractionOptions,
  type CapabilityProfile,
  type IntentDriftFinding,
  type IntentDriftRuleId,
  type IntentDriftSeverity,
  type PackageMetadata,
  type PullProvenanceContext,
  type SourceFileInput,
  analyzeIntentDrift,
  extractCapabilitiesFromDirectory,
  extractCapabilitiesFromFiles,
  resolvePullActionProvenance,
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
  /** Verified provenance for GitHub Actions moving-tag patch-pin SHA updates. */
  actionProvenance?: ActionUpdateProvenance;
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
        ...(input.actionProvenance === undefined
          ? {}
          : { actionProvenance: input.actionProvenance }),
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
        ...(input.actionProvenance === undefined
          ? {}
          : { actionProvenance: input.actionProvenance }),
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
  /** Authenticated pull-request context for GitHub Actions moving-tag patch-pin provenance. */
  pullContext?: PullProvenanceContext;
  /** Explicit verified provenance override (e.g. from signed local commits or release API checks). */
  actionProvenance?: ActionUpdateProvenance;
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

  const resolvedActionProvenance =
    options.actionProvenance ?? resolvePullActionProvenance(options.pullContext);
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
    ...(resolvedActionProvenance === undefined
      ? {}
      : { actionProvenance: resolvedActionProvenance }),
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

// ============================================================================
// Intent-Drift v2: Declared Security Policy, OpenAPI & Comment vs. Capability Drift
// ============================================================================

export const POLICY_INTENT_DRIFT_RULE_IDS = [
  'intent-drift-doc-claim-contradiction',
  'intent-drift-openapi-auth-mismatch',
  'intent-drift-comment-capability-mismatch',
] as const;

export type PolicyIntentDriftRuleId = (typeof POLICY_INTENT_DRIFT_RULE_IDS)[number];

export interface PolicyIntentDriftFinding {
  ruleId: PolicyIntentDriftRuleId;
  severity: IntentDriftSeverity;
  title: string;
  description: string;
  remediation: string;
  file: string;
  line: number;
  declaredFile: string;
  declaredLine: number;
  anchor: string;
  cwes: readonly string[];
  evidence: Record<string, string | number | boolean | null>;
}

export interface PolicyIntentDriftReport {
  scanner: typeof INTENT_DRIFT_SCANNER_ID;
  version: string;
  filesAnalyzed: number;
  routesAnalyzed: number;
  openApiOperationsAnalyzed: number;
  findings: readonly PolicyIntentDriftFinding[];
  summary: {
    totalFindings: number;
    bySeverity: Record<IntentDriftSeverity, number>;
    byRule: Record<PolicyIntentDriftRuleId, number>;
  };
}

export interface PolicyIntentDriftOptions {
  /** Include test/fixture files (default: false -- always skips tests and OpenGrep rule cases). */
  includeTests?: boolean;
}

export interface PolicySarifDescriptor {
  id: PolicyIntentDriftRuleId;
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

export const POLICY_INTENT_DRIFT_RULE_CATALOG: readonly PolicySarifDescriptor[] = [
  {
    id: 'intent-drift-doc-claim-contradiction',
    name: 'SecurityDocClaimContradiction',
    shortDescription: {
      text: 'Actual code or schema contradicts an explicit guarantee in SECURITY.md or policy docs',
    },
    fullDescription: {
      text:
        'A repository security policy document (such as SECURITY.md) explicitly asserts a ' +
        'security invariant (all API routes authenticated, read-only service, no shell execution, ' +
        'or RLS enabled on all tables), while concrete handlers or migrations violate that guarantee.',
    },
    help: {
      text:
        'Either enforce the documented security control in code/SQL or update the security policy ' +
        'to accurately document approved exceptions.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.5',
      precision: 'high',
      tags: ['security', 'intent-drift', 'policy', 'CWE-862', 'CWE-693'],
    },
  },
  {
    id: 'intent-drift-openapi-auth-mismatch',
    name: 'OpenApiAuthDeclarationMismatch',
    shortDescription: {
      text: 'OpenAPI security declaration diverges from actual route handler auth or role enforcement',
    },
    fullDescription: {
      text:
        'An OpenAPI / Swagger specification declares authentication or privileged role scopes for ' +
        'an operation, while the implemented route handler omits the corresponding auth or role guard ' +
        '(or an undocumented unauthenticated mutating route exists under the API prefix).',
    },
    help: {
      text:
        'Enforce matching authentication and RBAC middleware on the handler, and keep the OpenAPI ' +
        'specification synchronized with every exposed route.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '9.0',
      precision: 'high',
      tags: ['security', 'intent-drift', 'openapi', 'CWE-862', 'CWE-863'],
    },
  },
  {
    id: 'intent-drift-comment-capability-mismatch',
    name: 'CommentClaimCapabilityMismatch',
    shortDescription: {
      text: 'Code comment claims read-only, admin-only, auth-required, or tenant-scoped behavior contradicted by handler',
    },
    fullDescription: {
      text:
        'A comment or docstring immediately above a route or handler claims the endpoint is ' +
        'read-only, admin-only, authenticated-only, or tenant-scoped, but the actual implementation ' +
        'performs mutations or omits the claimed authorization or tenant-scoping check.',
    },
    help: {
      text:
        'Add the missing guard/scoping check or remove unsafe write/exec sinks so runtime behavior ' +
        'matches the documented security contract.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      'security-severity': '8.5',
      precision: 'high',
      tags: ['security', 'intent-drift', 'code-contract', 'CWE-862', 'CWE-639'],
    },
  },
];

const POLICY_MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const POLICY_PRIVILEGED_SEG_RE =
  /(?:^|\/)(?:admin|superadmin|ops|internal|staff|billing|payments|export|exports|secrets)(?:\/|$)/i;
const ASPIRATIONAL_OR_NEGATED_RE =
  /\b(?:todo|fixme|planned|future|roadmap|not\s+yet|missing|lacks?|without|currently\s+unauthenticated|not\s+read-?only|not\s+admin-?only|warning|should\s+be|needs?\s+to\s+be|example\s+of|anti-?pattern)\b/i;

const WRITE_SINK_RE =
  /\.(?:insert|update|upsert|delete|deleteMany|updateMany|destroy|remove|create|save|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+[A-Za-z_"`][A-Za-z0-9_."`]{0,50}\s+SET\b|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b|\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\bos\.system\s*\(/i;

const SHELL_EXEC_RE =
  /\b(?:child_process|execSync|spawnSync|execFileSync|subprocess\.(?:run|Popen|call|check_call|check_output)|os\.system|os\.popen|exec\.Command|Command::new)\b/;

interface ParsedOpenApiOp {
  specFile: string;
  specLine: number;
  method: string;
  rawPath: string;
  normalizedPath: string;
  requiresAuth: boolean;
  explicitPublic: boolean;
  requiresAdminRole: boolean;
  declaredSchemes: string[];
}

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isSecurityDocPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  return (
    base === 'security.md' ||
    base === 'security-policy.md' ||
    base === 'policy.md' ||
    (lower.startsWith('docs/') && base.includes('security') && base.endsWith('.md'))
  );
}

function isOpenApiSpecCandidate(file: AuthSourceFile): boolean {
  const lower = file.path.toLowerCase();
  if (!lower.endsWith('.json') && !lower.endsWith('.yaml') && !lower.endsWith('.yml')) {
    return false;
  }
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  if (
    base.includes('openapi') ||
    base.includes('swagger') ||
    /^\s*"?(?:openapi|swagger)"?\s*:/m.test(file.content.slice(0, 2048))
  ) {
    return true;
  }
  return false;
}

function findLineNumber(text: string, needle: string): number {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    if ((lines[i] ?? '').includes(needle)) return i + 1;
  }
  return 1;
}

function extractOpenApiBasePath(doc: Record<string, unknown>): string {
  if (typeof doc.basePath === 'string' && doc.basePath.startsWith('/')) {
    return doc.basePath === '/' ? '' : doc.basePath.replace(/\/+$/, '');
  }
  if (Array.isArray(doc.servers)) {
    for (const s of doc.servers) {
      if (!isPlainObj(s) || typeof s.url !== 'string') continue;
      const url = s.url.trim();
      if (url.startsWith('/')) return url === '/' ? '' : url.replace(/\/+$/, '');
      try {
        const parsed = new URL(url);
        if (parsed.pathname && parsed.pathname !== '/') {
          return parsed.pathname.replace(/\/+$/, '');
        }
      } catch {
        // Ignore templated URLs like https://{host}/api
        const pathMatch = /^https?:\/\/[^/]+(\/[^\s?]*)/.exec(url);
        if (pathMatch?.[1] && pathMatch[1] !== '/') {
          return pathMatch[1].replace(/\/+$/, '');
        }
      }
    }
  }
  return '';
}

function inspectSecurityArray(sec: unknown): {
  hasAuth: boolean;
  explicitPublic: boolean;
  hasAdminScope: boolean;
  schemes: string[];
} {
  if (!Array.isArray(sec)) {
    return { hasAuth: false, explicitPublic: false, hasAdminScope: false, schemes: [] };
  }
  if (sec.length === 0) {
    return { hasAuth: false, explicitPublic: true, hasAdminScope: false, schemes: [] };
  }
  const schemes: string[] = [];
  let hasEmptyObj = false;
  let hasAdminScope = false;
  for (const item of sec) {
    if (!isPlainObj(item)) continue;
    const keys = Object.keys(item);
    if (keys.length === 0) {
      hasEmptyObj = true;
      continue;
    }
    for (const k of keys) {
      schemes.push(k);
      if (/admin|superadmin|staff|ops|owner/i.test(k)) hasAdminScope = true;
      const scopes = item[k];
      if (Array.isArray(scopes)) {
        for (const sc of scopes) {
          if (
            typeof sc === 'string' &&
            /\b(?:admin|superadmin|staff|ops|owner|billing:write|role:admin)\b/i.test(sc)
          ) {
            hasAdminScope = true;
          }
        }
      }
    }
  }
  return {
    hasAuth: schemes.length > 0 && !hasEmptyObj,
    explicitPublic: hasEmptyObj || schemes.length === 0,
    hasAdminScope,
    schemes: [...new Set(schemes)].sort(),
  };
}

function parseOpenApiOperations(file: AuthSourceFile): ParsedOpenApiOp[] {
  let doc: unknown;
  try {
    doc = file.path.toLowerCase().endsWith('.json')
      ? (JSON.parse(file.content) as unknown)
      : (parseYaml(file.content) as unknown);
  } catch {
    return [];
  }
  if (!isPlainObj(doc)) return [];
  if (typeof doc.openapi !== 'string' && typeof doc.swagger !== 'string') return [];
  if (!isPlainObj(doc.paths)) return [];

  const basePath = extractOpenApiBasePath(doc);
  const globalSec = inspectSecurityArray(doc.security);
  const ops: ParsedOpenApiOp[] = [];
  const httpMethods = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);

  for (const [rawPathKey, rawPathItem] of Object.entries(doc.paths)) {
    if (!isPlainObj(rawPathItem)) continue;
    const combinedPath =
      basePath !== '' && !rawPathKey.startsWith(basePath)
        ? `${basePath}${rawPathKey.startsWith('/') ? rawPathKey : `/${rawPathKey}`}`
        : rawPathKey;
    const normPath = normalizeRoutePath(combinedPath);
    const pathLine = findLineNumber(file.content, rawPathKey);

    for (const [mKey, rawOp] of Object.entries(rawPathItem)) {
      if (!httpMethods.has(mKey.toLowerCase()) || !isPlainObj(rawOp)) continue;
      const hasOpSec = Array.isArray(rawOp.security);
      const opSec = hasOpSec ? inspectSecurityArray(rawOp.security) : globalSec;

      const xRoleRaw =
        typeof rawOp['x-required-role'] === 'string'
          ? rawOp['x-required-role']
          : typeof rawOp['x-role'] === 'string'
            ? rawOp['x-role']
            : Array.isArray(rawOp['x-roles'])
              ? rawOp['x-roles'].join(',')
              : '';
      const descText = `${typeof rawOp.summary === 'string' ? rawOp.summary : ''} ${
        typeof rawOp.description === 'string' ? rawOp.description : ''
      }`;
      const descRequiresAdmin =
        /\b(?:admin[\s-]only|requires?\s+(?:an?\s+)?(?:admin|superadmin|staff|owner)\s+(?:role|privilege|access)|superadmin[\s-]only)\b/i.test(
          descText
        ) && !ASPIRATIONAL_OR_NEGATED_RE.test(descText);
      const requiresAdminRole =
        opSec.hasAdminScope ||
        /\b(?:admin|superadmin|staff|ops|owner)\b/i.test(xRoleRaw) ||
        descRequiresAdmin;

      ops.push({
        specFile: file.path,
        specLine: pathLine,
        method: mKey.toUpperCase(),
        rawPath: combinedPath,
        normalizedPath: normPath,
        requiresAuth: opSec.hasAuth,
        explicitPublic: hasOpSec ? opSec.explicitPublic : globalSec.explicitPublic,
        requiresAdminRole,
        declaredSchemes: opSec.schemes,
      });
    }
  }
  return ops;
}

function stripDocCodeFences(markdown: string): { line: number; text: string }[] {
  const lines = markdown.split('\n');
  const out: { line: number; text: string }[] = [];
  let inFence = false;
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i] ?? '';
    if (/^\s*(?:```|~~~)/.test(ln)) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) out.push({ line: i + 1, text: ln });
  }
  return out;
}

interface SecurityDocClaim {
  kind: 'all_api_auth' | 'read_only_service' | 'no_shell_exec' | 'rls_all_tables';
  file: string;
  line: number;
  excerpt: string;
}

function extractSecurityDocClaims(files: readonly AuthSourceFile[]): SecurityDocClaim[] {
  const claims: SecurityDocClaim[] = [];
  for (const file of files) {
    if (!isSecurityDocPath(file.path)) continue;
    const seenKinds = new Set<string>();
    for (const { line, text } of stripDocCodeFences(file.content)) {
      const trimmed = text.trim();
      if (trimmed.length === 0 || ASPIRATIONAL_OR_NEGATED_RE.test(trimmed)) continue;

      if (
        !seenKinds.has('all_api_auth') &&
        /\b(?:all\s+(?:api\s+)?(?:endpoints?|routes?)\s+(?:require|enforce|mandate)\s+auth(?:entication)?|every\s+(?:api\s+)?(?:endpoint|route)\s+(?:requires?|enforces?)\s+auth(?:entication)?|(?:no|zero)\s+unauthenticated\s+(?:api\s+)?(?:endpoints?|routes?))\b/i.test(
          trimmed
        )
      ) {
        seenKinds.add('all_api_auth');
        claims.push({
          kind: 'all_api_auth',
          file: file.path,
          line,
          excerpt: trimmed.slice(0, 140),
        });
      }
      if (
        !seenKinds.has('read_only_service') &&
        /\b(?:strictly\s+read-?only|read-?only\s+(?:service|api|scanner|mode)|does\s+not\s+(?:mutate|modify|write)\s+(?:database|data|state)|zero\s+(?:write|mutating)\s+operations?)\b/i.test(
          trimmed
        )
      ) {
        seenKinds.add('read_only_service');
        claims.push({
          kind: 'read_only_service',
          file: file.path,
          line,
          excerpt: trimmed.slice(0, 140),
        });
      }
      if (
        !seenKinds.has('no_shell_exec') &&
        /\b(?:never\s+(?:executes?|invokes?|spawns?)\s+(?:shell|subprocess|external)\s+commands?|zero\s+(?:shell|subprocess)\s+execution|no\s+(?:child_process|shell\s+execution|subprocess\s+calls?))\b/i.test(
          trimmed
        )
      ) {
        seenKinds.add('no_shell_exec');
        claims.push({
          kind: 'no_shell_exec',
          file: file.path,
          line,
          excerpt: trimmed.slice(0, 140),
        });
      }
      if (
        !seenKinds.has('rls_all_tables') &&
        /\b(?:(?:rls|row[- ]level\s+security)\s+is\s+(?:enabled|enforced)\s+on\s+(?:all|every)\s+tables?|(?:all|every)\s+tables?\s+(?:have|enforce)\s+(?:rls|row[- ]level\s+security))\b/i.test(
          trimmed
        )
      ) {
        seenKinds.add('rls_all_tables');
        claims.push({
          kind: 'rls_all_tables',
          file: file.path,
          line,
          excerpt: trimmed.slice(0, 140),
        });
      }
    }
  }
  return claims;
}

function extractLeadingCommentBlock(
  lines: readonly string[],
  targetLine1: number
): { text: string; startLine: number } | null {
  const commentLines: string[] = [];
  let startLine = targetLine1;
  let idx = targetLine1 - 2; // 0-based line immediately above `targetLine1`
  let seen = 0;

  while (idx >= 0 && seen < 12) {
    const raw = lines[idx] ?? '';
    const trimmed = raw.trim();
    if (trimmed === '') {
      if (commentLines.length > 0) break;
      idx -= 1;
      seen += 1;
      continue;
    }
    // Allow decorators/attributes (`@app.get`, `#[get(...)]`) between comment and handler
    if ((trimmed.startsWith('@') || trimmed.startsWith('#[')) && commentLines.length === 0) {
      idx -= 1;
      seen += 1;
      continue;
    }
    if (
      trimmed.startsWith('//') ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('/*') ||
      trimmed.startsWith('*') ||
      trimmed.endsWith('*/')
    ) {
      commentLines.unshift(trimmed);
      startLine = idx + 1;
      idx -= 1;
      seen += 1;
      continue;
    }
    break;
  }

  // Also check Python docstring immediately after `def ...:` on lines targetLine1..targetLine1+3
  if (commentLines.length === 0) {
    for (let k = targetLine1; k < Math.min(lines.length, targetLine1 + 4); k += 1) {
      const tr = (lines[k] ?? '').trim();
      if (tr.startsWith('"""') || tr.startsWith("'''")) {
        commentLines.push(tr);
        startLine = k + 1;
        break;
      }
    }
  }

  if (commentLines.length === 0) return null;
  return { text: commentLines.join(' '), startLine };
}

function sliceHandlerSnippet(lines: readonly string[], startLine1: number, maxLines = 30): string {
  const startIdx = Math.max(0, startLine1 - 1);
  return lines.slice(startIdx, Math.min(lines.length, startIdx + maxLines)).join('\n');
}

/**
 * Detects deterministic security intent drift between declared docs (`SECURITY.md`),
 * OpenAPI auth/role declarations, inline code security comments (`read-only`, `admin-only`,
 * `authenticated-only`, `tenant-scoped`), and actual implemented route/handler capabilities.
 */
export function scanPolicyIntentDrift(
  files: readonly AuthSourceFile[],
  options: PolicyIntentDriftOptions = {}
): PolicyIntentDriftReport {
  const includeTests = options.includeTests ?? false;
  const scannableFiles = files.filter(
    (f) =>
      !isStaticAnalysisRulePath(f.path) &&
      !isStaticAnalysisRuleContent(f.path, f.content) &&
      (includeTests || !isTestOrFixturePath(f.path))
  );

  const fileMap = new Map<string, AuthSourceFile>(scannableFiles.map((f) => [f.path, f]));
  const routes = extractRoutes(scannableFiles, { includeTests });
  const findings: PolicyIntentDriftFinding[] = [];
  const seenAnchors = new Set<string>();

  const pushUnique = (finding: PolicyIntentDriftFinding): void => {
    const key = `${finding.ruleId}\0${finding.anchor}`;
    if (seenAnchors.has(key)) return;
    seenAnchors.add(key);
    findings.push(finding);
  };

  // -------------------------------------------------------------------------
  // 1. Security documentation claims (`SECURITY.md` / `docs/security*.md`)
  // -------------------------------------------------------------------------
  const docClaims = extractSecurityDocClaims(scannableFiles);
  for (const claim of docClaims) {
    if (claim.kind === 'all_api_auth') {
      for (const route of routes) {
        if (route.framework === 'supabase-edge') continue;
        if (isInherentlyPublicRoute(route)) continue;
        if (route.authGuards.length > 0 || route.roleGuards.length > 0) continue;
        const isMut = POLICY_MUTATING_METHODS.has(route.method);
        pushUnique({
          ruleId: 'intent-drift-doc-claim-contradiction',
          severity:
            isMut || POLICY_PRIVILEGED_SEG_RE.test(route.normalizedPath) ? 'critical' : 'high',
          title: `Unauthenticated route ${route.method} ${route.path} contradicts "${claim.file}" auth guarantee`,
          description:
            `${claim.file}:${claim.line} declares "${claim.excerpt}", but ${route.method} ${route.path} ` +
            `at ${route.file}:${route.line} (${route.framework}) has no authentication guard.`,
          remediation:
            `Enforce authentication on ${route.method} ${route.path}, or mark intentionally public ` +
            'endpoints with // panoptes-auth: public and document the exception in SECURITY.md.',
          file: route.file,
          line: route.line,
          declaredFile: claim.file,
          declaredLine: claim.line,
          anchor: `policy-drift:doc:all-api-auth:${route.file}:${route.method}:${route.normalizedPath}`,
          cwes: ['CWE-862', 'CWE-306'],
          evidence: {
            claim_kind: claim.kind,
            declared_file: claim.file,
            declared_line: claim.line,
            declared_excerpt: claim.excerpt,
            route: route.path,
            method: route.method,
            framework: route.framework,
          },
        });
      }
    } else if (claim.kind === 'read_only_service') {
      for (const route of routes) {
        if (!POLICY_MUTATING_METHODS.has(route.method)) continue;
        const src = fileMap.get(route.file);
        const snippet = src ? sliceHandlerSnippet(src.content.split('\n'), route.line) : '';
        if (!route.performsDataMutationOrRead && !WRITE_SINK_RE.test(snippet)) continue;
        pushUnique({
          ruleId: 'intent-drift-doc-claim-contradiction',
          severity: 'high',
          title: `Mutating route ${route.method} ${route.path} contradicts read-only guarantee in ${claim.file}`,
          description:
            `${claim.file}:${claim.line} declares "${claim.excerpt}", but ${route.method} ${route.path} ` +
            `at ${route.file}:${route.line} performs mutating data or write operations.`,
          remediation:
            'Remove write operations from the read-only service or update the security policy to ' +
            'reflect authorized write capabilities and approval gates.',
          file: route.file,
          line: route.line,
          declaredFile: claim.file,
          declaredLine: claim.line,
          anchor: `policy-drift:doc:read-only:${route.file}:${route.method}:${route.normalizedPath}`,
          cwes: ['CWE-693', 'CWE-269'],
          evidence: {
            claim_kind: claim.kind,
            declared_file: claim.file,
            declared_line: claim.line,
            declared_excerpt: claim.excerpt,
            route: route.path,
            method: route.method,
          },
        });
      }
    } else if (claim.kind === 'no_shell_exec') {
      for (const file of scannableFiles) {
        if (!/\.(?:[cm]?[jt]sx?|py|go|rs)$/.test(file.path.toLowerCase())) continue;
        const lines = file.content.split('\n');
        for (let i = 0; i < lines.length; i += 1) {
          const ln = lines[i] ?? '';
          const trimmed = ln.trim();
          if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
            continue;
          }
          if (SHELL_EXEC_RE.test(ln)) {
            pushUnique({
              ruleId: 'intent-drift-doc-claim-contradiction',
              severity: 'high',
              title: `Subprocess/shell execution in ${file.path}:${i + 1} contradicts ${claim.file}`,
              description:
                `${claim.file}:${claim.line} declares "${claim.excerpt}", but ${file.path}:${i + 1} ` +
                'invokes subprocess or shell execution APIs.',
              remediation:
                'Remove subprocess invocation or update the security policy with strict argv allowlists.',
              file: file.path,
              line: i + 1,
              declaredFile: claim.file,
              declaredLine: claim.line,
              anchor: `policy-drift:doc:no-shell:${file.path}`,
              cwes: ['CWE-78', 'CWE-693'],
              evidence: {
                claim_kind: claim.kind,
                declared_file: claim.file,
                declared_line: claim.line,
                declared_excerpt: claim.excerpt,
              },
            });
            break;
          }
        }
      }
    } else if (claim.kind === 'rls_all_tables') {
      for (const file of scannableFiles) {
        if (!file.path.toLowerCase().endsWith('.sql')) continue;
        const lines = file.content.split('\n');
        for (let i = 0; i < lines.length; i += 1) {
          const ln = lines[i] ?? '';
          if (/^\s*--/.test(ln)) continue;
          if (/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(ln)) {
            pushUnique({
              ruleId: 'intent-drift-doc-claim-contradiction',
              severity: 'critical',
              title: `DISABLE ROW LEVEL SECURITY in ${file.path}:${i + 1} contradicts ${claim.file}`,
              description:
                `${claim.file}:${claim.line} declares "${claim.excerpt}", but ${file.path}:${i + 1} ` +
                'explicitly disables PostgreSQL Row Level Security.',
              remediation:
                'Keep Row Level Security enabled with least-privilege policies on every table.',
              file: file.path,
              line: i + 1,
              declaredFile: claim.file,
              declaredLine: claim.line,
              anchor: `policy-drift:doc:rls-disabled:${file.path}:${i + 1}`,
              cwes: ['CWE-862', 'CWE-284'],
              evidence: {
                claim_kind: claim.kind,
                declared_file: claim.file,
                declared_line: claim.line,
                declared_excerpt: claim.excerpt,
              },
            });
          }
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // 2. OpenAPI auth & role declarations vs. implemented route handlers
  // -------------------------------------------------------------------------
  const openApiOps: ParsedOpenApiOp[] = [];
  for (const file of scannableFiles) {
    if (isOpenApiSpecCandidate(file)) {
      openApiOps.push(...parseOpenApiOperations(file));
    }
  }

  if (openApiOps.length > 0) {
    const routesByKey = new Map<string, ExtractedRoute[]>();
    for (const r of routes) {
      if (r.framework === 'supabase-edge') continue;
      const key = `${r.method}\0${r.normalizedPath}`;
      const list = routesByKey.get(key) ?? [];
      list.push(r);
      routesByKey.set(key, list);
    }

    const declaredKeys = new Set<string>();
    const declaredPrefixes = new Set<string>();

    for (const op of openApiOps) {
      declaredKeys.add(`${op.method}\0${op.normalizedPath}`);
      const firstSeg = op.normalizedPath.split('/').filter((s) => s !== '')[0];
      if (firstSeg !== undefined) declaredPrefixes.add(`/${firstSeg}`);

      const matchedRoutes = [
        ...(routesByKey.get(`${op.method}\0${op.normalizedPath}`) ?? []),
        ...(routesByKey.get(`ANY\0${op.normalizedPath}`) ?? []),
      ];

      // Spec declares explicit public (`security: []`) on a privileged mutating route
      if (
        op.explicitPublic &&
        POLICY_MUTATING_METHODS.has(op.method) &&
        POLICY_PRIVILEGED_SEG_RE.test(op.normalizedPath)
      ) {
        const impl = matchedRoutes[0];
        if (impl === undefined || (impl.authGuards.length === 0 && impl.roleGuards.length === 0)) {
          pushUnique({
            ruleId: 'intent-drift-openapi-auth-mismatch',
            severity: 'high',
            title: `OpenAPI marks privileged mutating route ${op.method} ${op.rawPath} public (security: [])`,
            description:
              `${op.specFile}:${op.specLine} overrides security to empty ([]) on privileged ` +
              `mutating operation ${op.method} ${op.rawPath} with no handler authentication guard.`,
            remediation:
              'Require authentication and role checks in both the OpenAPI security declaration and the route handler.',
            file: impl?.file ?? op.specFile,
            line: impl?.line ?? op.specLine,
            declaredFile: op.specFile,
            declaredLine: op.specLine,
            anchor: `policy-drift:openapi:public-priv:${op.specFile}:${op.method}:${op.normalizedPath}`,
            cwes: ['CWE-306', 'CWE-862'],
            evidence: {
              mismatch_kind: 'openapi_public_privileged_mutation',
              spec_file: op.specFile,
              spec_line: op.specLine,
              method: op.method,
              path: op.rawPath,
            },
          });
        }
      }

      for (const route of matchedRoutes) {
        // Spec declares auth required, handler enforces NO auth guards!
        if (op.requiresAuth && route.authGuards.length === 0 && route.roleGuards.length === 0) {
          const isCrit =
            POLICY_MUTATING_METHODS.has(route.method) ||
            POLICY_PRIVILEGED_SEG_RE.test(route.normalizedPath);
          pushUnique({
            ruleId: 'intent-drift-openapi-auth-mismatch',
            severity: isCrit ? 'critical' : 'high',
            title: `Handler ${route.method} ${route.path} omits auth required by OpenAPI (${op.declaredSchemes.join(', ') || 'security'})`,
            description:
              `${op.specFile}:${op.specLine} declares authentication (${op.declaredSchemes.join(', ')}) ` +
              `for ${op.method} ${op.rawPath}, but handler at ${route.file}:${route.line} (${route.framework}) ` +
              'enforces no authentication guard.',
            remediation:
              `Add authentication middleware/verification to ${route.method} ${route.path} matching ` +
              `OpenAPI security scheme(s) (${op.declaredSchemes.join(', ')}).`,
            file: route.file,
            line: route.line,
            declaredFile: op.specFile,
            declaredLine: op.specLine,
            anchor: `policy-drift:openapi:missing-auth:${route.file}:${route.method}:${route.normalizedPath}`,
            cwes: ['CWE-862', 'CWE-306'],
            evidence: {
              mismatch_kind: 'openapi_auth_missing_in_handler',
              spec_file: op.specFile,
              spec_line: op.specLine,
              declared_schemes: op.declaredSchemes.join(', '),
              method: route.method,
              path: route.path,
              framework: route.framework,
            },
          });
        } else if (op.requiresAdminRole && route.roleGuards.length === 0) {
          // Spec declares admin/role scope, handler only enforces basic auth (or no role check)!
          pushUnique({
            ruleId: 'intent-drift-openapi-auth-mismatch',
            severity: 'high',
            title: `Handler ${route.method} ${route.path} omits admin/role guard declared in OpenAPI`,
            description:
              `${op.specFile}:${op.specLine} declares privileged admin/role requirements for ` +
              `${op.method} ${op.rawPath}, but handler at ${route.file}:${route.line} enforces no role guard.`,
            remediation: `Enforce an explicit admin/role guard on ${route.method} ${route.path} matching the OpenAPI contract.`,
            file: route.file,
            line: route.line,
            declaredFile: op.specFile,
            declaredLine: op.specLine,
            anchor: `policy-drift:openapi:missing-role:${route.file}:${route.method}:${route.normalizedPath}`,
            cwes: ['CWE-863', 'CWE-862'],
            evidence: {
              mismatch_kind: 'openapi_role_missing_in_handler',
              spec_file: op.specFile,
              spec_line: op.specLine,
              method: route.method,
              path: route.path,
              framework: route.framework,
            },
          });
        }
      }
    }

    // Detect undocumented shadow unauthenticated mutating routes under the OpenAPI API prefix
    const firstSpec = openApiOps[0]!;
    for (const route of routes) {
      if (route.framework === 'supabase-edge') continue;
      if (isInherentlyPublicRoute(route)) continue;
      if (!POLICY_MUTATING_METHODS.has(route.method)) continue;
      if (route.authGuards.length > 0 || route.roleGuards.length > 0) continue;
      const inDeclaredPrefix = [...declaredPrefixes].some(
        (pref) => route.normalizedPath === pref || route.normalizedPath.startsWith(`${pref}/`)
      );
      if (!inDeclaredPrefix) continue;
      if (declaredKeys.has(`${route.method}\0${route.normalizedPath}`)) continue;

      pushUnique({
        ruleId: 'intent-drift-openapi-auth-mismatch',
        severity: 'high',
        title: `Undocumented shadow mutating route ${route.method} ${route.path} lacks authentication`,
        description:
          `${route.method} ${route.path} at ${route.file}:${route.line} is absent from ` +
          `${firstSpec.specFile} and enforces no authentication guard.`,
        remediation:
          `Document ${route.method} ${route.path} in ${firstSpec.specFile} with an explicit security ` +
          'scheme and enforce authentication in the handler.',
        file: route.file,
        line: route.line,
        declaredFile: firstSpec.specFile,
        declaredLine: 1,
        anchor: `policy-drift:openapi:shadow-route:${route.file}:${route.method}:${route.normalizedPath}`,
        cwes: ['CWE-862', 'CWE-1059'],
        evidence: {
          mismatch_kind: 'undocumented_unauth_mutating_route',
          spec_file: firstSpec.specFile,
          method: route.method,
          path: route.path,
          framework: route.framework,
        },
      });
    }
  }

  // -------------------------------------------------------------------------
  // 3. Inline code comments / docstrings claiming read-only / admin-only / auth / tenant-scoped
  // -------------------------------------------------------------------------
  for (const route of routes) {
    const src = fileMap.get(route.file);
    if (src === undefined) continue;
    const lines = src.content.split('\n');
    const comment = extractLeadingCommentBlock(lines, route.line);
    if (comment === null || ASPIRATIONAL_OR_NEGATED_RE.test(comment.text)) continue;

    const snippet = sliceHandlerSnippet(lines, route.line);
    const claimsReadOnly =
      /\b(?:read-?only|readonly|does\s+not\s+(?:mutate|modify|write)|no\s+side\s+effects?|safe\s+read)\b/i.test(
        comment.text
      );
    const claimsAdminOnly =
      /\b(?:admin-?only|superadmin-?only|staff-?only|owner-?only|ops-?only|requires?\s+(?:an?\s+)?(?:admin|superadmin|staff|owner|privileged)\s*(?:role|auth|access|privileges?)?)\b/i.test(
        comment.text
      );
    const claimsAuthOnly =
      /\b(?:authenticated[- ]only|auth[- ]required|requires?\s+auth(?:entication)?|must\s+be\s+authenticated|logged-?in\s+users?\s+only)\b/i.test(
        comment.text
      );
    const claimsTenantScoped =
      /\b(?:tenant-?scoped|org-?scoped|owner-?scoped|scoped\s+to\s+(?:caller|current|authenticated)\s+(?:tenant|org|organization|user))\b/i.test(
        comment.text
      );

    if (
      claimsReadOnly &&
      (POLICY_MUTATING_METHODS.has(route.method) || WRITE_SINK_RE.test(snippet))
    ) {
      pushUnique({
        ruleId: 'intent-drift-comment-capability-mismatch',
        severity: 'high',
        title: `Handler ${route.method} ${route.path} claims read-only in comment but performs mutating/write operations`,
        description:
          `Comment at ${route.file}:${comment.startLine} claims read-only behavior, but ` +
          `${route.method} ${route.path} at ${route.file}:${route.line} is mutating or invokes write/exec sinks.`,
        remediation:
          'Remove write/exec sinks from the read-only handler or correct the route method and contract comment.',
        file: route.file,
        line: route.line,
        declaredFile: route.file,
        declaredLine: comment.startLine,
        anchor: `policy-drift:comment:read-only:${route.file}:${route.method}:${route.normalizedPath}`,
        cwes: ['CWE-693', 'CWE-269'],
        evidence: {
          claim_kind: 'comment_read_only',
          comment_line: comment.startLine,
          method: route.method,
          path: route.path,
        },
      });
    }

    if (claimsAdminOnly && route.roleGuards.length === 0) {
      pushUnique({
        ruleId: 'intent-drift-comment-capability-mismatch',
        severity: route.authGuards.length === 0 ? 'critical' : 'high',
        title: `Handler ${route.method} ${route.path} claims admin-only in comment but enforces no role guard`,
        description:
          `Comment at ${route.file}:${comment.startLine} claims admin/privileged access only, ` +
          `but ${route.method} ${route.path} at ${route.file}:${route.line} has no role/admin guard.`,
        remediation: `Add an explicit admin/role guard (e.g. requireAdmin / requireRole) to ${route.method} ${route.path}.`,
        file: route.file,
        line: route.line,
        declaredFile: route.file,
        declaredLine: comment.startLine,
        anchor: `policy-drift:comment:admin-only:${route.file}:${route.method}:${route.normalizedPath}`,
        cwes: ['CWE-863', 'CWE-862'],
        evidence: {
          claim_kind: 'comment_admin_only',
          comment_line: comment.startLine,
          method: route.method,
          path: route.path,
          has_basic_auth: route.authGuards.length > 0,
        },
      });
    }

    if (claimsAuthOnly && route.authGuards.length === 0 && route.roleGuards.length === 0) {
      pushUnique({
        ruleId: 'intent-drift-comment-capability-mismatch',
        severity: POLICY_MUTATING_METHODS.has(route.method) ? 'critical' : 'high',
        title: `Handler ${route.method} ${route.path} claims auth-required in comment but enforces no auth guard`,
        description:
          `Comment at ${route.file}:${comment.startLine} states authentication is required, ` +
          `but ${route.method} ${route.path} at ${route.file}:${route.line} enforces no auth check.`,
        remediation: `Enforce server-side authentication middleware/verification on ${route.method} ${route.path}.`,
        file: route.file,
        line: route.line,
        declaredFile: route.file,
        declaredLine: comment.startLine,
        anchor: `policy-drift:comment:auth-only:${route.file}:${route.method}:${route.normalizedPath}`,
        cwes: ['CWE-306', 'CWE-862'],
        evidence: {
          claim_kind: 'comment_auth_required',
          comment_line: comment.startLine,
          method: route.method,
          path: route.path,
        },
      });
    }

    if (
      claimsTenantScoped &&
      route.tenantParams.length > 0 &&
      route.performsDataMutationOrRead &&
      !route.referencesActorScope
    ) {
      pushUnique({
        ruleId: 'intent-drift-comment-capability-mismatch',
        severity: 'high',
        title: `Handler ${route.method} ${route.path} claims tenant-scoped in comment but omits actor/tenant scoping`,
        description:
          `Comment at ${route.file}:${comment.startLine} claims tenant/owner scoping, but ` +
          `${route.method} ${route.path} accesses data by (${route.tenantParams.join(', ')}) ` +
          'without checking the authenticated actor or tenant scope.',
        remediation:
          'Bind database queries to the authenticated caller/tenant ID or verify tenant membership before accessing data.',
        file: route.file,
        line: route.line,
        declaredFile: route.file,
        declaredLine: comment.startLine,
        anchor: `policy-drift:comment:tenant-scoped:${route.file}:${route.method}:${route.normalizedPath}`,
        cwes: ['CWE-639', 'CWE-863'],
        evidence: {
          claim_kind: 'comment_tenant_scoped',
          comment_line: comment.startLine,
          method: route.method,
          path: route.path,
          tenant_params: route.tenantParams.join(', '),
        },
      });
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line || a.anchor.localeCompare(b.anchor);
  });

  const bySeverity: Record<IntentDriftSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const byRule: Record<PolicyIntentDriftRuleId, number> = {
    'intent-drift-doc-claim-contradiction': 0,
    'intent-drift-openapi-auth-mismatch': 0,
    'intent-drift-comment-capability-mismatch': 0,
  };
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byRule[f.ruleId] += 1;
  }

  return {
    scanner: INTENT_DRIFT_SCANNER_ID,
    version: INTENT_DRIFT_SCANNER_VERSION,
    filesAnalyzed: scannableFiles.length,
    routesAnalyzed: routes.length,
    openApiOperationsAnalyzed: openApiOps.length,
    findings,
    summary: {
      totalFindings: findings.length,
      bySeverity,
      byRule,
    },
  };
}

/** Exports a `PolicyIntentDriftReport` as a standards-compliant SARIF 2.1.0 document. */
export function policyIntentDriftToSarif(report: PolicyIntentDriftReport): {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: readonly [
    {
      tool: {
        driver: {
          name: string;
          version: string;
          informationUri: string;
          rules: readonly PolicySarifDescriptor[];
        };
      };
      invocations: readonly [{ executionSuccessful: true }];
      results: readonly {
        ruleId: PolicyIntentDriftRuleId;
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
        partialFingerprints: { primaryLocationLineHash: string };
        properties: {
          'security-severity': string;
          cwes: readonly string[];
          anchor: string;
          declaredFile: string;
          declaredLine: number;
          evidence: Record<string, string | number | boolean | null>;
        };
      }[];
    },
  ];
} {
  const idxMap = new Map<PolicyIntentDriftRuleId, number>(
    POLICY_INTENT_DRIFT_RULE_CATALOG.map((r, i) => [r.id, i])
  );

  const results = report.findings.map((finding) => {
    const uri = normalizeSarifUri(finding.file);
    const hash = createHash('sha256')
      .update(`${finding.ruleId}\0${uri}\0${finding.anchor}`)
      .digest('hex')
      .slice(0, 32);
    return {
      ruleId: finding.ruleId,
      ruleIndex: idxMap.get(finding.ruleId) ?? 0,
      level: SARIF_LEVEL[finding.severity],
      message: { text: `${finding.title}. ${finding.description}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: Math.max(1, finding.line), startColumn: 1 },
          },
        },
      ] as const,
      partialFingerprints: { primaryLocationLineHash: hash },
      properties: {
        'security-severity': SARIF_SECURITY_SEVERITY[finding.severity],
        cwes: [...finding.cwes],
        anchor: finding.anchor,
        declaredFile: finding.declaredFile,
        declaredLine: finding.declaredLine,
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
            rules: POLICY_INTENT_DRIFT_RULE_CATALOG,
          },
        },
        invocations: [{ executionSuccessful: true }],
        results,
      },
    ],
  };
}
