// Auth-Parity & Route-Outlier Matrix Scanner (`auth-parity`) orchestrator, Markdown matrix
// renderer, and SARIF 2.1.0 emitter.
//
// Zero external dependencies. Symlink-safe, bounded filesystem walking, 100% deterministic.

import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { open, readdir } from 'node:fs/promises';
import path from 'node:path';
import { isStaticAnalysisRuleContent, isStaticAnalysisRulePath } from '../code/classification.js';
import { type ExtractedProxyRule, extractProxyRules, isProxyConfigPath } from './extract-proxy.js';
import {
  type ExtractedRoute,
  type SourceFile,
  extractRoutes,
  isTestFilePath,
} from './extract-routes.js';
import {
  AUTH_PARITY_RULE_IDS,
  type AuthParityFinding,
  type AuthParityRuleId,
  type AuthParitySeverity,
  type MatrixAnalysisOptions,
  type PrefixCoverageStat,
  analyzeAuthParityMatrix,
} from './matrix.js';

export const AUTH_PARITY_VERSION = '1.0.0';
export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

const DEFAULT_MAX_FILES = 10_000;
const DEFAULT_MAX_FILE_BYTES = 512 * 1024;
const DEFAULT_MAX_DEPTH = 24;

const SKIPPED_DIRS = new Set<string>([
  '.git',
  '.hg',
  '.svn',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'fixtures',
  '__fixtures__',
  'testdata',
  '__mocks__',
  '.storybook',
  '__stories__',
]);

const TEST_ONLY_WALK_DIRS = new Set<string>(['test', 'tests', '__tests__', 'e2e']);

export interface AuthParityOptions extends MatrixAnalysisOptions {
  /** Restrict scanning to this exact allowlist of repo-relative POSIX paths. */
  allowedPaths?: ReadonlySet<string>;
  /** Maximum files to inspect when walking a directory. Default: 10,000. */
  maxFiles?: number;
  /** Maximum byte size per file to read. Default: 512 KiB. */
  maxFileBytes?: number;
  /** Maximum directory traversal depth. Default: 24. */
  maxDepth?: number;
  /** Include test/spec files. Default: false. */
  includeTests?: boolean;
  /** Allowlisted Supabase Edge Function names intentionally public. */
  publicEdgeFunctions?: readonly string[];
  /** Emit Supabase Edge `verify_jwt = false` findings. Default: true. */
  includeEdgeVerifyJwt?: boolean;
  /** Optional AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Optional pre-loaded files (skips disk walk when supplied). */
  files?: readonly SourceFile[];
  /** Optional custom async reader paired with `allowedPaths` (used by code/scan.ts). */
  read?: (relPath: string) => Promise<string | undefined>;
}

export type ScanAuthParityOptions = AuthParityOptions;

export interface AuthParitySummary {
  totalRoutes: number;
  authenticatedRoutes: number;
  roleGuardedRoutes: number;
  explicitPublicRoutes: number;
  unauthenticatedRoutes: number;
  proxyRulesCount: number;
  findingsTotal: number;
  findingsBySeverity: Record<AuthParitySeverity, number>;
  findingsByRule: Record<AuthParityRuleId, number>;
}

export interface AuthParityReport {
  scanner: 'auth-parity';
  version: typeof AUTH_PARITY_VERSION;
  filesScanned: number;
  filesSkipped: number;
  truncated: boolean;
  routes: ExtractedRoute[];
  proxyRules: ExtractedProxyRule[];
  prefixStats: PrefixCoverageStat[];
  findings: AuthParityFinding[];
  summary: AuthParitySummary;
  markdownSummary: string;
}

export interface SarifRuleDescriptor {
  id: AuthParityRuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string; markdown: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: {
    'security-severity': string;
    precision: 'high' | 'very-high';
    tags: string[];
  };
}

export interface SarifRelatedLocation {
  id: number;
  message: { text: string };
  physicalLocation: {
    artifactLocation: { uri: string };
    region: { startLine: number; startColumn: number };
  };
}

export interface SarifResult {
  ruleId: AuthParityRuleId;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: [
    {
      physicalLocation: {
        artifactLocation: { uri: string };
        region: { startLine: number; startColumn: number };
      };
    },
  ];
  relatedLocations?: SarifRelatedLocation[];
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: {
    'security-severity': string;
    cwe: string;
    cwes: string[];
    severity: AuthParitySeverity;
    anchor: string;
    prefix?: string;
    peerCount: number;
  };
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: [
    {
      tool: {
        driver: {
          name: string;
          version: string;
          informationUri: string;
          rules: SarifRuleDescriptor[];
        };
      };
      invocations: [{ executionSuccessful: true }];
      results: SarifResult[];
    },
  ];
}

const RULE_CATALOG: Readonly<
  Record<
    AuthParityRuleId,
    {
      name: string;
      shortDescription: string;
      fullDescription: string;
      helpText: string;
      defaultSeverity: AuthParitySeverity;
      cwes: string[];
    }
  >
> = Object.freeze({
  'auth-parity-sibling-outlier': {
    name: 'AuthParitySiblingOutlier',
    shortDescription: 'Route omits authentication enforced by sibling routes in the same prefix.',
    fullDescription:
      'Peer routes under the same API namespace consistently enforce authentication middleware ' +
      'or handler checks, while this non-public route omits authentication entirely.',
    helpText:
      'Apply the dominant authentication guard used by peer routes in the same namespace, or ' +
      'annotate intentionally public routes with `// panoptes-auth: public` or `@public`.',
    defaultSeverity: 'high',
    cwes: ['CWE-862', 'CWE-306'],
  },
  'auth-parity-role-downgrade-outlier': {
    name: 'AuthParityRoleDowngradeOutlier',
    shortDescription: 'Privileged route enforces basic login without peer role/admin guard.',
    fullDescription:
      'Sibling routes under a privileged namespace enforce role or privilege guards (such as ' +
      'requireAdmin or requireRole), while this route only checks basic authentication.',
    helpText:
      'Add the role/privilege guard enforced by peer routes in this namespace so standard ' +
      'authenticated users cannot access privileged operations.',
    defaultSeverity: 'high',
    cwes: ['CWE-863', 'CWE-862'],
  },
  'auth-parity-bola-idor-outlier': {
    name: 'AuthParityBolaIdorOutlier',
    shortDescription: 'Parameterized data route omits tenant/actor scoping enforced by siblings.',
    fullDescription:
      'This route accepts tenant or resource identifier parameters and performs data reads or ' +
      'mutations without referencing the authenticated actor or tenant scope, whereas sibling ' +
      'parameterized routes enforce actor-scoped authorization.',
    helpText:
      'Verify actor/tenant membership or ownership against the authenticated session (for example ' +
      'session.orgId, authorizeTenant, assertMember, or caller-bound RLS) before accessing data.',
    defaultSeverity: 'high',
    cwes: ['CWE-639', 'CWE-863'],
  },
  'auth-parity-edge-verify-jwt-unverified': {
    name: 'AuthParityEdgeVerifyJwtUnverified',
    shortDescription: 'Supabase Edge Function disables verify_jwt without handler verification.',
    fullDescription:
      'supabase/config.toml sets verify_jwt = false for this Edge Function, and its handler ' +
      'performs no JWT, session, API-key, or cryptographic webhook signature verification and ' +
      'has no explicit public contract annotation.',
    helpText:
      'Set verify_jwt = true in supabase/config.toml, or implement explicit caller verification ' +
      'in the handler (auth.getUser, jwtVerify, timingSafeEqual, or HMAC signature check).',
    defaultSeverity: 'high',
    cwes: ['CWE-287', 'CWE-306'],
  },
  'auth-parity-proxy-origin-mismatch': {
    name: 'AuthParityProxyOriginMismatch',
    shortDescription: 'Reverse-proxy or edge routing rule mismatches origin auth/path semantics.',
    fullDescription:
      'A reverse-proxy or edge configuration introduces a path-normalization/off-by-slash ' +
      'mismatch, case-sensitivity bypass against a case-insensitive origin router, non-forced ' +
      'Netlify access rule, or unguarded catch-all forwarding to sensitive origin endpoints.',
    helpText:
      'Align proxy and origin path normalization and case-sensitivity, force Netlify access ' +
      'rules (`!` / `force = true`), and enforce authentication directly at the origin.',
    defaultSeverity: 'high',
    cwes: ['CWE-863', 'CWE-287'],
  },
});

const SARIF_LEVEL_BY_SEVERITY: Record<AuthParitySeverity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SARIF_SCORE_BY_SEVERITY: Record<AuthParitySeverity, string> = {
  critical: '9.2',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
};

/** Returns true if a repo-relative POSIX path is a candidate for route or proxy extraction. */
export function isAuthParityCandidatePath(filePath: string, includeTests = false): boolean {
  if (filePath.length === 0 || filePath.includes('\0')) return false;
  if (isStaticAnalysisRulePath(filePath)) return false;
  if (!includeTests && isTestFilePath(filePath)) return false;

  const lower = filePath.toLowerCase();
  if (lower.endsWith('.d.ts') || lower.endsWith('.min.js') || lower.endsWith('.map')) return false;

  // Check shipped proxy configs and supabase/config.toml
  if (isProxyConfigPath(filePath)) return true;
  if (lower === 'supabase/config.toml' || lower.endsWith('/supabase/config.toml')) return true;

  return /\.(?:[cm]?[jt]sx?|py|go|rs)$/.test(lower);
}

function isSafeRelativePosixPath(relPath: string): boolean {
  if (relPath === '' || relPath.startsWith('/') || relPath.includes('\0')) return false;
  const parts = relPath.split('/');
  return parts.every((seg) => seg !== '' && seg !== '.' && seg !== '..');
}

interface CollectedFiles {
  files: SourceFile[];
  skipped: number;
  truncated: boolean;
}

async function readBoundedRegularFile(
  absPath: string,
  maxFileBytes: number
): Promise<string | undefined> {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await open(absPath, flags);
  } catch {
    return undefined;
  }
  try {
    const st = await handle.stat();
    if (!st.isFile() || st.size > maxFileBytes) return undefined;
    // Read up to maxFileBytes + 1 bytes directly from the open fd (zero TOCTOU race).
    const cap = Math.min(st.size + 1, maxFileBytes + 1);
    const buf = Buffer.allocUnsafe(cap);
    let offset = 0;
    while (offset < cap) {
      const { bytesRead } = await handle.read(buf, offset, cap - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > maxFileBytes) return undefined;
    return buf.subarray(0, offset).toString('utf8');
  } catch {
    return undefined;
  } finally {
    await handle.close();
  }
}

async function collectFilesFromDisk(
  rootDir: string,
  options: AuthParityOptions
): Promise<CollectedFiles> {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const includeTests = options.includeTests ?? false;

  const files: SourceFile[] = [];
  let skipped = 0;
  let truncated = false;

  // Fast path: caller provided an exact `allowedPaths` allowlist (e.g. from code/scan.ts).
  if (options.allowedPaths !== undefined) {
    const sortedPaths = [...options.allowedPaths].sort();
    for (const rel of sortedPaths) {
      if (options.signal?.aborted) throw new Error('auth-parity scan aborted');
      if (!isSafeRelativePosixPath(rel)) {
        skipped += 1;
        continue;
      }
      if (!isAuthParityCandidatePath(rel, includeTests)) continue;
      if (files.length >= maxFiles) {
        truncated = true;
        break;
      }
      if (options.read !== undefined) {
        const content = await options.read(rel);
        if (content === undefined || Buffer.byteLength(content, 'utf8') > maxFileBytes) {
          skipped += 1;
          continue;
        }
        files.push({ path: rel, content });
      } else {
        const content = await readBoundedRegularFile(path.join(rootDir, rel), maxFileBytes);
        if (content === undefined) {
          skipped += 1;
          continue;
        }
        files.push({ path: rel, content });
      }
    }
    return { files, skipped, truncated };
  }

  // Recursive symlink-safe directory walk.
  const walk = async (absDir: string, relDir: string, depth: number): Promise<void> => {
    if (options.signal?.aborted) throw new Error('auth-parity scan aborted');
    if (depth > maxDepth) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      skipped += 1;
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (options.signal?.aborted) throw new Error('auth-parity scan aborted');
      // Never follow symlinks.
      if (entry.isSymbolicLink()) {
        skipped += 1;
        continue;
      }
      const relPath = relDir === '' ? entry.name : `${relDir}/${entry.name}`;
      if (!isSafeRelativePosixPath(relPath)) {
        skipped += 1;
        continue;
      }
      const absPath = path.join(absDir, entry.name);

      if (entry.isDirectory()) {
        const lowerDir = entry.name.toLowerCase();
        if (SKIPPED_DIRS.has(lowerDir)) continue;
        if (!includeTests && TEST_ONLY_WALK_DIRS.has(lowerDir)) continue;
        await walk(absPath, relPath, depth + 1);
        if (truncated) return;
        continue;
      }

      if (!entry.isFile()) continue;
      if (!isAuthParityCandidatePath(relPath, includeTests)) continue;

      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }

      const content = await readBoundedRegularFile(absPath, maxFileBytes);
      if (content === undefined) {
        skipped += 1;
        continue;
      }
      files.push({ path: relPath, content });
    }
  };

  await walk(rootDir, '', 0);
  return { files, skipped, truncated };
}

function escapeMdCell(value: string): string {
  return value.replaceAll('|', '\\|').replaceAll('\n', ' ');
}

/** Renders a pure-ASCII Markdown summary of the route-to-auth matrix and findings. */
export function renderAuthParityMarkdown(
  prefixStats: readonly PrefixCoverageStat[],
  findings: readonly AuthParityFinding[],
  summary: AuthParitySummary
): string {
  const lines: string[] = [
    '# Panoptes Auth-Parity & Route-Outlier Matrix',
    '',
    `- Routes discovered: ${summary.totalRoutes} (authenticated: ${summary.authenticatedRoutes}, role-guarded: ${summary.roleGuardedRoutes}, explicit public: ${summary.explicitPublicRoutes}, unauthenticated: ${summary.unauthenticatedRoutes})`,
    `- Proxy / gateway rules discovered: ${summary.proxyRulesCount}`,
    `- Findings: ${summary.findingsTotal} (critical: ${summary.findingsBySeverity.critical}, high: ${summary.findingsBySeverity.high}, medium: ${summary.findingsBySeverity.medium}, low: ${summary.findingsBySeverity.low}, info: ${summary.findingsBySeverity.info})`,
    '',
  ];

  if (prefixStats.length > 0) {
    lines.push('## Prefix Auth Coverage Matrix', '');
    lines.push(
      '| Workspace | Prefix | Routes | Auth | Role | Public | Coverage | Dominant Guards |'
    );
    lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |');
    for (const st of prefixStats) {
      const pct = `${Math.round(st.authCoverage * 100)}%`;
      const guards =
        st.dominantRoleGuards.length > 0
          ? st.dominantRoleGuards.join(', ')
          : st.dominantAuthGuards.length > 0
            ? st.dominantAuthGuards.join(', ')
            : 'none';
      lines.push(
        `| ${escapeMdCell(st.workspace)} | \`${escapeMdCell(st.prefix)}\` | ${st.totalRoutes} | ${st.authenticatedRoutes} | ${st.roleGuardedRoutes} | ${st.publicRoutes} | ${pct} | ${escapeMdCell(guards)} |`
      );
    }
    lines.push('');
  }

  if (findings.length > 0) {
    lines.push('## Findings', '');
    lines.push('| Severity | Rule | CWE | Location | Summary |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of findings) {
      lines.push(
        `| ${f.severity} | \`${f.ruleId}\` | ${f.cwe} | \`${escapeMdCell(f.file)}:${f.line}\` | ${escapeMdCell(f.title)} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

/** Runs the complete auth-parity analysis over pre-loaded in-memory files. */
export function scanAuthParityFiles(
  files: readonly SourceFile[],
  options: AuthParityOptions = {}
): AuthParityReport {
  const includeTests = options.includeTests ?? false;
  const scannableFiles = files.filter(
    (file) =>
      !isStaticAnalysisRulePath(file.path) &&
      !isStaticAnalysisRuleContent(file.path, file.content) &&
      (includeTests || !isTestFilePath(file.path))
  );
  const routes = extractRoutes(scannableFiles, {
    ...(options.includeTests === undefined ? {} : { includeTests: options.includeTests }),
    ...(options.publicEdgeFunctions === undefined
      ? {}
      : { publicEdgeFunctions: options.publicEdgeFunctions }),
  });
  const proxyRules = extractProxyRules(scannableFiles);
  const { prefixStats, findings } = analyzeAuthParityMatrix(routes, proxyRules, options);

  const findingsBySeverity: Record<AuthParitySeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const findingsByRule: Record<AuthParityRuleId, number> = {
    'auth-parity-sibling-outlier': 0,
    'auth-parity-role-downgrade-outlier': 0,
    'auth-parity-bola-idor-outlier': 0,
    'auth-parity-edge-verify-jwt-unverified': 0,
    'auth-parity-proxy-origin-mismatch': 0,
  };

  for (const f of findings) {
    findingsBySeverity[f.severity] += 1;
    findingsByRule[f.ruleId] += 1;
  }

  const authenticatedRoutes = routes.filter(
    (r) => r.authGuards.length > 0 || r.roleGuards.length > 0
  ).length;
  const roleGuardedRoutes = routes.filter((r) => r.roleGuards.length > 0).length;
  const explicitPublicRoutes = routes.filter((r) => r.explicitPublic).length;
  const unauthenticatedRoutes = routes.length - authenticatedRoutes;

  const summary: AuthParitySummary = {
    totalRoutes: routes.length,
    authenticatedRoutes,
    roleGuardedRoutes,
    explicitPublicRoutes,
    unauthenticatedRoutes,
    proxyRulesCount: proxyRules.length,
    findingsTotal: findings.length,
    findingsBySeverity,
    findingsByRule,
  };

  const markdownSummary = renderAuthParityMarkdown(prefixStats, findings, summary);

  return {
    scanner: 'auth-parity',
    version: AUTH_PARITY_VERSION,
    filesScanned: files.length,
    filesSkipped: 0,
    truncated: false,
    routes,
    proxyRules,
    prefixStats,
    findings,
    summary,
    markdownSummary,
  };
}

/** Walks `rootDir` (symlink-safe and bounded) and returns the full `AuthParityReport`. */
export async function scanAuthParity(
  rootDir: string,
  options: AuthParityOptions = {}
): Promise<AuthParityReport> {
  if (options.files !== undefined) {
    return scanAuthParityFiles(options.files, options);
  }
  const collected = await collectFilesFromDisk(rootDir, options);
  const report = scanAuthParityFiles(collected.files, options);
  return {
    ...report,
    filesScanned: collected.files.length,
    filesSkipped: collected.skipped,
    truncated: collected.truncated,
  };
}

/** Converts an `AuthParityReport` into a compliant SARIF 2.1.0 log object. */
export function authParityToSarif(report: AuthParityReport): SarifLog {
  const rules: SarifRuleDescriptor[] = AUTH_PARITY_RULE_IDS.map((ruleId) => {
    const meta = RULE_CATALOG[ruleId];
    return {
      id: ruleId,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
      fullDescription: { text: meta.fullDescription },
      help: {
        text: meta.helpText,
        markdown: `${meta.fullDescription}\n\n**Remediation:** ${meta.helpText}`,
      },
      defaultConfiguration: {
        level: SARIF_LEVEL_BY_SEVERITY[meta.defaultSeverity],
      },
      properties: {
        'security-severity': SARIF_SCORE_BY_SEVERITY[meta.defaultSeverity],
        precision: 'high',
        tags: [
          'security',
          'auth-parity',
          ...meta.cwes.map((cwe) => `external/cwe/${cwe.toLowerCase()}`),
        ],
      },
    };
  });

  const ruleIndexMap = new Map<AuthParityRuleId, number>(
    AUTH_PARITY_RULE_IDS.map((id, idx) => [id, idx])
  );

  const results: SarifResult[] = report.findings.map((finding) => {
    const ruleIndex = ruleIndexMap.get(finding.ruleId) ?? 0;
    const hash = createHash('sha256')
      .update(`${finding.ruleId}\0${finding.anchor}`)
      .digest('hex')
      .slice(0, 32);

    const relatedLocations: SarifRelatedLocation[] = finding.peerEvidence.map((peer, idx) => ({
      id: idx + 1,
      message: {
        text: `Peer route ${peer.method} ${peer.path} enforces: ${peer.guards.join(', ') || 'none'}`,
      },
      physicalLocation: {
        artifactLocation: { uri: peer.file },
        region: { startLine: Math.max(1, peer.line), startColumn: 1 },
      },
    }));

    return {
      ruleId: finding.ruleId,
      ruleIndex,
      level: SARIF_LEVEL_BY_SEVERITY[finding.severity],
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file },
            region: { startLine: Math.max(1, finding.line), startColumn: 1 },
          },
        },
      ],
      ...(relatedLocations.length > 0 ? { relatedLocations } : {}),
      partialFingerprints: {
        primaryLocationLineHash: hash,
      },
      properties: {
        'security-severity': SARIF_SCORE_BY_SEVERITY[finding.severity],
        cwe: finding.cwe,
        cwes: [...finding.cweList],
        severity: finding.severity,
        anchor: finding.anchor,
        ...(finding.prefix === undefined ? {} : { prefix: finding.prefix }),
        peerCount: finding.peerEvidence.length,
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
            name: 'Panoptes Auth-Parity',
            version: AUTH_PARITY_VERSION,
            informationUri: 'https://github.com/eventools-io/panoptes',
            rules,
          },
        },
        invocations: [{ executionSuccessful: true }],
        results,
      },
    ],
  };
}
