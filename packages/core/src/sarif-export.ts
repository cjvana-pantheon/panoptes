// Standards-compliant SARIF 2.1.0 and CycloneDX 1.6 VEX exporters for Panoptes findings.
// Strictly sanitizes all free-text fields, allowlists exported properties to prevent secret
// leakage, embeds transparent composite risk scores, and maps lifecycle statuses accurately.

import { createHash } from 'node:crypto';
import type { FindingStatus, Severity } from './enums.js';
import {
  type RiskScoreInput,
  type RiskScoreResult,
  type RiskTier,
  computeFindingRiskScore,
  normalizeFindingPath,
} from './triage-score.js';

export const SARIF_2_1_0_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_2_1_0_VERSION = '2.1.0';
export const CYCLONEDX_1_6_SCHEMA = 'http://cyclonedx.org/schema/bom-1.6.schema.json';
export const CYCLONEDX_1_6_SPEC_VERSION = '1.6';

export type ExportFindingStatus = FindingStatus | 'retired';

export type CycloneDxVexState =
  | 'resolved'
  | 'resolved_with_pedigree'
  | 'exploitable'
  | 'in_triage'
  | 'false_positive'
  | 'not_affected';

export type CycloneDxVexJustification =
  | 'code_not_present'
  | 'code_not_reachable'
  | 'requires_configuration'
  | 'requires_dependency'
  | 'requires_environment'
  | 'protected_by_compiler'
  | 'protected_at_runtime'
  | 'protected_at_perimeter'
  | 'protected_by_mitigating_control';

export type CycloneDxVexResponse =
  'can_not_fix' | 'will_not_fix' | 'update' | 'rollback' | 'workaround_available';

export interface ExportableFinding {
  readonly id?: string;
  readonly fingerprint?: string | null;
  readonly rule_id: string;
  readonly rule_name?: string | null;
  readonly title: string;
  readonly description?: string | null;
  readonly remediation?: string | null;
  readonly severity: Severity;
  readonly status?: ExportFindingStatus;
  /** True when the underlying asset is decommissioned/retired (treated as retired unless fixed/FP). */
  readonly assetRetired?: boolean;
  /** Explicit exploitability confirmation override for open/triaged VEX state mapping. */
  readonly confirmedExploitable?: boolean;
  /** Optional CycloneDX justification override for accepted_risk records. */
  readonly acceptedRiskJustification?: CycloneDxVexJustification;
  readonly suppressed_reason?: string | null;
  readonly resolution_reason?: string | null;
  readonly path?: string | null;
  readonly start_line?: number | null;
  readonly start_column?: number | null;
  readonly end_line?: number | null;
  readonly end_column?: number | null;
  readonly asset_key?: string | null;
  readonly package?: string | null;
  readonly package_version?: string | null;
  readonly ecosystem?: string | null;
  readonly purl?: string | null;
  readonly branch?: string | null;
  readonly cve?: string | null;
  readonly cwes?: readonly (string | number)[];
  readonly tags?: readonly string[];
  /** Optional precomputed risk score or inputs used to compute it deterministically. */
  readonly riskScore?: RiskScoreResult;
  readonly riskInput?: Omit<RiskScoreInput, 'severity'>;
  /** Untrusted raw evidence bag: NEVER copied blindly into exported output. */
  readonly evidence?: Readonly<Record<string, unknown>> | null;
}

export interface SarifExportMeta {
  readonly toolName?: string;
  readonly toolVersion?: string;
  readonly informationUri?: string;
  readonly generatedAt?: string;
  readonly repository?: string;
  readonly commitSha?: string;
}

export interface SarifRuleDescriptor {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
  readonly defaultConfiguration: { readonly level: 'none' | 'note' | 'warning' | 'error' };
  readonly properties: {
    readonly 'security-severity': string;
    readonly tags?: readonly string[];
  };
}

export interface SarifSuppression {
  readonly kind: 'external';
  readonly status: 'accepted';
  readonly justification: string;
}

export interface SarifResult {
  readonly ruleId: string;
  readonly ruleIndex: number;
  readonly level: 'none' | 'note' | 'warning' | 'error';
  readonly kind?: 'fail';
  readonly message: { readonly text: string };
  readonly locations: readonly [
    {
      readonly physicalLocation: {
        readonly artifactLocation: { readonly uri: string };
        readonly region?: {
          readonly startLine: number;
          readonly startColumn?: number;
          readonly endLine?: number;
          readonly endColumn?: number;
        };
      };
    },
  ];
  readonly partialFingerprints: {
    readonly primaryLocationLineHash: string;
    readonly panoptesFingerprint?: string;
  };
  readonly suppressions?: readonly SarifSuppression[];
  readonly properties: {
    readonly 'security-severity': string;
    readonly panoptesRiskScore: number;
    readonly panoptesRiskTier: RiskTier;
    readonly panoptesRiskFactors: readonly {
      readonly code: string;
      readonly delta: number;
      readonly reason: string;
    }[];
    readonly panoptesStatus: ExportFindingStatus;
    readonly assetKey?: string;
    readonly package?: string;
    readonly ecosystem?: string;
    readonly branch?: string;
    readonly cve?: string;
    readonly cwes?: readonly string[];
  };
}

export interface SarifDocument {
  readonly $schema: typeof SARIF_2_1_0_SCHEMA;
  readonly version: typeof SARIF_2_1_0_VERSION;
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly version: string;
          readonly informationUri?: string;
          readonly rules: readonly SarifRuleDescriptor[];
        };
      };
      readonly invocations: readonly [
        {
          readonly executionSuccessful: true;
          readonly endTimeUtc?: string;
        },
      ];
      readonly versionControlProvenance?: readonly [
        {
          readonly repositoryUri: string;
          readonly revisionId?: string;
        },
      ];
      readonly results: readonly SarifResult[];
    },
  ];
}

export interface CycloneDxVexMeta {
  readonly toolName?: string;
  readonly toolVersion?: string;
  readonly timestamp?: string;
  readonly serialNumber?: string;
  readonly version?: number;
  readonly subject?: {
    readonly name: string;
    readonly version?: string;
    readonly type?: 'application' | 'library' | 'container' | 'platform';
  };
}

export interface CycloneDxComponent {
  readonly 'bom-ref': string;
  readonly type: 'library' | 'application' | 'container' | 'file' | 'platform';
  readonly name: string;
  readonly version?: string;
  readonly purl?: string;
}

export interface CycloneDxVulnerabilityAnalysis {
  readonly state: CycloneDxVexState;
  readonly justification?: CycloneDxVexJustification;
  readonly response?: readonly CycloneDxVexResponse[];
  readonly detail: string;
}

export interface CycloneDxVulnerability {
  readonly id: string;
  readonly source: { readonly name: string };
  readonly ratings: readonly [
    {
      readonly source: { readonly name: string };
      readonly score: number;
      readonly severity: Severity;
      readonly method: 'other';
    },
  ];
  readonly cwes?: readonly number[];
  readonly description: string;
  readonly recommendation?: string;
  readonly analysis: CycloneDxVulnerabilityAnalysis;
  readonly affects: readonly [
    {
      readonly ref: string;
      readonly versions?: readonly [
        {
          readonly version: string;
          readonly status: 'affected' | 'unaffected';
        },
      ];
    },
  ];
  readonly properties: readonly { readonly name: string; readonly value: string }[];
}

export interface CycloneDxVexDocument {
  readonly $schema: typeof CYCLONEDX_1_6_SCHEMA;
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: typeof CYCLONEDX_1_6_SPEC_VERSION;
  readonly serialNumber: string;
  readonly version: number;
  readonly metadata: {
    readonly timestamp: string;
    readonly tools: {
      readonly components: readonly [
        {
          readonly type: 'application';
          readonly name: string;
          readonly version: string;
        },
      ];
    };
    readonly component?: {
      readonly type: 'application' | 'library' | 'container' | 'platform';
      readonly name: string;
      readonly version?: string;
    };
  };
  readonly components: readonly CycloneDxComponent[];
  readonly vulnerabilities: readonly CycloneDxVulnerability[];
}

const REDACTED = '[REDACTED]';

const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|sk-(?:proj|ant)-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|sbp_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,}|(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}|age-secret-key-1[a-z0-9]{20,})/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;

const URL_CREDENTIALS_RE = /([a-z][a-z0-9+.-]{0,15}:\/\/)([^/\s@:]+:[^/\s@]+)@/gi;

const QUERY_SECRET_RE =
  /([?&](?:token|access_token|refresh_token|api_key|apikey|secret|password|passwd|auth|signature|sig|key|client_secret|session_id|jwt)=)[^&\s#]+/gi;

const AUTH_HEADER_RE =
  /\b(Authorization|Proxy-Authorization)[ \t]*:[ \t]*(?:Bearer|Basic|Token|Digest)[ \t]+[^\s,;]+/gi;

const COOKIE_HEADER_RE = /\b(Cookie|Set-Cookie)[ \t]*:[ \t]*[^\s\r\n][^\r\n]*/gi;

const BEARER_TOKEN_RE = /\bBearer[ \t]+[A-Za-z0-9._~+/=-]{12,}/g;

const KV_SECRET_RE =
  /\b(password|passwd|passphrase|secret|client_secret|api_key|apikey|access_key|secret_key|private_key|auth_token|access_token|refresh_token|bearer_token|session_token|signing_key|database_url|connection_string|dsn)[ \t]*([:=])[ \t]*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)/gi;

const BIDI_FORMAT_RE = /\p{Cf}/gu;

const PEM_SENSITIVE_LABELS = [
  'PRIVATE KEY',
  'KEY',
  'CERTIFICATE',
  'OPENSSH PRIVATE KEY',
  'PGP PRIVATE KEY BLOCK',
] as const;

/** Linear-time O(n) PEM block redactor avoiding backtracking on repeated BEGIN markers. */
function redactPemBlocks(input: string): string {
  const upper = input.toUpperCase();
  let out = '';
  let pos = 0;
  while (pos < input.length) {
    const start = upper.indexOf('-----BEGIN ', pos);
    if (start < 0) {
      out += input.slice(pos);
      break;
    }
    const headerEnd = upper.indexOf('-----', start + 11);
    if (headerEnd < 0) {
      out += input.slice(pos);
      break;
    }
    const label = upper.slice(start + 11, headerEnd);
    const isSensitive =
      /^[A-Z0-9 ]{1,64}$/.test(label) &&
      PEM_SENSITIVE_LABELS.some((suffix) => label === suffix || label.endsWith(` ${suffix}`));
    if (!isSensitive) {
      out += input.slice(pos, headerEnd + 5);
      pos = headerEnd + 5;
      continue;
    }
    out += input.slice(pos, start);
    out += REDACTED;
    const endMarker = upper.indexOf('-----END ', headerEnd + 5);
    if (endMarker < 0) break;
    const endClose = upper.indexOf('-----', endMarker + 9);
    if (endClose < 0) break;
    pos = endClose + 5;
  }
  return out;
}

function stripControlChars(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || (code >= 0x20 && code !== 0x7f)) {
      out += input[i] ?? '';
    }
  }
  return out;
}

/**
 * Redacts embedded credentials, tokens, PEM blocks, JWTs, URL passwords, and control/bidi
 * characters from exported finding text while preserving CVE/CWE/rule/path identifiers.
 */
export function sanitizeExportText(raw: string | null | undefined, maxLength = 2_000): string {
  if (raw === null || raw === undefined) return '';
  let text = stripControlChars(raw.toWellFormed().replace(BIDI_FORMAT_RE, ''));
  text = redactPemBlocks(text);
  text = text.replace(AUTH_HEADER_RE, `$1: ${REDACTED}`);
  text = text.replace(COOKIE_HEADER_RE, `$1: ${REDACTED}`);
  text = text.replace(URL_CREDENTIALS_RE, `$1${REDACTED}@`);
  text = text.replace(QUERY_SECRET_RE, `$1${REDACTED}`);
  text = text.replace(KV_SECRET_RE, `$1$2${REDACTED}`);
  text = text.replace(JWT_RE, REDACTED);
  text = text.replace(PREFIXED_SECRET_RE, REDACTED);
  text = text.replace(BEARER_TOKEN_RE, `Bearer ${REDACTED}`);
  text = text.replace(/\s+/g, ' ').trim();
  if (text.length > maxLength) {
    let sliced = text.slice(0, maxLength);
    const last = sliced.charCodeAt(sliced.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) sliced = sliced.slice(0, -1);
    text = sliced.trimEnd();
  }
  return text;
}

const VALID_RULE_ID_CHAR_RE = /[^A-Za-z0-9_@:+#./~-]/g;

function sanitizeRuleId(raw: string): string {
  const cleaned = sanitizeExportText(raw, 180).replace(VALID_RULE_ID_CHAR_RE, '_');
  return cleaned === '' ? 'panoptes:unknown-rule' : cleaned.slice(0, 180);
}

function sanitizeSarifUri(rawPath: string | null | undefined, fallback: string): string {
  const candidate = rawPath === null || rawPath === undefined ? '' : rawPath.trim();
  const qIdx = candidate.indexOf('?');
  const hIdx = candidate.indexOf('#');
  const cutIdx = qIdx >= 0 && hIdx >= 0 ? Math.min(qIdx, hIdx) : qIdx >= 0 ? qIdx : hIdx;
  let stripped = cutIdx >= 0 ? candidate.slice(0, cutIdx) : candidate;
  const schemeEnd = stripped.indexOf('://');
  if (
    schemeEnd > 0 &&
    schemeEnd <= 16 &&
    /^[a-z][a-z0-9+.-]*$/i.test(stripped.slice(0, schemeEnd))
  ) {
    const slashAfterHost = stripped.indexOf('/', schemeEnd + 3);
    stripped = slashAfterHost >= 0 ? stripped.slice(slashAfterHost + 1) : '';
  }
  const normalized = normalizeFindingPath(stripped);
  const safeSegments = normalized
    .split('/')
    .map((seg) => seg.trim().replace(/[\p{Cc}\p{Cf}<>%?#:\\]/gu, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  if (safeSegments.length > 0) {
    return safeSegments.join('/').slice(0, 700);
  }
  const fbSegments = normalizeFindingPath(fallback)
    .split('/')
    .map((seg) => seg.trim().replace(/[^A-Za-z0-9._@+-]/g, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  return fbSegments.length > 0 ? fbSegments.join('/').slice(0, 700) : 'workspace/finding';
}

function sarifLevelForSeverity(severity: Severity): 'none' | 'note' | 'warning' | 'error' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
    case 'info':
      return 'none';
  }
}

function securitySeverityForSeverity(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '2.5';
    case 'info':
      return '0.0';
  }
}

function effectiveStatus(finding: ExportableFinding): ExportFindingStatus {
  const base: ExportFindingStatus = finding.status ?? 'open';
  if (finding.assetRetired === true && base !== 'fixed' && base !== 'false_positive') {
    return 'retired';
  }
  return base;
}

function resolveRiskScore(finding: ExportableFinding): RiskScoreResult {
  if (finding.riskScore !== undefined) return finding.riskScore;
  const input: RiskScoreInput = {
    severity: finding.severity,
    ...(finding.riskInput ?? {}),
    ...(finding.riskInput?.filePath === undefined && finding.path !== undefined
      ? { filePath: finding.path }
      : {}),
  };
  return computeFindingRiskScore(input);
}

function parseCweIds(rawCwes: readonly (string | number)[] | undefined): {
  strings: string[];
  numbers: number[];
} {
  const numbers = new Set<number>();
  for (const item of rawCwes ?? []) {
    if (typeof item === 'number') {
      if (Number.isInteger(item) && item > 0 && item <= 99_999) numbers.add(item);
      continue;
    }
    const match = /^(?:CWE-)?([1-9][0-9]{0,4})$/i.exec(item.trim());
    if (match?.[1] !== undefined) {
      numbers.add(Number.parseInt(match[1], 10));
    }
  }
  const sorted = [...numbers].sort((a, b) => a - b);
  return {
    numbers: sorted,
    strings: sorted.map((n) => `CWE-${String(n)}`),
  };
}

function sha256Hex(parts: readonly string[]): string {
  const hash = createHash('sha256');
  for (const part of parts) {
    hash.update(String(Buffer.byteLength(part, 'utf8')));
    hash.update(':');
    hash.update(part, 'utf8');
    hash.update('\u0000');
  }
  return hash.digest('hex');
}

function deterministicUuidUrn(seed: string): string {
  const hex = createHash('sha256').update(seed, 'utf8').digest('hex');
  const p1 = hex.slice(0, 8);
  const p2 = hex.slice(8, 12);
  const p3 = '4' + hex.slice(13, 16);
  const variant = ((Number.parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80)
    .toString(16)
    .padStart(2, '0');
  const p4 = variant + hex.slice(18, 20);
  const p5 = hex.slice(20, 32);
  return `urn:uuid:${p1}-${p2}-${p3}-${p4}-${p5}`;
}

function sanitizeToolName(raw: string | undefined): string {
  const cleaned = sanitizeExportText(raw ?? 'Panoptes', 96).replace(/[^A-Za-z0-9@+_ ./-]/g, '');
  return cleaned === '' || !/^[A-Za-z0-9@]/.test(cleaned) ? 'Panoptes' : cleaned;
}

function sanitizeToolVersion(raw: string | undefined): string {
  const cleaned = sanitizeExportText(raw ?? '1.0.0', 64);
  return cleaned === '' ? '1.0.0' : cleaned;
}

/**
 * Exports Panoptes findings to a strict, sanitized SARIF 2.1.0 document carrying deduplicated
 * driver rules, relative physical locations, deterministic partialFingerprints, and transparent
 * composite risk score/tier properties.
 */
export function exportFindingsToSarif(
  findings: readonly ExportableFinding[],
  meta: SarifExportMeta = {}
): SarifDocument {
  const toolName = sanitizeToolName(meta.toolName);
  const toolVersion = sanitizeToolVersion(meta.toolVersion);

  const ruleMap = new Map<string, { index: number; rule: SarifRuleDescriptor }>();
  const rules: SarifRuleDescriptor[] = [];
  const results: SarifResult[] = [];

  for (const finding of findings) {
    const ruleId = sanitizeRuleId(finding.rule_id);
    const level = sarifLevelForSeverity(finding.severity);
    const secSeverity = securitySeverityForSeverity(finding.severity);
    const cwes = parseCweIds(finding.cwes);

    let ruleEntry = ruleMap.get(ruleId);
    if (ruleEntry === undefined) {
      const ruleName = sanitizeExportText(finding.rule_name ?? ruleId, 200) || ruleId;
      const shortDesc = sanitizeExportText(finding.title, 500) || ruleId;
      const tagSet = new Set<string>(['security']);
      for (const cwe of cwes.strings) tagSet.add(cwe);
      for (const tag of finding.tags ?? []) {
        const cleanTag = sanitizeExportText(tag, 64);
        if (cleanTag !== '') tagSet.add(cleanTag);
      }
      const rule: SarifRuleDescriptor = {
        id: ruleId,
        name: ruleName,
        shortDescription: { text: shortDesc },
        defaultConfiguration: { level },
        properties: {
          'security-severity': secSeverity,
          tags: [...tagSet],
        },
      };
      ruleEntry = { index: rules.length, rule };
      ruleMap.set(ruleId, ruleEntry);
      rules.push(rule);
    }

    const fallbackUri =
      finding.package !== undefined && finding.package !== null && finding.package.trim() !== ''
        ? `dependencies/${finding.ecosystem ?? 'pkg'}/${finding.package}`
        : finding.asset_key !== undefined &&
            finding.asset_key !== null &&
            finding.asset_key.trim() !== ''
          ? `assets/${finding.asset_key}`
          : 'workspace/finding';

    const uri = sanitizeSarifUri(finding.path, fallbackUri);
    const startLine =
      typeof finding.start_line === 'number' &&
      Number.isInteger(finding.start_line) &&
      finding.start_line > 0
        ? finding.start_line
        : undefined;
    const startColumn =
      typeof finding.start_column === 'number' &&
      Number.isInteger(finding.start_column) &&
      finding.start_column > 0
        ? finding.start_column
        : undefined;
    const endLine =
      typeof finding.end_line === 'number' &&
      Number.isInteger(finding.end_line) &&
      startLine !== undefined &&
      finding.end_line >= startLine
        ? finding.end_line
        : undefined;
    const endColumn =
      typeof finding.end_column === 'number' &&
      Number.isInteger(finding.end_column) &&
      finding.end_column > 0
        ? finding.end_column
        : undefined;

    const region =
      startLine !== undefined
        ? {
            startLine,
            ...(startColumn !== undefined ? { startColumn } : {}),
            ...(endLine !== undefined ? { endLine } : {}),
            ...(endColumn !== undefined ? { endColumn } : {}),
          }
        : undefined;

    const status = effectiveStatus(finding);
    const risk = resolveRiskScore(finding);
    const cleanTitle = sanitizeExportText(finding.title, 500) || ruleId;
    const cleanDesc = sanitizeExportText(finding.description, 1_500);
    const messageText =
      cleanDesc !== '' && cleanDesc !== cleanTitle ? `${cleanTitle}: ${cleanDesc}` : cleanTitle;

    const lineHash = sha256Hex([
      ruleId,
      uri,
      String(startLine ?? 0),
      sanitizeExportText(finding.asset_key, 256),
      sanitizeExportText(finding.package, 256),
    ]);

    const cleanFingerprint =
      finding.fingerprint !== undefined && finding.fingerprint !== null
        ? sanitizeExportText(finding.fingerprint, 256)
        : '';

    const reasonText = sanitizeExportText(
      finding.suppressed_reason ?? finding.resolution_reason,
      500
    );

    let suppressions: readonly SarifSuppression[] | undefined;
    if (status === 'false_positive') {
      suppressions = [
        {
          kind: 'external',
          status: 'accepted',
          justification: reasonText || 'Marked as false positive in Panoptes.',
        },
      ];
    } else if (status === 'accepted_risk') {
      suppressions = [
        {
          kind: 'external',
          status: 'accepted',
          justification: reasonText
            ? `Risk accepted: ${reasonText}`
            : 'Risk explicitly accepted by operator in Panoptes.',
        },
      ];
    } else if (status === 'retired') {
      suppressions = [
        {
          kind: 'external',
          status: 'accepted',
          justification: reasonText
            ? `Asset retired: ${reasonText}`
            : 'Asset retired or decommissioned; not a verified code fix.',
        },
      ];
    }

    const cleanAssetKey = sanitizeExportText(finding.asset_key, 256);
    const cleanPackage = sanitizeExportText(finding.package, 256);
    const cleanEcosystem = sanitizeExportText(finding.ecosystem, 64);
    const cleanBranch = sanitizeExportText(finding.branch, 128);
    const cleanCve = sanitizeExportText(finding.cve, 64);

    results.push({
      ruleId,
      ruleIndex: ruleEntry.index,
      level,
      kind: 'fail',
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            ...(region !== undefined ? { region } : {}),
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: lineHash,
        ...(cleanFingerprint !== '' ? { panoptesFingerprint: cleanFingerprint } : {}),
      },
      ...(suppressions !== undefined ? { suppressions } : {}),
      properties: {
        'security-severity': secSeverity,
        panoptesRiskScore: risk.score,
        panoptesRiskTier: risk.tier,
        panoptesRiskFactors: risk.factors.map((f) => ({
          code: f.code,
          delta: f.delta,
          reason: sanitizeExportText(f.reason, 300),
        })),
        panoptesStatus: status,
        ...(cleanAssetKey !== '' ? { assetKey: cleanAssetKey } : {}),
        ...(cleanPackage !== '' ? { package: cleanPackage } : {}),
        ...(cleanEcosystem !== '' ? { ecosystem: cleanEcosystem } : {}),
        ...(cleanBranch !== '' ? { branch: cleanBranch } : {}),
        ...(cleanCve !== '' ? { cve: cleanCve } : {}),
        ...(cwes.strings.length > 0 ? { cwes: cwes.strings } : {}),
      },
    });
  }

  const cleanInfoUri =
    meta.informationUri !== undefined && /^https:\/\/[^\s]+$/i.test(meta.informationUri.trim())
      ? meta.informationUri.trim()
      : undefined;
  const cleanRepo =
    meta.repository !== undefined && /^https:\/\/[^\s@]+$/i.test(meta.repository.trim())
      ? meta.repository.trim()
      : undefined;
  const cleanCommit =
    meta.commitSha !== undefined && /^[0-9a-f]{40,64}$/i.test(meta.commitSha.trim())
      ? meta.commitSha.trim().toLowerCase()
      : undefined;
  const cleanGeneratedAt =
    meta.generatedAt !== undefined && meta.generatedAt.trim() !== ''
      ? sanitizeExportText(meta.generatedAt, 64)
      : undefined;

  return {
    $schema: SARIF_2_1_0_SCHEMA,
    version: SARIF_2_1_0_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            ...(cleanInfoUri !== undefined ? { informationUri: cleanInfoUri } : {}),
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            ...(cleanGeneratedAt !== undefined ? { endTimeUtc: cleanGeneratedAt } : {}),
          },
        ],
        ...(cleanRepo !== undefined
          ? {
              versionControlProvenance: [
                {
                  repositoryUri: cleanRepo,
                  ...(cleanCommit !== undefined ? { revisionId: cleanCommit } : {}),
                },
              ],
            }
          : {}),
        results,
      },
    ],
  };
}

function mapStatusToCycloneDxAnalysis(
  finding: ExportableFinding,
  status: ExportFindingStatus
): {
  analysis: CycloneDxVulnerabilityAnalysis;
  versionStatus: 'affected' | 'unaffected';
} {
  const reason = sanitizeExportText(finding.suppressed_reason ?? finding.resolution_reason, 800);

  switch (status) {
    case 'fixed':
      return {
        analysis: {
          state: 'resolved',
          response: ['update'],
          detail: reason
            ? `Remediation verified and marked fixed: ${reason}`
            : 'Remediation verified and finding marked fixed.',
        },
        versionStatus: 'unaffected',
      };

    case 'false_positive':
      return {
        analysis: {
          state: 'false_positive',
          detail: reason
            ? `False positive: ${reason}`
            : 'Verified as false positive during security triage.',
        },
        versionStatus: 'unaffected',
      };

    case 'accepted_risk':
      return {
        analysis: {
          state: 'not_affected',
          justification: finding.acceptedRiskJustification ?? 'protected_at_perimeter',
          response: ['will_not_fix'],
          detail: reason
            ? `Accepted risk with compensating controls: ${reason}`
            : 'Risk explicitly accepted by operator with compensating perimeter or mitigating controls.',
        },
        versionStatus: 'unaffected',
      };

    case 'retired':
      return {
        analysis: {
          state: 'not_affected',
          justification: 'code_not_reachable',
          detail: reason
            ? `Asset decommissioned/retired (not a code fix): ${reason}`
            : 'Asset decommissioned or retired; closed due to retirement rather than a verified code fix.',
        },
        versionStatus: 'unaffected',
      };

    case 'triaged': {
      const state: CycloneDxVexState =
        finding.confirmedExploitable === false ? 'in_triage' : 'exploitable';
      return {
        analysis: {
          state,
          detail:
            reason ||
            (state === 'exploitable'
              ? 'Triaged and confirmed as an active security finding.'
              : 'Triaged and undergoing remediation scoping.'),
        },
        versionStatus: 'affected',
      };
    }

    case 'awaiting_promotion': {
      const state: CycloneDxVexState =
        finding.confirmedExploitable === true ? 'exploitable' : 'in_triage';
      return {
        analysis: {
          state,
          response: ['update'],
          detail: reason
            ? `Fix awaiting promotion to production: ${reason}`
            : 'Remediation is awaiting promotion to production; deployed asset remains under active triage.',
        },
        versionStatus: 'affected',
      };
    }

    case 'open': {
      const exploitable =
        finding.confirmedExploitable === true ||
        finding.riskInput?.inKev === true ||
        finding.riskInput?.publicExploit === true;
      const state: CycloneDxVexState = exploitable ? 'exploitable' : 'in_triage';
      return {
        analysis: {
          state,
          detail:
            reason ||
            (exploitable
              ? 'Open finding with active exploitation or public exploit evidence.'
              : 'Open finding currently in security triage.'),
        },
        versionStatus: 'affected',
      };
    }
  }
}

function buildPurl(
  ecosystem: string | null | undefined,
  pkg: string,
  version: string | null | undefined
): string | undefined {
  const eco = ecosystem?.trim().toLowerCase();
  if (eco === undefined || eco === '') return undefined;
  const purlTypeMap: Record<string, string> = {
    npm: 'npm',
    pypi: 'pypi',
    cargo: 'cargo',
    go: 'golang',
    maven: 'maven',
    nuget: 'nuget',
    rubygems: 'gem',
    composer: 'composer',
  };
  const purlType = purlTypeMap[eco];
  if (purlType === undefined) return undefined;
  const cleanName = pkg.trim();
  if (cleanName === '') return undefined;
  const encodedName = cleanName.startsWith('@') ? `%40${cleanName.slice(1)}` : cleanName;
  const ver = version?.trim();
  return ver !== undefined && ver !== ''
    ? `pkg:${purlType}/${encodedName}@${encodeURIComponent(ver)}`
    : `pkg:${purlType}/${encodedName}`;
}

function inferVulnerabilitySource(vulnId: string, fallbackTool: string): string {
  if (/^CVE-\d{4}-\d+$/i.test(vulnId)) return 'NVD';
  if (/^GHSA-[A-Za-z0-9-]+$/i.test(vulnId)) return 'GitHub';
  if (/^OSV-/i.test(vulnId)) return 'OSV';
  return fallbackTool;
}

/**
 * Exports Panoptes findings to a strict, sanitized CycloneDX 1.6 VEX document with accurate
 * status mapping (strictly separating `retired`, `accepted_risk`, `false_positive`, and `fixed`).
 */
export function exportFindingsToCycloneDxVex(
  findings: readonly ExportableFinding[],
  meta: CycloneDxVexMeta = {}
): CycloneDxVexDocument {
  const toolName = sanitizeToolName(meta.toolName);
  const toolVersion = sanitizeToolVersion(meta.toolVersion);
  const timestamp =
    meta.timestamp !== undefined && meta.timestamp.trim() !== ''
      ? sanitizeExportText(meta.timestamp, 64)
      : new Date().toISOString();
  const docVersion =
    typeof meta.version === 'number' && Number.isInteger(meta.version) && meta.version > 0
      ? meta.version
      : 1;

  const componentMap = new Map<string, CycloneDxComponent>();
  const vulnerabilities: CycloneDxVulnerability[] = [];

  for (const finding of findings) {
    const status = effectiveStatus(finding);
    const risk = resolveRiskScore(finding);
    const cwes = parseCweIds(finding.cwes);

    const cleanPkg = sanitizeExportText(finding.package, 180);
    const cleanPkgVersion = sanitizeExportText(finding.package_version, 96);
    const cleanAssetKey = sanitizeExportText(finding.asset_key, 180);
    const cleanPath = sanitizeSarifUri(finding.path, '');

    let compType: CycloneDxComponent['type'] = 'application';
    let compName = cleanAssetKey || 'workspace';
    if (cleanPkg !== '') {
      compType = 'library';
      compName = cleanPkg;
    } else if (cleanAssetKey.startsWith('container:') || cleanAssetKey.startsWith('image:')) {
      compType = 'container';
      compName = cleanAssetKey;
    } else if (cleanPath !== '' && cleanAssetKey === '') {
      compType = 'file';
      compName = cleanPath;
    }

    const safeCompName = compName.replace(/[^A-Za-z0-9@_.~+/-]/g, '_') || 'workspace';
    const safeCompVersion = cleanPkgVersion.replace(/[^A-Za-z0-9._+~-]/g, '');
    const purl =
      finding.purl !== undefined && finding.purl !== null && /^pkg:[a-z]/i.test(finding.purl.trim())
        ? sanitizeExportText(finding.purl, 512)
        : cleanPkg !== ''
          ? buildPurl(finding.ecosystem, cleanPkg, safeCompVersion || undefined)
          : undefined;

    const compRefKey = `${compType}:${safeCompName}:${safeCompVersion}:${purl ?? ''}`;
    let component = componentMap.get(compRefKey);
    if (component === undefined) {
      const bomRef = `component-${sha256Hex([compRefKey]).slice(0, 16)}`;
      component = {
        'bom-ref': bomRef,
        type: compType,
        name: safeCompName,
        ...(safeCompVersion !== '' ? { version: safeCompVersion } : {}),
        ...(purl !== undefined ? { purl } : {}),
      };
      componentMap.set(compRefKey, component);
    }

    const cleanCve = sanitizeExportText(finding.cve, 64);
    const vulnId = cleanCve !== '' ? cleanCve : sanitizeRuleId(finding.rule_id);
    const sourceName = inferVulnerabilitySource(vulnId, toolName);

    const cleanTitle = sanitizeExportText(finding.title, 500) || vulnId;
    const cleanDesc = sanitizeExportText(finding.description, 1_500);
    const description =
      cleanDesc !== '' && cleanDesc !== cleanTitle ? `${cleanTitle}: ${cleanDesc}` : cleanTitle;
    const cleanRemediation = sanitizeExportText(finding.remediation, 1_500);

    const { analysis, versionStatus } = mapStatusToCycloneDxAnalysis(finding, status);

    const properties: { readonly name: string; readonly value: string }[] = [
      { name: 'panoptes:status', value: status },
      { name: 'panoptes:risk_score', value: String(risk.score) },
      { name: 'panoptes:risk_tier', value: risk.tier },
      { name: 'panoptes:rule_id', value: sanitizeRuleId(finding.rule_id) },
    ];
    if (finding.branch !== undefined && finding.branch !== null && finding.branch.trim() !== '') {
      properties.push({
        name: 'panoptes:branch',
        value: sanitizeExportText(finding.branch, 128),
      });
    }

    vulnerabilities.push({
      id: vulnId,
      source: { name: sourceName },
      ratings: [
        {
          source: { name: toolName },
          score: Number((risk.score / 10).toFixed(1)),
          severity: finding.severity,
          method: 'other',
        },
      ],
      ...(cwes.numbers.length > 0 ? { cwes: cwes.numbers } : {}),
      description,
      ...(cleanRemediation !== '' ? { recommendation: cleanRemediation } : {}),
      analysis,
      affects: [
        {
          ref: component['bom-ref'],
          ...(safeCompVersion !== ''
            ? { versions: [{ version: safeCompVersion, status: versionStatus }] }
            : {}),
        },
      ],
      properties,
    });
  }

  const components = [...componentMap.values()];
  const serialNumber =
    meta.serialNumber !== undefined && /^urn:uuid:[0-9a-f-]{36}$/i.test(meta.serialNumber.trim())
      ? meta.serialNumber.trim().toLowerCase()
      : deterministicUuidUrn(
          JSON.stringify({
            toolName,
            toolVersion,
            ids: vulnerabilities.map((v) => [v.id, v.analysis.state, v.affects[0].ref]),
          })
        );

  const subjectComponent =
    meta.subject !== undefined
      ? {
          type: meta.subject.type ?? ('application' as const),
          name: sanitizeExportText(meta.subject.name, 180) || 'application',
          ...(meta.subject.version !== undefined && meta.subject.version.trim() !== ''
            ? { version: sanitizeExportText(meta.subject.version, 96) }
            : {}),
        }
      : undefined;

  return {
    $schema: CYCLONEDX_1_6_SCHEMA,
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_1_6_SPEC_VERSION,
    serialNumber,
    version: docVersion,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: toolName,
            version: toolVersion,
          },
        ],
      },
      ...(subjectComponent !== undefined ? { component: subjectComponent } : {}),
    },
    components,
    vulnerabilities,
  };
}
