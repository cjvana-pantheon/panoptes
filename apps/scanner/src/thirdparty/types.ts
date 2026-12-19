// Shared normalized finding and execution contracts for all optional third-party scanner
// adapters under apps/scanner/src/thirdparty/.

import path from 'node:path';
import type { Severity } from '@panoptes/core';

export const THIRD_PARTY_SOURCES = [
  'trivy',
  'kingfisher',
  'osv_scanner',
  'zizmor',
  'actionlint',
  'nuclei_passive',
] as const;
export type ThirdPartySource = (typeof THIRD_PARTY_SOURCES)[number];

export type ThirdPartyOutcome = 'ok' | 'partial' | 'not_run' | 'timed_out' | 'oversize' | 'failed';

export interface NormalizedThirdPartyFinding {
  /** Third-party scanner engine identifier (for normalized adapter attribution). */
  source: ThirdPartySource;
  /** Database findings.source enum value compatible with migration 0067 constraints. */
  findingSource: 'scanner' | 'intel' | 'posture';
  /** Rule namespace prefix (used for branch settlement and deduplication). */
  namespace:
    | 'trivy_config'
    | 'trivy_vuln'
    | 'kingfisher'
    | 'osv'
    | 'zizmor'
    | 'actionlint'
    | 'nuclei_passive';
  /** Canonical Panoptes rule_id (e.g. trivy_config:AVD-AWS-0086, zizmor:template-injection). */
  ruleId: string;
  severity: Severity;
  title: string;
  anchor: string;
  /** Relative repository file path or target hostname. */
  path: string;
  startLine: number;
  endLine: number;
  description: string;
  remediation: string;
  location: Record<string, string | number>;
  evidence: Record<string, string | number | boolean | null>;
}

export interface ThirdPartyRunResult {
  outcome: ThirdPartyOutcome;
  reason?: string;
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  durationMs: number;
}

const RULE_TOKEN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,140}$/;

/** Normalizes an upstream rule/check/advisory identifier into a safe Panoptes rule suffix. */
export function sanitizeRuleSuffix(raw: string): string | undefined {
  const cleaned = raw
    .trim()
    .replace(/\s+/g, '_')
    .replace(/[^A-Za-z0-9._:/-]/g, '_')
    .slice(0, 140);
  if (cleaned === '' || !RULE_TOKEN.test(cleaned)) return undefined;
  return cleaned;
}

/** Normalizes upstream severity strings into the closed Panoptes severity ladder. */
export function normalizeSeverity(raw: string | undefined): Severity {
  switch ((raw ?? '').trim().toLowerCase()) {
    case 'critical':
      return 'critical';
    case 'high':
    case 'error':
      return 'high';
    case 'medium':
    case 'moderate':
    case 'warning':
    case 'warn':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return 'info';
  }
}

/**
 * Normalizes a path emitted by a third-party scanner relative to `rootDir` (if provided).
 * Rejects absolute paths outside `rootDir`, empty paths, and `..` traversal segments.
 */
export function normalizeTreePath(raw: string, rootDir?: string): string | undefined {
  const trimmed = raw.trim().replaceAll('\\', '/');
  if (trimmed === '' || trimmed.includes('\0')) return undefined;
  let candidate = trimmed;
  if (rootDir !== undefined) {
    const rootNorm = path.posix.normalize(rootDir.replaceAll('\\', '/').replace(/\/+$/, ''));
    const fullNorm = path.posix.normalize(candidate);
    if (fullNorm === rootNorm) return undefined;
    if (fullNorm.startsWith(`${rootNorm}/`)) {
      candidate = fullNorm.slice(rootNorm.length + 1);
    }
  }
  const normal = path.posix.normalize(candidate.replace(/^\.\//, ''));
  if (
    normal === '' ||
    normal === '.' ||
    normal === '..' ||
    normal.startsWith('/') ||
    normal.startsWith('../')
  ) {
    return undefined;
  }
  return normal;
}

/** Caps a string safely for finding text fields without splitting UTF-16 surrogate pairs. */
export function boundText(text: string, max: number): string {
  const clean = text.replaceAll('\0', '').trim();
  if (clean.length <= max) return clean;
  let kept = clean.slice(0, max);
  const last = kept.charCodeAt(kept.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return kept;
}
