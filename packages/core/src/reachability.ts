// Deterministic static package reachability schema and extraction helpers.
// Stored inside `findings.evidence.reachability` JSONB (zero DB migrations) so SCA findings
// carry verifiable static import-site evidence without ever auto-closing or suppressing findings.

import { z } from 'zod';

export const REACHABILITY_STATUSES = [
  'direct_prod_imported',
  'dev_or_test_only',
  'not_imported_in_source',
  'transitive_or_unknown',
] as const;
export type ReachabilityStatus = (typeof REACHABILITY_STATUSES)[number];

export const REACHABILITY_CONFIDENCES = ['high', 'medium', 'low'] as const;
export type ReachabilityConfidence = (typeof REACHABILITY_CONFIDENCES)[number];

export const REACHABILITY_ECOSYSTEMS = ['npm', 'pypi', 'go', 'cargo', 'unknown'] as const;
export type ReachabilityEcosystem = (typeof REACHABILITY_ECOSYSTEMS)[number];

export const REACHABILITY_IMPORT_SCOPES = ['prod', 'test_or_fixture'] as const;
export type ReachabilityImportScope = (typeof REACHABILITY_IMPORT_SCOPES)[number];

export const REACHABILITY_SYMBOL_STATUSES = [
  'symbol_invoked_in_prod',
  'package_imported_symbol_unused',
  'symbol_unknown',
] as const;
export type ReachabilitySymbolStatus = (typeof REACHABILITY_SYMBOL_STATUSES)[number];

export const REACHABILITY_MAX_IMPORT_SITES = 5;
export const REACHABILITY_PACKAGE_MAX = 200;
export const REACHABILITY_PATH_MAX = 1_000;
export const REACHABILITY_RATIONALE_MAX = 300;
export const REACHABILITY_MAX_SYMBOLS = 8;
export const REACHABILITY_SYMBOL_MAX = 120;
export const REACHABILITY_MAX_TRANSITIVE_CHAIN = 8;
export const REACHABILITY_CHAIN_NODE_MAX = 160;

/** Canonical composite risk-score deltas for static package reachability statuses. */
export const REACHABILITY_RISK_DELTAS: Readonly<Record<ReachabilityStatus, number>> = Object.freeze(
  {
    direct_prod_imported: 10,
    dev_or_test_only: -15,
    not_imported_in_source: -8,
    transitive_or_unknown: 0,
  }
);

export const findingReachabilityImportSiteSchema = z.object({
  path: z.string().min(1).max(REACHABILITY_PATH_MAX),
  line: z.int().min(1),
  scope: z.enum(REACHABILITY_IMPORT_SCOPES),
});
export type FindingReachabilityImportSite = z.output<typeof findingReachabilityImportSiteSchema>;

export const findingReachabilitySchema = z.object({
  status: z.enum(REACHABILITY_STATUSES),
  confidence: z.enum(REACHABILITY_CONFIDENCES),
  package_name: z.string().min(1).max(REACHABILITY_PACKAGE_MAX),
  ecosystem: z.enum(REACHABILITY_ECOSYSTEMS),
  direct_dependency: z.boolean().nullable(),
  dev_dependency: z.boolean().nullable(),
  prod_import_count: z.int().nonnegative(),
  test_import_count: z.int().nonnegative(),
  import_sites: z.array(findingReachabilityImportSiteSchema).max(REACHABILITY_MAX_IMPORT_SITES),
  rationale: z.string().min(1).max(REACHABILITY_RATIONALE_MAX),
  symbol_reachability: z.enum(REACHABILITY_SYMBOL_STATUSES).optional(),
  vulnerable_symbols: z
    .array(z.string().min(1).max(REACHABILITY_SYMBOL_MAX))
    .max(REACHABILITY_MAX_SYMBOLS)
    .optional(),
  invoked_symbols: z
    .array(z.string().min(1).max(REACHABILITY_SYMBOL_MAX))
    .max(REACHABILITY_MAX_SYMBOLS)
    .optional(),
  transitive_chain: z
    .array(z.string().min(1).max(REACHABILITY_CHAIN_NODE_MAX))
    .max(REACHABILITY_MAX_TRANSITIVE_CHAIN)
    .optional(),
  via_direct_prod_import: z.boolean().optional(),
});
export type FindingReachability = z.output<typeof findingReachabilitySchema>;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Safely extracts and validates `evidence.reachability` from either a raw JSONB object,
 * a serialized JSON string, or an untrusted JSON wrapper (`{ untrusted: true, text }`).
 * Never throws; returns `null` when absent or malformed.
 */
export function extractFindingReachability(evidence: unknown): FindingReachability | null {
  let obj: Record<string, unknown> | null = null;
  if (typeof evidence === 'string') {
    try {
      const parsed: unknown = JSON.parse(evidence);
      if (isPlainRecord(parsed)) obj = parsed;
    } catch {
      return null;
    }
  } else if (isPlainRecord(evidence)) {
    if (evidence.untrusted === true && typeof evidence.text === 'string') {
      try {
        const parsed: unknown = JSON.parse(evidence.text);
        if (isPlainRecord(parsed)) obj = parsed;
      } catch {
        return null;
      }
    } else {
      obj = evidence;
    }
  }
  if (obj === null || !('reachability' in obj)) return null;
  const parsed = findingReachabilitySchema.safeParse(obj.reachability);
  return parsed.success ? parsed.data : null;
}
