// Deterministic risk-ordered review plan engine.
//
// Derives required defensive check classes for every discovered surface entry,
// assigns deterministic numeric risk scores (0-100) and priorities, preserves
// existing check records idempotently on re-plan, and selects the highest-risk
// open check via nextCheck().

import {
  CHECK_CLASSES,
  type CheckClassDefinition,
  type CheckClassId,
  type CheckRecord,
  type DogfoodEngagement,
  type Priority,
  type ReachabilityLevel,
  type SurfaceEntry,
  type SurfaceKind,
} from './types.js';
import { deriveSurfaceProbeTemplates, type ProbeTemplateId } from './probe-templates.js';

const SSRF_HINT_RE =
  /\b(?:url|uri|webhook|callback|fetch|proxy|redirect|endpoint|target|avatar|import|download|feed|host|domain|egress|remote)\b/i;

const PROXY_HINT_RE =
  /\b(?:proxy|cors|csp|header|edge|ingress|gateway|caddy|nginx|cloudflare|compose|container-port)\b/i;

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const REACH_RISK_WEIGHT: Readonly<Record<ReachabilityLevel, number>> = Object.freeze({
  internet: 30,
  authenticated: 20,
  'tenant-admin': 16,
  'ci-build': 14,
  'local-process': 8,
});

export function checkRecordId(surfaceId: string, checkClass: CheckClassId): string {
  return `${surfaceId}::${checkClass}`;
}

export function priorityFromRiskScore(score: number): Priority {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

export function deriveRequiredCheckClasses(surface: SurfaceEntry): CheckClassId[] {
  const classes = new Set<CheckClassId>();
  const textSignals = [
    surface.identifier,
    surface.path ?? '',
    surface.description ?? '',
    ...surface.tags,
    ...surface.inputs.map((i) => i.name),
  ].join(' ');

  switch (surface.kind) {
    case 'http': {
      classes.add('authn');
      classes.add('input-validation');
      classes.add('audit-logging');
      if (
        surface.authDeclared ||
        surface.reach === 'authenticated' ||
        surface.reach === 'tenant-admin'
      ) {
        classes.add('authz-role');
      }
      if (surface.hasTenantParams || surface.inputs.some((i) => i.location === 'path')) {
        classes.add('authz-object');
        classes.add('data-isolation');
      }
      if (
        surface.inputs.length > 0 ||
        (surface.method !== undefined && MUTATING_METHODS.has(surface.method))
      ) {
        classes.add('injection-sink');
      }
      if (surface.reach === 'internet') {
        classes.add('rate-limiting');
        classes.add('proxy-parity');
      }
      if (SSRF_HINT_RE.test(textSignals)) {
        classes.add('ssrf-egress');
      }
      if (surface.tags.includes('container-port') || PROXY_HINT_RE.test(textSignals)) {
        classes.add('proxy-parity');
        classes.add('crypto-hndl');
      }
      break;
    }
    case 'db-policy': {
      classes.add('authz-object');
      classes.add('authz-role');
      classes.add('data-isolation');
      classes.add('audit-logging');
      if (surface.tags.includes('security-definer') || surface.tags.includes('sql-function')) {
        classes.add('injection-sink');
      }
      break;
    }
    case 'ipc': {
      classes.add('authn');
      classes.add('authz-role');
      classes.add('input-validation');
      classes.add('injection-sink');
      if (surface.hasTenantParams) {
        classes.add('authz-object');
      }
      break;
    }
    case 'cli': {
      classes.add('input-validation');
      classes.add('injection-sink');
      classes.add('secrets-hygiene');
      if (SSRF_HINT_RE.test(textSignals)) {
        classes.add('ssrf-egress');
      }
      break;
    }
    case 'config-parser': {
      classes.add('input-validation');
      classes.add('secrets-hygiene');
      if (PROXY_HINT_RE.test(textSignals)) {
        classes.add('proxy-parity');
      }
      break;
    }
    case 'url-scheme': {
      classes.add('input-validation');
      classes.add('injection-sink');
      classes.add('ssrf-egress');
      break;
    }
    case 'update-channel': {
      classes.add('update-integrity');
      classes.add('crypto-hndl');
      classes.add('supply-chain');
      classes.add('ssrf-egress');
      break;
    }
    case 'background-job': {
      classes.add('secrets-hygiene');
      classes.add('supply-chain');
      classes.add('audit-logging');
      if (
        surface.reach === 'internet' ||
        surface.tags.includes('pull-request-target') ||
        surface.tags.includes('ci-workflow')
      ) {
        classes.add('input-validation');
        classes.add('injection-sink');
        classes.add('authz-role');
      }
      if (SSRF_HINT_RE.test(textSignals)) {
        classes.add('ssrf-egress');
      }
      break;
    }
    case 'ai-mcp-tool': {
      classes.add('mcp-agent-surface');
      classes.add('input-validation');
      classes.add('secrets-hygiene');
      classes.add('audit-logging');
      if (surface.authDeclared || surface.reach !== 'local-process') {
        classes.add('authn');
        classes.add('authz-role');
      }
      if (surface.hasTenantParams) {
        classes.add('authz-object');
        classes.add('data-isolation');
      }
      break;
    }
    case 'dependency': {
      classes.add('supply-chain');
      classes.add('secrets-hygiene');
      break;
    }
    case 'crypto-tls': {
      classes.add('crypto-hndl');
      classes.add('secrets-hygiene');
      classes.add('proxy-parity');
      break;
    }
    case 'flow': {
      classes.add('authn');
      classes.add('authz-object');
      classes.add('authz-role');
      classes.add('data-isolation');
      classes.add('rate-limiting');
      classes.add('audit-logging');
      break;
    }
  }

  return [...classes].sort();
}

export function computeCheckRiskScore(
  surface: SurfaceEntry,
  checkClass: CheckClassId
): { riskScore: number; priority: Priority; rationale: string } {
  const def = CHECK_CLASSES[checkClass];
  let score = def.baseRiskWeight + REACH_RISK_WEIGHT[surface.reach];
  const reasons: string[] = [`reach=${surface.reach}`, `kind=${surface.kind}`];

  if (!surface.authDeclared && surface.reach === 'internet') {
    score += 12;
    reasons.push('unauthenticated-internet');
  }
  if (
    surface.hasTenantParams &&
    (checkClass === 'authz-object' || checkClass === 'data-isolation')
  ) {
    score += 12;
    reasons.push('tenant-object-params');
  }
  if (surface.tags.includes('verify-jwt-false')) {
    score += 10;
    reasons.push('verify_jwt=false');
  }
  if (surface.tags.includes('pull-request-target')) {
    score += 12;
    reasons.push('untrusted-pr-trigger');
  }
  if (surface.tags.includes('security-definer')) {
    score += 10;
    reasons.push('security-definer');
  }
  if (surface.tags.includes('missing-search-path')) {
    score += 8;
    reasons.push('unpinned-search-path');
  }
  if (surface.tags.includes('wildcard-exposed')) {
    score += 8;
    reasons.push('wildcard-bind');
  }
  if (surface.method !== undefined && MUTATING_METHODS.has(surface.method)) {
    score += 6;
    reasons.push(`mutating=${surface.method}`);
  }
  if (surface.inputs.length >= 3) {
    score += 5;
    reasons.push(`inputs=${surface.inputs.length}`);
  }
  if (checkClass === 'update-integrity' && surface.kind === 'update-channel') {
    score += 10;
    reasons.push('release-channel');
  }
  if (checkClass === 'mcp-agent-surface' && surface.kind === 'ai-mcp-tool') {
    score += 8;
    reasons.push('agent-tool-boundary');
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(score)));
  const priority = priorityFromRiskScore(riskScore);
  const rationale = `${def.title} (${reasons.join(', ')})`;
  return { riskScore, priority, rationale };
}

export function sortChecksDeterministically(checks: readonly CheckRecord[]): CheckRecord[] {
  return [...checks].sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    if (a.surfaceId !== b.surfaceId) return a.surfaceId.localeCompare(b.surfaceId);
    return a.checkClass.localeCompare(b.checkClass);
  });
}

export interface ReviewPlanSummary {
  readonly checks: CheckRecord[];
  readonly added: number;
  readonly preserved: number;
  readonly removed: number;
}

/**
 * Deterministically derives or refreshes the review plan across all surfaces in
 * the engagement. Re-planning is idempotent and preserves all existing recorded
 * check statuses, notes, verified principals, evidence IDs, and finding links.
 */
export function deriveReviewPlan(
  engagement: DogfoodEngagement,
  now: string = new Date().toISOString()
): ReviewPlanSummary {
  const existingById = new Map(engagement.checks.map((c) => [c.id, c]));
  const nextIds = new Set<string>();
  const nextChecks: CheckRecord[] = [];
  let added = 0;
  let preserved = 0;

  for (const surface of engagement.surfaces) {
    const requiredClasses = deriveRequiredCheckClasses(surface);
    for (const checkClass of requiredClasses) {
      const id = checkRecordId(surface.id, checkClass);
      nextIds.add(id);
      const { riskScore, priority, rationale } = computeCheckRiskScore(surface, checkClass);
      const existing = existingById.get(id);
      if (existing !== undefined) {
        preserved += 1;
        nextChecks.push({
          ...existing,
          riskScore,
          priority,
          rationale,
        });
      } else {
        added += 1;
        nextChecks.push({
          id,
          surfaceId: surface.id,
          checkClass,
          riskScore,
          priority,
          rationale,
          status: 'open',
          verifiedPrincipals: [],
          evidenceIds: [],
          findingIds: [],
          writeAction: false,
          updatedAt: now,
        });
      }
    }
  }

  // Preserve any manually closed/finding checks whose surface still exists even if derived list narrowed.
  const surfaceIds = new Set(engagement.surfaces.map((s) => s.id));
  let removed = 0;
  for (const old of engagement.checks) {
    if (nextIds.has(old.id)) continue;
    if (surfaceIds.has(old.surfaceId) && old.status !== 'open') {
      nextChecks.push(old);
      preserved += 1;
    } else {
      removed += 1;
    }
  }

  const sorted = sortChecksDeterministically(nextChecks);
  engagement.checks = sorted;
  engagement.updatedAt = now;
  return { checks: sorted, added, preserved, removed };
}

export interface NextCheckFilter {
  readonly priority?: Priority;
  readonly checkClass?: CheckClassId;
  readonly surfaceKind?: SurfaceKind;
  readonly surfaceId?: string;
}

export interface NextCheckSelection {
  readonly check: CheckRecord;
  readonly surface: SurfaceEntry;
  readonly definition: CheckClassDefinition;
  readonly remainingOpen: number;
  readonly recommendedProbeTemplates: readonly ProbeTemplateId[];
}

/**
 * Returns the single highest-risk open check matching optional filters along
 * with its surface metadata and check-class pass criteria, or null if none remain.
 */
export function nextCheck(
  engagement: DogfoodEngagement,
  filters: NextCheckFilter = {}
): NextCheckSelection | null {
  const surfaceById = new Map(engagement.surfaces.map((s) => [s.id, s]));
  const openChecks = sortChecksDeterministically(
    engagement.checks.filter((check) => {
      if (check.status !== 'open') return false;
      if (filters.priority !== undefined && check.priority !== filters.priority) return false;
      if (filters.checkClass !== undefined && check.checkClass !== filters.checkClass) return false;
      if (filters.surfaceId !== undefined && check.surfaceId !== filters.surfaceId) return false;
      const surface = surfaceById.get(check.surfaceId);
      if (surface === undefined) return false;
      if (filters.surfaceKind !== undefined && surface.kind !== filters.surfaceKind) return false;
      return true;
    })
  );

  const selected = openChecks[0];
  if (selected === undefined) return null;
  const surface = surfaceById.get(selected.surfaceId);
  if (surface === undefined) return null;

  return {
    check: selected,
    surface,
    definition: CHECK_CLASSES[selected.checkClass],
    remainingOpen: openChecks.length,
    recommendedProbeTemplates: deriveSurfaceProbeTemplates(surface),
  };
}
