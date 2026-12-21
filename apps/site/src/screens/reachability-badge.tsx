// Reusable static package reachability badge, detail card, and pure display helpers
// for Findings list rows and Finding Detail views.

import {
  type FindingReachability,
  type FindingReachabilityImportSite,
  type ReachabilityConfidence,
  type ReachabilityEcosystem,
  extractFindingReachability,
} from '@panoptes/core/reachability';
import { type ReactNode, useId } from 'react';
import { StatusPill, type Tone } from './parity-ui.js';
import { bar, card, column, hint } from './workflow-ui.js';

export interface ReachabilityPillDisplay {
  readonly label: string;
  readonly tone: Tone;
  readonly title: string;
  readonly dot: boolean;
}

/** Resolves reachability metadata from either an explicit capability field or raw/untrusted evidence. */
export function resolveFindingReachability(
  reachability: FindingReachability | null | undefined,
  evidence?: unknown
): FindingReachability | null {
  if (reachability !== null && reachability !== undefined) return reachability;
  if (evidence === undefined || evidence === null) return null;
  return extractFindingReachability(evidence);
}

/** Maps static reachability status to a concise, brand-compliant pill label and tone. */
export function reachabilityPillDisplay(
  reachability: FindingReachability | null | undefined
): ReachabilityPillDisplay | null {
  if (reachability === null || reachability === undefined) return null;
  switch (reachability.status) {
    case 'direct_prod_imported':
      return {
        label: 'Prod imported',
        tone: 'stop',
        title: reachability.rationale,
        dot: true,
      };
    case 'dev_or_test_only':
      return {
        label: 'Test/dev only',
        tone: 'neutral',
        title: reachability.rationale,
        dot: false,
      };
    case 'not_imported_in_source':
      return {
        label: 'Unused direct dep',
        tone: 'warn',
        title: reachability.rationale,
        dot: false,
      };
    case 'transitive_or_unknown':
      return {
        label: 'Transitive',
        tone: 'neutral',
        title: reachability.rationale,
        dot: false,
      };
  }
}

export function reachabilityConfidenceLabel(confidence: ReachabilityConfidence): string {
  switch (confidence) {
    case 'high':
      return 'High confidence';
    case 'medium':
      return 'Medium confidence';
    case 'low':
      return 'Low confidence';
  }
}

export function reachabilityEcosystemLabel(ecosystem: ReachabilityEcosystem): string {
  switch (ecosystem) {
    case 'npm':
      return 'npm';
    case 'pypi':
      return 'PyPI';
    case 'go':
      return 'Go';
    case 'cargo':
      return 'Cargo';
    case 'unknown':
      return 'Unknown';
  }
}

export function reachabilityDependencySummary(reachability: FindingReachability): string {
  if (reachability.direct_dependency === true && reachability.dev_dependency === true) {
    return 'Direct and dev dependency';
  }
  if (reachability.direct_dependency === true) {
    return 'Direct dependency';
  }
  if (reachability.dev_dependency === true && reachability.direct_dependency === false) {
    return 'Dev dependency only';
  }
  if (reachability.direct_dependency === false && reachability.dev_dependency === false) {
    return 'Transitive (not declared directly)';
  }
  return 'Manifest declaration unavailable';
}

export function formatImportSiteCitation(site: FindingReachabilityImportSite): string {
  return `${site.path}:${String(site.line)}`;
}

/** Compact inline badge rendered in Findings list rows and Finding Detail header. */
export function ReachabilityBadge({
  reachability,
}: {
  reachability: FindingReachability | null | undefined;
}): ReactNode {
  const pill = reachabilityPillDisplay(reachability);
  if (pill === null) return null;
  return (
    <span title={pill.title}>
      <StatusPill tone={pill.tone} dot={pill.dot}>
        {pill.label}
      </StatusPill>
    </span>
  );
}

/** Detailed static package reachability card rendered on Finding Detail. */
export function ReachabilityCard({
  reachability,
}: {
  reachability: FindingReachability;
}): ReactNode {
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-reachability ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <h2 id={headingId} className="font-semibold">
            Package reachability
          </h2>
          <ReachabilityBadge reachability={reachability} />
          <StatusPill tone="neutral">
            {reachabilityConfidenceLabel(reachability.confidence)}
          </StatusPill>
        </div>
      </div>

      <p className="max-w-prose">{reachability.rationale}</p>

      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-3">
        <div>
          <dt className="text-xs text-muted">Package</dt>
          <dd className="mt-0.5 [overflow-wrap:anywhere]">
            <code>{reachability.package_name}</code>{' '}
            <span className="text-xs text-muted">
              ({reachabilityEcosystemLabel(reachability.ecosystem)})
            </span>
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Manifest scope</dt>
          <dd className="mt-0.5">{reachabilityDependencySummary(reachability)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Static imports</dt>
          <dd className="mt-0.5">
            {reachability.prod_import_count} prod, {reachability.test_import_count} test/fixture
          </dd>
        </div>
      </dl>

      {reachability.import_sites.length > 0 ? (
        <div className={column + ' border-t border-line pt-3'}>
          <h3 className="font-medium">
            Import sites ({reachability.import_sites.length}
            {reachability.prod_import_count + reachability.test_import_count >
            reachability.import_sites.length
              ? ` of ${String(reachability.prod_import_count + reachability.test_import_count)} shown`
              : ''}
            )
          </h3>
          <ul className="space-y-1.5">
            {reachability.import_sites.map((site) => {
              const citation = formatImportSiteCitation(site);
              return (
                <li
                  key={`${citation}:${site.scope}`}
                  className={bar + ' justify-between rounded bg-sunken px-2.5 py-1.5'}
                >
                  <code className="font-mono text-xs [overflow-wrap:anywhere]">{citation}</code>
                  <StatusPill tone={site.scope === 'prod' ? 'stop' : 'neutral'}>
                    {site.scope === 'prod' ? 'Prod' : 'Test/fixture'}
                  </StatusPill>
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      <p className={hint}>
        Deterministic static import analysis only. Findings remain open for human triage regardless
        of reachability status.
      </p>
    </section>
  );
}
