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

export interface SymbolReachabilityDisplay {
  readonly label: string;
  readonly tone: Tone;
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

/** Maps function-level symbol reachability to a calm, honest status pill (never `go` on an open CVE). */
export function symbolReachabilityDisplay(
  reachability: FindingReachability | null | undefined
): SymbolReachabilityDisplay | null {
  if (reachability === null || reachability === undefined) return null;
  switch (reachability.symbol_reachability) {
    case 'symbol_invoked_in_prod':
      return {
        label: 'Vulnerable symbol invoked',
        tone: 'stop',
        dot: true,
      };
    case 'package_imported_symbol_unused':
      return {
        label: 'Symbol not matched statically',
        tone: 'warn',
        dot: false,
      };
    case 'symbol_unknown':
    case undefined:
      return null;
  }
}

/** Formats a lockfile transitive dependency chain as a plain ASCII breadcrumb (`a -> b -> c`). */
export function formatTransitiveChain(chain: readonly string[] | null | undefined): string | null {
  if (chain === null || chain === undefined || chain.length === 0) return null;
  return chain.join(' -> ');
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
  const symbolPill = symbolReachabilityDisplay(reachability);
  const chainText = formatTransitiveChain(reachability.transitive_chain);
  const vulnerableSymbols = reachability.vulnerable_symbols ?? [];
  const invokedSymbols = reachability.invoked_symbols ?? [];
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
          {symbolPill ? (
            <StatusPill tone={symbolPill.tone} dot={symbolPill.dot}>
              {symbolPill.label}
            </StatusPill>
          ) : null}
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

      {symbolPill || vulnerableSymbols.length > 0 ? (
        <div className={column + ' border-t border-line pt-3'}>
          <div className={bar + ' justify-between'}>
            <h3 className="font-medium">Symbol reachability</h3>
            {symbolPill ? (
              <StatusPill tone={symbolPill.tone} dot={symbolPill.dot}>
                {symbolPill.label}
              </StatusPill>
            ) : (
              <StatusPill tone="neutral">Symbol unknown</StatusPill>
            )}
          </div>
          {vulnerableSymbols.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <span>Advisory symbols:</span>
              {vulnerableSymbols.map((sym) => (
                <code
                  key={sym}
                  className="rounded bg-sunken px-1.5 py-0.5 font-mono text-ink [overflow-wrap:anywhere]"
                >
                  {sym}()
                </code>
              ))}
            </div>
          ) : null}
          {invokedSymbols.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <span>Matched in prod source:</span>
              {invokedSymbols.map((sym) => (
                <code
                  key={sym}
                  className="rounded bg-sunken px-1.5 py-0.5 font-mono text-danger [overflow-wrap:anywhere]"
                >
                  {sym}()
                </code>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {chainText !== null && reachability.transitive_chain ? (
        <div className={column + ' border-t border-line pt-3'}>
          <div className={bar + ' justify-between'}>
            <h3 className="font-medium">Transitive dependency chain</h3>
            {reachability.via_direct_prod_import === true ? (
              <StatusPill tone="stop" dot>
                Root imported in prod
              </StatusPill>
            ) : reachability.via_direct_prod_import === false ? (
              <StatusPill tone="neutral">Root not imported in prod</StatusPill>
            ) : null}
          </div>
          <div className="path-chips" aria-label={`Transitive dependency chain: ${chainText}`}>
            {reachability.transitive_chain.map((node, index) => (
              <span
                key={`${node}:${String(index)}`}
                className="inline-flex min-w-0 items-center gap-1"
              >
                {index > 0 ? (
                  <span className="path-arrow" aria-hidden="true">
                    -&gt;
                  </span>
                ) : null}
                <span
                  className="path-chip"
                  data-kind={
                    index === 0
                      ? reachability.via_direct_prod_import === true
                        ? 'entry'
                        : 'package'
                      : index === reachability.transitive_chain!.length - 1
                        ? 'secret'
                        : 'package'
                  }
                >
                  <code className="path-chip-text">{node}</code>
                </span>
              </span>
            ))}
          </div>
        </div>
      ) : null}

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
        Deterministic static import, symbol, and lockfile analysis only. Findings remain open for
        human triage regardless of reachability status.
      </p>
    </section>
  );
}
