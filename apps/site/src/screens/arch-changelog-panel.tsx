// Living Architecture Security Changelog panel for /threat-model.
// Displays the latest static security architecture inventory (HTTP routes and auth guards,
// SQL tables and RLS coverage, outbound domains, MCP tools, and sensitive env var names)
// alongside commit-to-commit and latest-vs-baseline security surface deltas.

import { ArrowClockwise, GitDiff, ShieldWarning } from '@phosphor-icons/react';
import {
  type ArchRiskDelta,
  type UntrustedArchDiff,
  archSnapshotSummarySchema,
  untrustedArchDiffSchema,
  untrustedArchEnvSecretSchema,
  untrustedArchMcpToolSchema,
  untrustedArchOutboundDomainSchema,
  untrustedArchRouteSchema,
  untrustedArchTableRlsSchema,
} from '@panoptes/core/arch-diff';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { KpiStrip, StatusPill, type Tone } from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';

export const ARCH_CAPABILITIES = {
  snapshotLatest: 'architecture.snapshot_latest',
  changelog: 'architecture.changelog',
} as const;

export const untrustedArchSnapshotClientSchema = z.object({
  id: z.guid(),
  repo: z.string(),
  branch: z.string(),
  commit: z.string(),
  snapshot_hash: z.string(),
  routes: z.array(untrustedArchRouteSchema),
  tables_rls: z.array(untrustedArchTableRlsSchema),
  outbound_domains: z.array(untrustedArchOutboundDomainSchema),
  mcp_tools: z.array(untrustedArchMcpToolSchema),
  env_secrets: z.array(untrustedArchEnvSecretSchema),
  summary: archSnapshotSummarySchema,
  captured_at: z.string(),
});
export type UntrustedArchSnapshotClient = z.output<typeof untrustedArchSnapshotClientSchema>;

export const archSnapshotLatestClientSchema = z.object({
  repo: z.string(),
  branch: z.string().nullable(),
  snapshot: untrustedArchSnapshotClientSchema.nullable(),
});
export type ArchSnapshotLatestClient = z.output<typeof archSnapshotLatestClientSchema>;

export const archChangelogEntryClientSchema = z.object({
  id: z.guid(),
  commit: z.string(),
  previous_commit: z.string().nullable(),
  captured_at: z.string(),
  snapshot_hash: z.string(),
  summary: archSnapshotSummarySchema,
  diff: untrustedArchDiffSchema.nullable(),
});
export type ArchChangelogEntryClient = z.output<typeof archChangelogEntryClientSchema>;

export const archChangelogClientSchema = z.object({
  repo: z.string(),
  branch: z.string().nullable(),
  branches: z.array(z.string()),
  snapshot_count: z.int().min(0),
  latest_snapshot: untrustedArchSnapshotClientSchema.nullable(),
  latest_diff: untrustedArchDiffSchema.nullable(),
  baseline_diff: untrustedArchDiffSchema.nullable(),
  history: z.array(archChangelogEntryClientSchema),
});
export type ArchChangelogClient = z.output<typeof archChangelogClientSchema>;

export interface WatchedRepoChoice {
  name: string;
  branches: readonly string[];
}

export interface ArchSurfaceWarning {
  id: string;
  tone: 'stop' | 'warn';
  label: string;
  detail: string;
}

export function riskDeltaTone(delta: ArchRiskDelta): Tone {
  if (delta === 'elevated') return 'stop';
  if (delta === 'reduced') return 'go';
  return 'neutral';
}

export function riskDeltaLabel(delta: ArchRiskDelta): string {
  if (delta === 'elevated') return 'Elevated';
  if (delta === 'reduced') return 'Reduced';
  return 'Neutral';
}

export function shortCommit(sha: string): string {
  return sha.slice(0, 7);
}

/** Extracts high-priority surface warnings from a snapshot diff for operator callouts. */
export function collectArchWarnings(diff: UntrustedArchDiff | null): ArchSurfaceWarning[] {
  if (!diff) return [];
  const warnings: ArchSurfaceWarning[] = [];
  if (diff.unauthenticated_routes_added.length > 0) {
    warnings.push({
      id: 'unauth-routes',
      tone: 'stop',
      label: `${diff.unauthenticated_routes_added.length} unauthenticated ${diff.unauthenticated_routes_added.length === 1 ? 'route' : 'routes'} added`,
      detail:
        'Verify whether each new endpoint requires authentication or an explicit public contract.',
    });
  }
  if (diff.routes_auth_downgraded.length > 0) {
    warnings.push({
      id: 'routes-auth-downgraded',
      tone: 'stop',
      label: `Auth guard removed on ${diff.routes_auth_downgraded.length} existing ${diff.routes_auth_downgraded.length === 1 ? 'route' : 'routes'}`,
      detail: 'Confirm that removing route authentication middleware was intentional.',
    });
  }
  if (diff.tables_added_without_rls.length > 0) {
    warnings.push({
      id: 'tables-without-rls',
      tone: 'stop',
      label: `${diff.tables_added_without_rls.length} SQL ${diff.tables_added_without_rls.length === 1 ? 'table' : 'tables'} added without RLS`,
      detail: 'Enable Row Level Security and define explicit access policies before shipping.',
    });
  }
  if (diff.rls_disabled_on_existing_tables.length > 0) {
    warnings.push({
      id: 'rls-disabled',
      tone: 'stop',
      label: `RLS disabled on ${diff.rls_disabled_on_existing_tables.length} existing SQL ${diff.rls_disabled_on_existing_tables.length === 1 ? 'table' : 'tables'}`,
      detail: 'Disabling Row Level Security widens direct table access across roles.',
    });
  }
  if (diff.write_mcp_tools_added.length > 0 || diff.mcp_tools_escalated_to_write.length > 0) {
    const count = diff.write_mcp_tools_added.length + diff.mcp_tools_escalated_to_write.length;
    warnings.push({
      id: 'write-mcp-tools',
      tone: 'warn',
      label: `${count} write-capable MCP ${count === 1 ? 'tool' : 'tools'} introduced`,
      detail: 'Confirm human approval gates and strict schema validation for mutating MCP tools.',
    });
  }
  if (diff.outbound_domains_added.length > 0) {
    warnings.push({
      id: 'outbound-domains',
      tone: 'warn',
      label: `${diff.outbound_domains_added.length} new outbound ${diff.outbound_domains_added.length === 1 ? 'domain' : 'domains'} referenced`,
      detail: 'Review egress allowlists, SSRF boundaries, and third-party data transfer scope.',
    });
  }
  if (diff.env_secrets_added.length > 0) {
    warnings.push({
      id: 'env-secrets',
      tone: 'warn',
      label: `${diff.env_secrets_added.length} new sensitive env ${diff.env_secrets_added.length === 1 ? 'variable' : 'variables'} referenced`,
      detail:
        'Only variable names are recorded; verify secret rotation and least-privilege scoping.',
    });
  }
  return warnings;
}

function ArchDiffDetailCard({
  title,
  subtitle,
  diff,
}: {
  title: string;
  subtitle: string;
  diff: UntrustedArchDiff;
}): ReactNode {
  const hasAnyDelta =
    diff.added_routes.length > 0 ||
    diff.removed_routes.length > 0 ||
    diff.routes_auth_downgraded.length > 0 ||
    diff.routes_auth_added.length > 0 ||
    diff.tables_added.length > 0 ||
    diff.tables_removed.length > 0 ||
    diff.rls_disabled_on_existing_tables.length > 0 ||
    diff.rls_enabled_on_existing_tables.length > 0 ||
    diff.outbound_domains_added.length > 0 ||
    diff.outbound_domains_removed.length > 0 ||
    diff.mcp_tools_added.length > 0 ||
    diff.mcp_tools_removed.length > 0 ||
    diff.mcp_tools_escalated_to_write.length > 0 ||
    diff.env_secrets_added.length > 0 ||
    diff.env_secrets_removed.length > 0;

  return (
    <article className="v2-card ph-no-capture">
      <div className="v2-card-head">
        <div>
          <h3 className="v2-card-title">{title}</h3>
          <p className="v2-card-meta">{subtitle}</p>
        </div>
        <StatusPill tone={riskDeltaTone(diff.risk_delta)} dot>
          {riskDeltaLabel(diff.risk_delta)}
        </StatusPill>
      </div>
      <p className="v2-card-body">{diff.headline}</p>

      {!hasAnyDelta ? null : (
        <div className="flex flex-col gap-2 text-xs">
          {diff.unauthenticated_routes_added.length > 0 ? (
            <div>
              <p className="tag-type text-danger">
                Unauthenticated routes added ({diff.unauthenticated_routes_added.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.unauthenticated_routes_added.map((route, idx) => (
                  <li key={idx}>
                    {route.method} <Text value={route.path} /> (
                    <Text value={route.file} />:{route.line})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.routes_auth_downgraded.length > 0 ? (
            <div>
              <p className="tag-type text-danger">
                Auth guard removed on existing routes ({diff.routes_auth_downgraded.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.routes_auth_downgraded.map((route, idx) => (
                  <li key={idx}>
                    {route.method} <Text value={route.path} /> (
                    <Text value={route.file} />:{route.line})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.tables_added_without_rls.length > 0 ? (
            <div>
              <p className="tag-type text-danger">
                SQL tables added without RLS ({diff.tables_added_without_rls.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.tables_added_without_rls.map((table, idx) => (
                  <li key={idx}>
                    <Text value={table.table_name} /> (<Text value={table.file} />)
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.rls_disabled_on_existing_tables.length > 0 ? (
            <div>
              <p className="tag-type text-danger">
                RLS disabled on existing SQL tables ({diff.rls_disabled_on_existing_tables.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.rls_disabled_on_existing_tables.map((table, idx) => (
                  <li key={idx}>
                    <Text value={table.table_name} /> (<Text value={table.file} />)
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.outbound_domains_added.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                Outbound domains added ({diff.outbound_domains_added.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.outbound_domains_added.map((domain, idx) => (
                  <li key={idx}>
                    <Text value={domain.domain} /> (<Text value={domain.file} />:{domain.line})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.write_mcp_tools_added.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                Write-capable MCP tools added ({diff.write_mcp_tools_added.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.write_mcp_tools_added.map((tool, idx) => (
                  <li key={idx}>
                    <Text value={tool.name} /> (<Text value={tool.file} />:{tool.line})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.env_secrets_added.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                Sensitive env var names added ({diff.env_secrets_added.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.env_secrets_added.map((envVar, idx) => (
                  <li key={idx}>
                    <Text value={envVar.name} /> (<Text value={envVar.file} />:{envVar.line})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.rls_enabled_on_existing_tables.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                RLS enabled on existing SQL tables ({diff.rls_enabled_on_existing_tables.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.rls_enabled_on_existing_tables.map((table, idx) => (
                  <li key={idx}>
                    <Text value={table.table_name} /> (policies: {table.policy_count})
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.routes_auth_added.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                Auth guard added on existing routes ({diff.routes_auth_added.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-ink">
                {diff.routes_auth_added.map((route, idx) => (
                  <li key={idx}>
                    {route.method} <Text value={route.path} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.removed_routes.length > 0 ? (
            <div>
              <p className="tag-type text-muted">Routes removed ({diff.removed_routes.length})</p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-muted">
                {diff.removed_routes.map((route, idx) => (
                  <li key={idx}>
                    {route.method} <Text value={route.path} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.outbound_domains_removed.length > 0 ? (
            <div>
              <p className="tag-type text-muted">
                Outbound domains removed ({diff.outbound_domains_removed.length})
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-muted">
                {diff.outbound_domains_removed.map((domain, idx) => (
                  <li key={idx}>
                    <Text value={domain.domain} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      )}
    </article>
  );
}

type ArchSubTab = 'changelog' | 'inventory';

/**
 * Pure presentation component rendering a loaded architecture changelog and current surface
 * inventory, exported separately so SSR tests can verify populated, warning, and empty states.
 */
export function ArchChangelogView({
  changelog,
  subTab,
  onSubTabChange,
}: {
  changelog: ArchChangelogClient;
  subTab: ArchSubTab;
  onSubTabChange: (tab: ArchSubTab) => void;
}): ReactNode {
  const latest = changelog.latest_snapshot;
  const warnings = collectArchWarnings(changelog.latest_diff);

  if (!latest) {
    return (
      <div className="v2-callout" data-tone="neutral" role="status">
        <span>
          No architecture snapshots captured yet for <strong>{changelog.repo}</strong>
          {changelog.branch ? ` (${changelog.branch})` : ''}. Panoptes captures a deterministic
          security architecture snapshot automatically during whole-tree branch code scans.
        </span>
        <StatusPill tone="neutral">Not run</StatusPill>
      </div>
    );
  }

  const s = latest.summary;

  return (
    <div className="flex flex-col gap-4 ph-no-capture">
      <KpiStrip
        label="Latest architecture security inventory"
        items={[
          {
            term: 'HTTP routes',
            value:
              s.routes_unauthenticated > 0
                ? `${s.routes_total} (${s.routes_unauthenticated} unauth)`
                : s.routes_total,
            tone: s.routes_unauthenticated > 0 ? 'warn' : s.routes_total > 0 ? 'go' : 'neutral',
          },
          {
            term: 'SQL tables & RLS',
            value:
              s.tables_total > 0 ? `${s.tables_rls_enabled} / ${s.tables_total} RLS` : '0 tables',
            tone: s.tables_without_rls > 0 ? 'stop' : s.tables_total > 0 ? 'go' : 'neutral',
          },
          {
            term: 'Outbound domains',
            value: s.outbound_domains_total,
            tone: 'neutral',
          },
          {
            term: 'MCP tools',
            value:
              s.mcp_tools_write_capable > 0
                ? `${s.mcp_tools_total} (${s.mcp_tools_write_capable} write)`
                : s.mcp_tools_total,
            tone: s.mcp_tools_write_capable > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Secret env names',
            value: s.env_secrets_total,
            tone: 'neutral',
          },
          {
            term: 'Latest delta',
            value: changelog.latest_diff
              ? riskDeltaLabel(changelog.latest_diff.risk_delta)
              : 'Baseline',
            tone: changelog.latest_diff
              ? riskDeltaTone(changelog.latest_diff.risk_delta)
              : 'neutral',
          },
        ]}
      />

      {warnings.length > 0 ? (
        <div className="flex flex-col gap-2" role="region" aria-label="Architecture risk warnings">
          {warnings.map((warning) => (
            <div key={warning.id} className="v2-callout" data-tone={warning.tone}>
              <div className="flex items-start gap-2">
                <ShieldWarning size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
                <div>
                  <strong className="text-ink">{warning.label}.</strong> {warning.detail}
                </div>
              </div>
              <StatusPill tone={warning.tone} dot>
                {warning.tone === 'stop' ? 'High attention' : 'Review'}
              </StatusPill>
            </div>
          ))}
        </div>
      ) : null}

      <div className="parity-segments" role="group" aria-label="Architecture changelog views">
        <button
          type="button"
          aria-pressed={subTab === 'changelog'}
          onClick={() => onSubTabChange('changelog')}
        >
          Commit changelog ({changelog.snapshot_count})
        </button>
        <button
          type="button"
          aria-pressed={subTab === 'inventory'}
          onClick={() => onSubTabChange('inventory')}
        >
          Current inventory ({shortCommit(latest.commit)})
        </button>
      </div>

      {subTab === 'changelog' ? (
        <div className="flex flex-col gap-3">
          {changelog.baseline_diff && changelog.history.length > 2 ? (
            <ArchDiffDetailCard
              title="Cumulative change (oldest in window to latest)"
              subtitle={`${shortCommit(changelog.history[changelog.history.length - 1]!.commit)} -> ${shortCommit(latest.commit)} on ${latest.branch}`}
              diff={changelog.baseline_diff}
            />
          ) : null}

          {changelog.history.map((entry) =>
            entry.diff ? (
              <ArchDiffDetailCard
                key={entry.id}
                title={`Commit ${shortCommit(entry.commit)} vs ${entry.previous_commit ? shortCommit(entry.previous_commit) : 'baseline'}`}
                subtitle={`Captured ${formatTime(entry.captured_at)} | hash ${shortCommit(entry.snapshot_hash)}`}
                diff={entry.diff}
              />
            ) : (
              <article key={entry.id} className="v2-card">
                <div className="v2-card-head">
                  <div>
                    <h3 className="v2-card-title">Baseline commit {shortCommit(entry.commit)}</h3>
                    <p className="v2-card-meta">
                      Captured {formatTime(entry.captured_at)} | hash{' '}
                      {shortCommit(entry.snapshot_hash)}
                    </p>
                  </div>
                  <StatusPill tone="neutral">Baseline</StatusPill>
                </div>
                <p className="v2-card-body">
                  {entry.summary.routes_total} routes ({entry.summary.routes_unauthenticated}{' '}
                  unauthenticated), {entry.summary.tables_total} SQL tables (
                  {entry.summary.tables_without_rls} without RLS),{' '}
                  {entry.summary.outbound_domains_total} outbound domains,{' '}
                  {entry.summary.mcp_tools_total} MCP tools, {entry.summary.env_secrets_total}{' '}
                  sensitive env names.
                </p>
              </article>
            )
          )}
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="text-xs text-muted">
            Snapshot commit <span className="font-mono text-ink">{shortCommit(latest.commit)}</span>{' '}
            on branch <span className="font-mono text-ink">{latest.branch}</span> captured{' '}
            {formatTime(latest.captured_at)}. Sensitive environment entries record variable names
            only, never values.
          </div>

          <section aria-label="HTTP routes inventory">
            <h3 className="mb-2 text-sm font-semibold text-ink">
              HTTP Routes ({latest.routes.length})
            </h3>
            <TableFrame label="HTTP routes and auth guards">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Method
                  </th>
                  <th scope="col" className={TH}>
                    Path
                  </th>
                  <th scope="col" className={TH}>
                    Auth status
                  </th>
                  <th scope="col" className={TH}>
                    Location
                  </th>
                </tr>
              </thead>
              <tbody>
                <TableState
                  columns={4}
                  loading={false}
                  error={null}
                  empty={latest.routes.length === 0}
                  emptyText="No HTTP route handlers detected in this snapshot."
                />
                {latest.routes.map((route, idx) => (
                  <tr key={idx}>
                    <DataCell label="Method" className={TD + ' font-mono text-xs'}>
                      {route.method}
                    </DataCell>
                    <DataCell label="Path" className={TD + ' font-mono text-xs text-ink'}>
                      <Text value={route.path} />
                    </DataCell>
                    <DataCell label="Auth status" className={TD}>
                      <StatusPill tone={route.auth_guarded ? 'go' : 'stop'} dot>
                        {route.auth_guarded ? 'Auth guarded' : 'Unauthenticated'}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Location" className={TD + ' font-mono text-xs text-muted'}>
                      <Text value={route.file} />:{route.line}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <section aria-label="SQL tables and RLS coverage">
            <h3 className="mb-2 text-sm font-semibold text-ink">
              SQL Tables &amp; RLS Coverage ({latest.tables_rls.length})
            </h3>
            <TableFrame label="SQL tables and Row Level Security coverage">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Table
                  </th>
                  <th scope="col" className={TH}>
                    RLS status
                  </th>
                  <th scope="col" className={TH}>
                    Policies
                  </th>
                  <th scope="col" className={TH}>
                    Migration file
                  </th>
                </tr>
              </thead>
              <tbody>
                <TableState
                  columns={4}
                  loading={false}
                  error={null}
                  empty={latest.tables_rls.length === 0}
                  emptyText="No SQL tables detected across migration files in this snapshot."
                />
                {latest.tables_rls.map((table, idx) => (
                  <tr key={idx}>
                    <DataCell label="Table" className={TD + ' font-mono text-xs text-ink'}>
                      <Text value={table.table_name} />
                    </DataCell>
                    <DataCell label="RLS status" className={TD}>
                      <StatusPill tone={table.rls_enabled ? 'go' : 'stop'} dot>
                        {table.rls_enabled ? 'RLS enabled' : 'Missing RLS'}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Policies" className={TD + ' font-mono text-xs'}>
                      {table.policy_count}
                    </DataCell>
                    <DataCell label="Migration" className={TD + ' font-mono text-xs text-muted'}>
                      <Text value={table.file} />
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <div className="v2-card-grid">
            <section className="v2-card" aria-label="Outbound production domains">
              <div className="v2-card-head">
                <h3 className="v2-card-title">
                  Outbound Domains ({latest.outbound_domains.length})
                </h3>
              </div>
              {latest.outbound_domains.length === 0 ? (
                <p className="v2-card-body">No external production domains referenced.</p>
              ) : (
                <ul className="space-y-1 font-mono text-xs text-ink">
                  {latest.outbound_domains.map((entry, idx) => (
                    <li key={idx}>
                      <Text value={entry.domain} />{' '}
                      <span className="text-muted">
                        (<Text value={entry.file} />:{entry.line})
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="v2-card" aria-label="MCP tool surfaces">
              <div className="v2-card-head">
                <h3 className="v2-card-title">MCP Tools ({latest.mcp_tools.length})</h3>
              </div>
              {latest.mcp_tools.length === 0 ? (
                <p className="v2-card-body">No MCP tool registrations detected.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {latest.mcp_tools.map((tool, idx) => (
                    <li key={idx} className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-ink">
                        <Text value={tool.name} />{' '}
                        <span className="text-muted">
                          (<Text value={tool.file} />:{tool.line})
                        </span>
                      </span>
                      <StatusPill tone={tool.write_capable ? 'warn' : 'neutral'}>
                        {tool.write_capable ? 'Write capable' : 'Read only'}
                      </StatusPill>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="v2-card" aria-label="Sensitive environment variable names">
              <div className="v2-card-head">
                <h3 className="v2-card-title">Secret Env Surfaces ({latest.env_secrets.length})</h3>
              </div>
              {latest.env_secrets.length === 0 ? (
                <p className="v2-card-body">No sensitive environment variable names detected.</p>
              ) : (
                <ul className="space-y-1 font-mono text-xs text-ink">
                  {latest.env_secrets.map((envVar, idx) => (
                    <li key={idx}>
                      <Text value={envVar.name} />{' '}
                      <span className="text-muted">
                        (<Text value={envVar.file} />:{envVar.line})
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}

export function ArchChangelogPanel({ repos }: { repos: readonly WatchedRepoChoice[] }): ReactNode {
  const { api, account, analytics } = useApp();
  const [selectedRepo, setSelectedRepo] = useState('');
  const [selectedBranch, setSelectedBranch] = useState('');
  const [subTab, setSubTab] = useState<ArchSubTab>('changelog');
  const repoSelectId = useId();
  const branchSelectId = useId();

  const activeRepo = repos.some((r) => r.name === selectedRepo)
    ? selectedRepo
    : (repos[0]?.name ?? '');
  const activeRepoEntry = repos.find((r) => r.name === activeRepo);

  const changelogLoad = useLoad(
    () =>
      api.call(
        ARCH_CAPABILITIES.changelog,
        {
          repo: activeRepo,
          ...(selectedBranch ? { branch: selectedBranch } : {}),
          limit: 10,
        },
        archChangelogClientSchema
      ),
    `${account.id}:${activeRepo}:${selectedBranch}`,
    { enabled: activeRepo !== '' }
  );

  const notWired = isCapabilityNotWired(changelogLoad.error);
  const branchOptions = Array.from(
    new Set([...(activeRepoEntry?.branches ?? []), ...(changelogLoad.data?.branches ?? [])])
  ).sort();

  return (
    <section className="parity-panel" aria-label="Living Architecture Security Changelog">
      <div className="parity-panel-head">
        <div>
          <h2 className="inline-flex items-center gap-2">
            <GitDiff size={16} aria-hidden="true" />
            Living Architecture Security Changelog
          </h2>
          <p className="text-xs text-muted">
            Tracks commit-to-commit shifts across HTTP route auth coverage, SQL table RLS policies,
            outbound production domains, MCP tools, and sensitive environment variable names.
          </p>
        </div>
        <Button
          onClick={changelogLoad.reload}
          disabled={activeRepo === ''}
          busy={changelogLoad.loading}
        >
          <ArrowClockwise size={15} aria-hidden="true" />
          Refresh changelog
        </Button>
      </div>

      {repos.length === 0 ? (
        <p role="status" className="text-sm text-muted">
          No watched repositories configured yet. Add a repository under Repositories &amp; scans to
          capture per-commit security architecture snapshots.
        </p>
      ) : (
        <>
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Repository" htmlFor={repoSelectId}>
                <select
                  id={repoSelectId}
                  className={INPUT}
                  value={activeRepo}
                  onChange={(e) => {
                    setSelectedRepo(e.target.value);
                    setSelectedBranch('');
                  }}
                >
                  {repos.map((repo) => (
                    <option key={repo.name} value={repo.name}>
                      {repo.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Branch" htmlFor={branchSelectId}>
                <select
                  id={branchSelectId}
                  className={INPUT}
                  value={selectedBranch}
                  onChange={(e) => setSelectedBranch(e.target.value)}
                >
                  <option value="">Latest captured branch</option>
                  {branchOptions.map((branch) => (
                    <option key={branch} value={branch}>
                      {branch}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </div>

          {notWired ? (
            <div className="v2-callout" data-tone="warn" role="status">
              <span>
                Architecture changelog capabilities are not enabled on this API instance yet.
              </span>
              <StatusPill tone="neutral">Not run</StatusPill>
            </div>
          ) : changelogLoad.loading && !changelogLoad.data ? (
            <p role="status" className="text-sm text-muted">
              Loading architecture security changelog...
            </p>
          ) : changelogLoad.error ? (
            <div className="flex flex-wrap items-center gap-2">
              <ErrorNotice
                code={changelogLoad.error}
                surface="page"
                capability={ARCH_CAPABILITIES.changelog}
                analytics={analytics}
              />
              <Button onClick={changelogLoad.reload}>Retry</Button>
            </div>
          ) : changelogLoad.data ? (
            <ArchChangelogView
              changelog={changelogLoad.data}
              subTab={subTab}
              onSubTabChange={setSubTab}
            />
          ) : null}
        </>
      )}
    </section>
  );
}
