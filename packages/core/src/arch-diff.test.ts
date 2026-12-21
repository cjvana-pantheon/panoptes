import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  type ArchSnapshotData,
  EMPTY_ARCHITECTURE_SNAPSHOT,
  architectureSnapshotFromRow,
  canonicalArchitectureSnapshotJson,
  canonicalizeArchitectureSnapshot,
  diffArchitectureSnapshots,
  summarizeArchitectureSnapshot,
  wrapArchDiffUntrusted,
} from './arch-diff.js';

const BASE_SNAPSHOT: ArchSnapshotData = {
  routes: [
    {
      method: 'GET',
      path: '/api/orders',
      file: 'src/routes/orders.ts',
      line: 12,
      auth_guarded: true,
    },
    {
      method: 'POST',
      path: '/api/orders',
      file: 'src/routes/orders.ts',
      line: 28,
      auth_guarded: true,
    },
  ],
  tables_rls: [
    {
      table_name: 'orders',
      file: 'migrations/0001_init.sql',
      rls_enabled: true,
      policy_count: 2,
    },
    {
      table_name: 'legacy_logs',
      file: 'migrations/0001_init.sql',
      rls_enabled: false,
      policy_count: 0,
    },
  ],
  outbound_domains: [
    {
      domain: 'api.stripe.com',
      file: 'src/billing/stripe.ts',
      line: 10,
    },
  ],
  mcp_tools: [
    {
      name: 'orders_list',
      file: 'src/mcp/orders.ts',
      line: 15,
      write_capable: false,
    },
  ],
  env_secrets: [
    {
      name: 'DATABASE_URL',
      file: 'src/db.ts',
      line: 4,
    },
  ],
};

describe('Living Architecture Security Diff engine', () => {
  it('canonicalizes deterministically regardless of input order or line number shifts', () => {
    const reordered: ArchSnapshotData = {
      routes: [
        { ...BASE_SNAPSHOT.routes[1]!, line: 99 },
        { ...BASE_SNAPSHOT.routes[0]!, method: 'get', path: '/api/orders/', line: 50 },
      ],
      tables_rls: [...BASE_SNAPSHOT.tables_rls].reverse(),
      outbound_domains: [
        { ...BASE_SNAPSHOT.outbound_domains[0]!, domain: 'API.STRIPE.COM', line: 77 },
      ],
      mcp_tools: BASE_SNAPSHOT.mcp_tools,
      env_secrets: [{ ...BASE_SNAPSHOT.env_secrets[0]!, line: 88 }],
    };

    expect(canonicalArchitectureSnapshotJson(reordered)).toBe(
      canonicalArchitectureSnapshotJson(BASE_SNAPSHOT)
    );
    expect(diffArchitectureSnapshots(BASE_SNAPSHOT, reordered).risk_delta).toBe('neutral');
    expect(diffArchitectureSnapshots(BASE_SNAPSHOT, reordered).headline).toBe(
      'No security architecture surface changes.'
    );
  });

  it('fails closed when duplicate route registrations disagree on auth_guarded', () => {
    const canon = canonicalizeArchitectureSnapshot({
      ...EMPTY_ARCHITECTURE_SNAPSHOT,
      routes: [
        { method: 'GET', path: '/api/admin', file: 'a.ts', line: 10, auth_guarded: true },
        { method: 'GET', path: '/api/admin', file: 'b.ts', line: 20, auth_guarded: false },
      ],
    });
    expect(canon.routes).toHaveLength(1);
    expect(canon.routes[0]?.auth_guarded).toBe(false);
  });

  it('flags elevated surface when unauthenticated routes, no-RLS tables, RLS regressions, outbound domains, write MCP tools, or secret env vars are added', () => {
    const next: ArchSnapshotData = {
      routes: [
        ...BASE_SNAPSHOT.routes,
        {
          method: 'POST',
          path: '/api/webhooks/raw',
          file: 'src/routes/webhooks.ts',
          line: 14,
          auth_guarded: false,
        },
        {
          method: 'GET',
          path: '/api/export',
          file: 'src/routes/export.ts',
          line: 22,
          auth_guarded: false,
        },
      ],
      tables_rls: [
        {
          table_name: 'orders',
          file: 'migrations/0001_init.sql',
          rls_enabled: false,
          policy_count: 2,
        },
        BASE_SNAPSHOT.tables_rls[1]!,
        {
          table_name: 'billing_events',
          file: 'migrations/0002_billing.sql',
          rls_enabled: false,
          policy_count: 0,
        },
      ],
      outbound_domains: [
        ...BASE_SNAPSHOT.outbound_domains,
        {
          domain: 'hooks.partner.example',
          file: 'src/notify.ts',
          line: 18,
        },
      ],
      mcp_tools: [
        ...BASE_SNAPSHOT.mcp_tools,
        {
          name: 'deploy_release',
          file: 'src/mcp/deploy.ts',
          line: 40,
          write_capable: true,
        },
      ],
      env_secrets: [
        ...BASE_SNAPSHOT.env_secrets,
        {
          name: 'STRIPE_WEBHOOK_SECRET',
          file: 'src/routes/webhooks.ts',
          line: 6,
        },
      ],
    };

    const diff = diffArchitectureSnapshots(BASE_SNAPSHOT, next);
    expect(diff.risk_delta).toBe('elevated');
    expect(diff.added_routes).toHaveLength(2);
    expect(diff.unauthenticated_routes_added).toHaveLength(2);
    expect(diff.tables_added).toHaveLength(1);
    expect(diff.tables_added_without_rls.map((t) => t.table_name)).toEqual(['billing_events']);
    expect(diff.rls_disabled_on_existing_tables.map((t) => t.table_name)).toEqual(['orders']);
    expect(diff.outbound_domains_added.map((d) => d.domain)).toEqual(['hooks.partner.example']);
    expect(diff.mcp_tools_added.map((t) => t.name)).toEqual(['deploy_release']);
    expect(diff.write_mcp_tools_added.map((t) => t.name)).toEqual(['deploy_release']);
    expect(diff.env_secrets_added.map((e) => e.name)).toEqual(['STRIPE_WEBHOOK_SECRET']);

    expect(diff.headline).toContain('Elevated surface:');
    expect(diff.headline).toContain('+2 unauthenticated routes');
    expect(diff.headline).toContain('+1 SQL table without RLS');
    expect(diff.headline).toContain('RLS disabled on 1 existing SQL table');
    expect(diff.headline).toContain('+1 outbound domain');
    expect(diff.headline).toContain('+1 write-capable MCP tool');
    expect(diff.headline).toContain('+1 sensitive env var');

    expect(diff.audit_prompt_summary).toContain('Architecture delta [elevated]:');
    expect(diff.audit_prompt_summary).toContain(
      'POST /api/webhooks/raw (src/routes/webhooks.ts:14)'
    );
    expect(diff.audit_prompt_summary).toContain('billing_events (migrations/0002_billing.sql)');
    expect(diff.audit_prompt_summary).toContain('hooks.partner.example (src/notify.ts:18)');
    expect(diff.audit_prompt_summary).toContain('deploy_release (src/mcp/deploy.ts:40)');
    expect(diff.audit_prompt_summary).toContain('STRIPE_WEBHOOK_SECRET (src/routes/webhooks.ts:6)');
    expect(diff.audit_prompt_summary.length).toBeLessThanOrEqual(2_000);
  });

  it('detects auth downgrade on existing routes and MCP tool write escalation as elevated', () => {
    const downgraded: ArchSnapshotData = {
      ...BASE_SNAPSHOT,
      routes: [{ ...BASE_SNAPSHOT.routes[0]!, auth_guarded: false }, BASE_SNAPSHOT.routes[1]!],
      mcp_tools: [{ ...BASE_SNAPSHOT.mcp_tools[0]!, write_capable: true }],
    };
    const diff = diffArchitectureSnapshots(BASE_SNAPSHOT, downgraded);
    expect(diff.risk_delta).toBe('elevated');
    expect(diff.routes_auth_downgraded).toHaveLength(1);
    expect(diff.mcp_tools_escalated_to_write).toHaveLength(1);
    expect(diff.headline).toContain('auth guard removed on 1 route');
    expect(diff.headline).toContain('1 MCP tool escalated to write');
  });

  it('classifies safe guarded additions as neutral and surface removals / RLS hardening as reduced', () => {
    const safeAdded: ArchSnapshotData = {
      ...BASE_SNAPSHOT,
      routes: [
        ...BASE_SNAPSHOT.routes,
        {
          method: 'GET',
          path: '/api/invoices',
          file: 'src/routes/invoices.ts',
          line: 8,
          auth_guarded: true,
        },
      ],
      tables_rls: [
        ...BASE_SNAPSHOT.tables_rls,
        {
          table_name: 'invoices',
          file: 'migrations/0003_invoices.sql',
          rls_enabled: true,
          policy_count: 1,
        },
      ],
      mcp_tools: [
        ...BASE_SNAPSHOT.mcp_tools,
        {
          name: 'invoices_list',
          file: 'src/mcp/invoices.ts',
          line: 12,
          write_capable: false,
        },
      ],
    };
    const neutralDiff = diffArchitectureSnapshots(BASE_SNAPSHOT, safeAdded);
    expect(neutralDiff.risk_delta).toBe('neutral');
    expect(neutralDiff.headline).toContain('Neutral surface change:');

    const hardened: ArchSnapshotData = {
      ...BASE_SNAPSHOT,
      routes: [BASE_SNAPSHOT.routes[0]!],
      tables_rls: [
        BASE_SNAPSHOT.tables_rls[0]!,
        { ...BASE_SNAPSHOT.tables_rls[1]!, rls_enabled: true, policy_count: 1 },
      ],
      outbound_domains: [],
    };
    const reducedDiff = diffArchitectureSnapshots(BASE_SNAPSHOT, hardened);
    expect(reducedDiff.risk_delta).toBe('reduced');
    expect(reducedDiff.removed_routes).toHaveLength(1);
    expect(reducedDiff.rls_enabled_on_existing_tables.map((t) => t.table_name)).toEqual([
      'legacy_logs',
    ]);
    expect(reducedDiff.outbound_domains_removed.map((d) => d.domain)).toEqual(['api.stripe.com']);
    expect(reducedDiff.headline).toContain('Reduced surface:');
  });

  it('keeps risk_delta elevated when a commit combines an elevation with a reduction', () => {
    const mixed: ArchSnapshotData = {
      ...BASE_SNAPSHOT,
      outbound_domains: [], // reduction
      tables_rls: [
        ...BASE_SNAPSHOT.tables_rls,
        {
          table_name: 'exposed_tokens',
          file: 'migrations/0004.sql',
          rls_enabled: false,
          policy_count: 0,
        },
      ],
    };
    const diff = diffArchitectureSnapshots(BASE_SNAPSHOT, mixed);
    expect(diff.risk_delta).toBe('elevated');
    expect(diff.outbound_domains_removed).toHaveLength(1);
    expect(diff.tables_added_without_rls).toHaveLength(1);
  });

  it('wraps storage rows and diffs with untrusted text boundaries and summarizes counts accurately', () => {
    const summary = summarizeArchitectureSnapshot(BASE_SNAPSHOT, {
      files_scanned: 42,
      truncated: false,
    });
    expect(summary).toEqual({
      routes_total: 2,
      routes_auth_guarded: 2,
      routes_unauthenticated: 0,
      tables_total: 2,
      tables_rls_enabled: 1,
      tables_without_rls: 1,
      outbound_domains_total: 1,
      mcp_tools_total: 1,
      mcp_tools_write_capable: 0,
      env_secrets_total: 1,
      files_scanned: 42,
      truncated: false,
    });

    const record = architectureSnapshotFromRow({
      id: randomUUID(),
      repo: 'demo/api-service',
      branch: 'main',
      commit: 'a'.repeat(40),
      snapshot_hash: 'b'.repeat(64),
      routes: BASE_SNAPSHOT.routes,
      tables_rls: BASE_SNAPSHOT.tables_rls,
      outbound_domains: BASE_SNAPSHOT.outbound_domains,
      mcp_tools: BASE_SNAPSHOT.mcp_tools,
      env_secrets: BASE_SNAPSHOT.env_secrets,
      summary,
      captured_at: new Date('2026-12-20T12:00:00.000Z'),
    });
    expect(record.routes.untrusted).toBe(true);
    expect(record.tables_rls.untrusted).toBe(true);
    expect(record.outbound_domains.untrusted).toBe(true);
    expect(record.mcp_tools.untrusted).toBe(true);
    expect(record.env_secrets.untrusted).toBe(true);
    expect(record.summary.untrusted).toBe(true);

    const wrappedDiff = wrapArchDiffUntrusted(
      diffArchitectureSnapshots(EMPTY_ARCHITECTURE_SNAPSHOT, BASE_SNAPSHOT)
    );
    expect(wrappedDiff.added_routes[0]?.path).toEqual({ untrusted: true, text: '/api/orders' });
    expect(wrappedDiff.outbound_domains_added[0]?.domain).toEqual({
      untrusted: true,
      text: 'api.stripe.com',
    });
    expect(wrappedDiff.audit_prompt_summary.untrusted).toBe(true);
  });
});
