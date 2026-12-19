import { randomUUID } from 'node:crypto';
import { type Sql, type TransactionSql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { intakePreview, invoke, isAbandonedCall, overviewGet, reportsPosture } from './index.js';
import { ctxFor, SYSTEM } from './test-support.js';

async function seed(app: Sql) {
  const ctx = ctxFor(app, SYSTEM, new Date('2026-08-01T10:00:00Z'));
  const input = {
    repository: 'demo/portal',
    workspace: 'apps/client',
    branch: 'main',
    commit_sha: 'b'.repeat(40),
    report: JSON.stringify({
      format: 'issues-v1',
      tool: 'Styles',
      issues: [{ rule: 'Toolbar', severity: 'critical', path: 'view.ts', line: 12 }],
    }),
  };
  const { digest } = intakePreview.output.parse(await invoke(ctx, intakePreview.name, input));
  await invoke(ctx, 'intake.apply', { ...input, digest });
  // Keep both reads on the same clock. Only the committed records change.
  return ctxFor(
    app,
    { kind: 'account', id: randomUUID(), scopes: ['read'] },
    new Date('2026-08-10T10:00:00Z')
  );
}

async function waitForReader(tx: TransactionSql, table: string) {
  const waiting = async () => {
    const [row] = await tx<{ waiting: boolean }[]>`select exists (
      select 1 from pg_locks where relation = ${table}::regclass and not granted
        and pg_backend_pid() = any(pg_blocking_pids(pid))
    ) as waiting`;
    return row?.waiting;
  };
  await expect.poll(waiting, { timeout: 5000, interval: 20 }).toBe(true);
}

// These tables first appear after the summary counts. Stop the reader there and
// commit a closure before its remaining queries. No sleeps or handler stubs.
async function closeDuringRead<T>(
  owner: Sql,
  table: 'report_retention_runs' | 'intake_entries',
  read: () => Promise<T>
) {
  const locked = Promise.withResolvers<void>();
  const [response] = await Promise.all([
    locked.promise.then(read),
    owner.begin(async (tx) => {
      await tx`lock table ${tx(table)} in access exclusive mode`;
      locked.resolve();
      await waitForReader(tx, table);
      await tx`update findings set status='fixed', resolved_at='2026-08-10T09:00:00Z'`;
    }),
  ]);
  return response;
}

it('skips ticket details for empty selections and disconnects during counting', () =>
  withRuntimeTestDb(async (app, owner) => {
    const ctx = await seed(app);
    const input = { queue: 'all', prepare_export: true };
    const controller = new AbortController();
    await owner.begin(async (tx) => {
      // A detail read would time out on receipts. Only the count is released.
      await tx`lock table intake_entries in access exclusive mode`;
      const bounded = { ...ctx, timeoutMs: 3000 };
      await expect(
        invoke(bounded, 'workflow.tickets', { ...input, kind: 'case' })
      ).resolves.toEqual({
        export_size: 0,
        items: [],
        next_cursor: null,
      });
      await tx`savepoint before_count`;
      await tx`lock table findings in access exclusive mode`;
      const read = invoke(
        { ...bounded, signal: controller.signal },
        'workflow.tickets',
        input
      ).catch((error: unknown) => error);
      await waitForReader(tx, 'findings');
      controller.abort();
      await tx`rollback to savepoint before_count`;
      expect(isAbandonedCall(await read)).toBe(true);
    });
    expect(
      await app`select outcome, error_code from audit_log where capability='workflow.tickets'`
    ).toEqual([{ outcome: 'error', error_code: 'internal' }]);
    await expect(invoke(ctx, 'workflow.tickets', input)).resolves.toMatchObject({ export_size: 1 });
  }));

it('counts and loads the first export page together while a finding closes', () =>
  withRuntimeTestDb(async (app, owner) => {
    const ctx = await seed(app);
    const read = () => invoke(ctx, 'workflow.tickets', { queue: 'all', prepare_export: true });
    const first = await closeDuringRead(owner, 'intake_entries', read);
    expect(first).toMatchObject({
      export_size: 1,
      items: [{ kind: 'finding', title: { text: 'Styles / Toolbar' } }],
    });
    expect(await read()).toEqual({ export_size: 0, items: [], next_cursor: null });
  }));

it('keeps report history, totals, control counts, lists and Markdown on one snapshot', () =>
  withRuntimeTestDb(async (app, owner) => {
    const ctx = await seed(app);
    const read = async () =>
      reportsPosture.output.parse(await invoke(ctx, reportsPosture.name, {}));
    const loaded = await closeDuringRead(owner, 'report_retention_runs', read);
    expect(loaded).toMatchObject({
      open: 1,
      overdue: 1,
      total: { opened: 1, fixed: 0 },
      risks: [{ title: { text: 'Styles / Toolbar' } }],
      late: [{ title: { text: 'Styles / Toolbar' } }],
    });
    expect(loaded.controls.find((c) => c.id === 'SI-2')?.open).toBe(1);
    expect(loaded.markdown.text).toContain('1 open finding (1 overdue)');
    expect(loaded.markdown.text.match(/Toolbar/g)).toHaveLength(2);

    const refreshed = await read();
    expect(refreshed).toMatchObject({
      open: 0,
      overdue: 0,
      total: { opened: 1, fixed: 1 },
      resolution: [{ severity: 'critical', fixed: 1 }],
      risks: [],
      late: [],
    });
    expect(refreshed.controls.find((c) => c.id === 'SI-2')?.open).toBe(0);
    expect(refreshed.markdown.text).toContain('0 open findings (0 overdue)');
    expect(refreshed.markdown.text).not.toContain('Toolbar');
  }));

it('keeps overview metrics, ticket samples, report streams and daily activity on one snapshot', () =>
  withRuntimeTestDb(async (app, owner) => {
    const ctx = await seed(app);
    const read = async () => overviewGet.output.parse(await invoke(ctx, overviewGet.name, {}));
    const loaded = await closeDuringRead(owner, 'intake_entries', read);
    expect(loaded).toMatchObject({
      metrics: { open: 1, late: 1 },
      tickets: [{ title: { text: 'Styles / Toolbar' } }],
      streams: [{ open: 1 }],
    });
    expect(loaded.trend.at(-1)).toMatchObject({ day: '2026-08-10', closed: 0 });

    const refreshed = await read();
    expect(refreshed).toMatchObject({
      metrics: { open: 0, late: 0 },
      tickets: [],
      streams: [{ open: 0 }],
    });
    expect(refreshed.trend.at(-1)).toMatchObject({ day: '2026-08-10', closed: 1 });
  }));
