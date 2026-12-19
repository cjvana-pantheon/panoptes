import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { SCANNER_CHANNEL, SCANNER_CHANNEL_KEPT, untrusted } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import type { Ctx } from './define.js';
import {
  applyReport,
  intakeCapabilities,
  intakeApply,
  intakePreview,
  intakeCompare,
  intakeGet,
  intakeHistory,
} from './intake.js';
import { inspectDocument, reportInput, REPORT_BYTES } from './intake-document.js';
import { invokeWith } from './invoke.js';
import { auditRows, ctxFor, expectCode, NOW, SYSTEM, tokenActor } from './test-support.js';

const source = {
  repository: 'demo/shop',
  branch: 'main',
  workspace: 'apps/cart',
  commit_sha: 'b'.repeat(40),
};
function input(data: unknown) {
  return { ...source, report: JSON.stringify(data) };
}
const row = {
  rule: 'field-label',
  line: 12,
  path: 'src/form.tsx',
  severity: 'low',
  fingerprint: 'input-A',
};
function issues(...rows: unknown[]) {
  return input({ format: 'issues-v1', tool: 'Form audit', issues: rows });
}
const repeated = issues(row, row);
const bill = (components: unknown[]) =>
  input({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components });
const rule = { id: 'form-hint', properties: { 'security-severity': '8.2' } };
const point = { physicalLocation: { artifactLocation: { uri: 'src/Payment%20Form.tsx' } } };
const reported = {
  ruleIndex: 0,
  locations: [point],
  message: { text: 'Discard this detailed message' },
};
function run(results: unknown[], success = true) {
  return input({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'User interface checks', rules: [rule] } },
        invocations: [{ executionSuccessful: success }],
        results,
      },
    ],
  });
}
const inspect = (payload: unknown) => inspectDocument(reportInput.parse(payload));
function call(ctx: Ctx, name: string, value: unknown) {
  return invokeWith(intakeCapabilities, ctx, name, value);
}
async function save(ctx: Ctx, document: ReturnType<typeof input> & { channel?: string }) {
  const preview = intakePreview.output.parse(await call(ctx, 'intake.preview', document));
  return intakeApply.output.parse(
    await call(ctx, 'intake.apply', { ...document, digest: preview.digest })
  );
}

describe('portable report projection', () => {
  it('preserves source path, reported score and an unknown line while counting suppressed results', () => {
    const plan = inspect(
      run([
        reported,
        reported,
        { kind: 'pass' },
        { baselineState: 'absent' },
        { suppressions: [{ kind: 'external', status: 'accepted' }] },
        {
          ...reported,
          ruleIndex: -1,
          ruleId: 'levels',
          level: 'note',
          suppressions: [{ kind: 'inSource', status: 'rejected' }],
        },
      ])
    );
    expect(plan.summary).toMatchObject({ format: 'sarif', count: 2, skipped: 3, duplicates: 1 });
    expect(plan.items).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        line: null,
        path: untrusted('apps/cart/src/Payment Form.tsx'),
      })
    );
    expect(plan.items).toContainEqual(expect.objectContaining({ severity: 'low' }));
    expect(JSON.stringify(plan)).not.toContain('Discard this');
  });
  it('uses stable sorted projections while binding the source and the stream', () => {
    const other = { ...row, rule: 'hint' };
    const first = inspect(issues(row, other));
    const reversed = inspect(issues(other, row));
    expect(first.summary.digest).toBe(reversed.summary.digest);
    expect(inspect({ ...issues(row, other), workspace: '.' }).summary.digest).not.toBe(
      first.summary.digest
    );
    expect(inspect({ ...issues(row, other), channel: 'Later' }).series).not.toBe(first.series);
    expect(JSON.stringify(first)).not.toContain('input-A');
    expect(inspect({ ...issues(row), workspace: '.' }).items[0]?.path?.text).toBe('src/form.tsx');
  });
  it('rejects malformed or incomplete reports, invalid sources, escapes and conflicting entries', () => {
    const bad = [
      { ...repeated, workspace: '../apps' },
      { ...repeated, repository: 'host:project' },
      { ...repeated, branch: 'merge/../run' },
      { ...repeated, commit_sha: 'short' },
      { ...repeated, report: '{' },
      { ...repeated, report: ' '.repeat(REPORT_BYTES + 1) },
      issues(row, { ...row, severity: 'medium' }),
      issues({ ...row, extra: true }),
      issues({ ...row, line: 0 }),
      issues({ ...row, path: '../form.tsx' }),
      issues({ ...row, severity: 'unrated' }),
      issues(...Array.from({ length: 501 }, () => row)),
      run([reported], false),
      run([{ ...reported, ruleIndex: 22 }]),
      run([{ ...reported, ruleId: 'other' }]),
      run([{ ...reported, locations: [] }]),
      run([
        {
          ...reported,
          locations: [{ physicalLocation: { artifactLocation: { uri: '%2e%2e/file' } } }],
        },
      ]),
      input({ version: '2.1.0', runs: [], format: 'issues-v1' }),
      bill([{ type: 'library', name: 'ui', version: 'bad version' }]),
      input({ bomFormat: 'CycloneDX', specVersion: '2.0', components: [] }),
    ];
    for (const value of bad) expect(() => inspect(value)).toThrow();
  });
});

describe('report receipts', () => {
  it('validates without writes, rejects a changed source and redacts raw reports on failures and success', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const payload = run([reported]);
      const preview = intakePreview.output.parse(await call(ctx, 'intake.preview', payload));
      expect(await db`select * from assets`).toHaveLength(0);
      expect(await db`select * from intake_reports`).toHaveLength(0);
      await expectCode(
        call(ctx, 'intake.apply', { ...payload, branch: 'other', digest: preview.digest }),
        'conflict'
      );
      const stored = await save(ctx, payload);
      const [finding] = await db`select * from findings`;
      expect(finding).toMatchObject({
        status: 'open',
        location: { path: 'apps/cart/src/Payment Form.tsx' },
        evidence: {
          report_id: stored.id,
          repository: source.repository,
          commit_sha: source.commit_sha,
        },
      });
      const audit = await auditRows(db);
      expect(audit.map((r) => r.outcome)).toEqual(['error', 'ok']);
      expect(JSON.stringify([audit, finding])).not.toContain('Discard this');
      expect(await db`select id from jobs`).toHaveLength(0);
      await expect(db`update intake_reports set count=0`).rejects.toMatchObject({ code: '42501' });
      await expect(db`delete from intake_entries`).rejects.toMatchObject({ code: '42501' });
    }));
  it('serializes concurrent receipts into one chain and leaves later triage untouched on retry', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const results = await Promise.all([save(ctx, repeated), save(ctx, repeated)]);
      expect(results.map((r) => r.reused).sort()).toEqual([false, true]);
      expect(results[0]?.id).toBe(results[1]?.id);
      const fixedAt = new Date(ctx.now().getTime() + 1_000);
      await db`update findings set status='fixed',resolved_at=${fixedAt}`;
      expect((await save(ctx, repeated)).reused).toBe(true);
      // A distinct report observed before a manual fix is stale, even if it arrived later.
      await save(ctx, { ...repeated, commit_sha: 'f'.repeat(40) });
      expect((await db`select status from findings`)[0]?.status).toBe('fixed');
      const newer = ctxFor(db, SYSTEM, new Date(fixedAt.getTime() + 1_000));
      await Promise.all(
        ['c', 'd'].map((d) => save(newer, { ...repeated, commit_sha: d.repeat(64) }))
      );
      const chain = await db`select id,previous_id from intake_reports order by created_at`;
      expect(chain).toHaveLength(4);
      expect(chain[0]?.previous_id).toBeNull();
      for (let i = 1; i < chain.length; i++) expect(chain[i]?.previous_id).toBe(chain[i - 1]?.id);
      expect(await db`select status from findings`).toMatchObject([{ status: 'open' }]);
    }));
  it('compares receipt snapshots without closing omissions and binds each page to its source', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const unchanged = { ...row, rule: 'summary' };
      const omitted = { ...row, rule: 'help-text' };
      const initial = await save(ctx, issues(row, unchanged, omitted));
      expect(await call(ctx, 'intake.compare', { id: initial.id })).toMatchObject({
        previous: null,
        items: [],
      });
      const next = await save(
        ctx,
        issues({ ...row, line: 25, severity: 'medium' }, unchanged, { ...row, rule: 'name' })
      );
      const changes = intakeCompare.output.parse(
        await call(ctx, 'intake.compare', { id: next.id, limit: 2 })
      );
      expect(changes).toMatchObject({
        previous: { id: initial.id },
        added: 1,
        changed: 1,
        unchanged: 1,
        omitted: 1,
      });
      expect(changes.items.find((item) => item.change === 'changed')).toMatchObject({
        entry: { line: 25, severity: 'medium' },
        before: { line: 12, severity: 'low' },
      });
      expect(
        await call(ctx, 'intake.compare', { id: next.id, cursor: changes.next_cursor })
      ).toMatchObject({
        items: [{ change: 'omitted', entry: { name: untrusted('Form audit / help-text') } }],
        next_cursor: null,
      });
      await expectCode(
        call(ctx, 'intake.compare', { id: initial.id, cursor: changes.next_cursor }),
        'invalid_input'
      );
      await expectCode(
        call(ctx, 'intake.get', { id: next.id, cursor: changes.next_cursor }),
        'invalid_input'
      );
      const detail = intakeGet.output.parse(
        await call(ctx, 'intake.get', { id: next.id, limit: 1 })
      );
      const page = intakeGet.output.parse(
        await call(ctx, 'intake.get', { id: next.id, cursor: detail.next_cursor })
      );
      expect(page.items).toHaveLength(2);
      expect(detail.report.commit_sha).toEqual(untrusted(source.commit_sha));
      await save(ctx, issues());
      expect(await db`select * from findings where status='open'`).toHaveLength(4);
      await db`update findings set status='false_positive',resolved_at=now()`;
      await save(ctx, { ...issues(row), branch: 'review' });
      expect(await db`select status from findings where status='false_positive'`).toHaveLength(4);
      expect(await call(ctx, 'intake.compare', { id: next.id })).toMatchObject({
        changed: 1,
        unchanged: 1,
        omitted: 1,
      });
    }));
  it('keeps channel, workspace and repository histories separate with literal filters and protected cursors', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      for (const patch of [
        {},
        { channel: 'Mobile' },
        { workspace: 'apps/admin' },
        { branch: 'release' },
        { repository: 'demo/docs' },
      ]) {
        await save(ctx, { ...issues(row), ...patch });
      }
      await save(ctx, bill([]));
      expect(await db`select id from intake_reports where previous_id is null`).toHaveLength(6);
      const scope = { repository: source.repository, workspace: source.workspace };
      const scoped = intakeHistory.output.parse(await call(ctx, 'intake.history', scope));
      expect(scoped.items).toHaveLength(4);
      expect(
        scoped.items.every(
          (item) =>
            item.repository.text === scope.repository && item.workspace.text === scope.workspace
        )
      ).toBe(true);
      expect(await call(ctx, 'intake.history', { ...scope, workspace: 'apps' })).toMatchObject({
        items: [],
      });
      const filter = { query: 'DEMO/shop', format: 'issues', limit: 2 };
      const a = intakeHistory.output.parse(await call(ctx, 'intake.history', filter));
      const b = intakeHistory.output.parse(
        await call(ctx, 'intake.history', { ...filter, cursor: a.next_cursor })
      );
      expect(new Set([...a.items, ...b.items].map((r) => r.id)).size).toBe(4);
      expect(b.next_cursor).toBeNull();
      await expectCode(
        call(ctx, 'intake.history', { cursor: a.next_cursor, query: 'other' }),
        'invalid_input'
      );
      expect(await call(ctx, 'intake.history', { query: '%' })).toMatchObject({ items: [] });
      await expectCode(call(ctx, 'intake.get', { id: randomUUID() }), 'not_found');
      expect(await db`select id from findings`).toHaveLength(3);
    }));
  it('supports a full 4,000-part bill and refuses excessive component count or depth', () =>
    withRuntimeTestDb(async (db) => {
      const parts = Array.from({ length: 4000 }, (_, i) => ({
        type: 'library',
        name: 'part-' + i,
      }));
      const result = await save(ctxFor(db, SYSTEM), bill(parts));
      expect(result.count).toBe(4000);
      expect(
        (await db`select count(*)::int as total from assets where kind='package'`)[0]?.total
      ).toBe(4000);
      expect(() => inspect(bill([...parts, parts[0]]))).toThrow();
      let tree: unknown = { name: 'leaf', type: 'library' };
      for (let n = 0; n < 8; n++)
        tree = { name: 'group-' + n, type: 'application', components: [tree] };
      expect(() => inspect(bill([tree]))).toThrow();
    }));
  it('rolls back the whole bill if an existing asset is retired and preserves inventory ownership', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const image = { name: 'shop-web', type: 'container' };
      const part = { type: 'library', name: 'ui', purl: 'pkg:npm/ui@1.2.3', version: '1.2.3' };
      const saved = await save(
        ctx,
        bill([{ type: 'application', name: 'app', components: [image, part, part] }])
      );
      expect(saved).toMatchObject({ count: 3, duplicates: 1 });
      await db`update assets set name='Local name' where kind='repo'`;
      await save(ctx, { ...bill([image, part]), branch: 'next' });
      expect(await db`select id from assets`).toHaveLength(4);
      expect(await db`select name from assets where kind='repo'`).toMatchObject([
        { name: 'Local name' },
      ]);
      await db`update assets set retired_at=now() where kind='container_image'`;
      await expectCode(save(ctx, bill([image, { type: 'library', name: 'new-part' }])), 'conflict');
      expect(await db`select id from assets`).toHaveLength(4);
      expect(await db`select id from intake_reports`).toHaveLength(2);
      await db`update assets set retired_at=now() where kind='repo'`;
      await expectCode(save(ctx, repeated), 'conflict');
      expect(await db`select id from findings`).toHaveLength(0);
    }));
  it('requires run for submissions and read for history, entries and comparisons', () =>
    withRuntimeTestDb(async (db) => {
      const writer = ctxFor(db, tokenActor(randomUUID(), ['run']));
      const reader = ctxFor(db, tokenActor(randomUUID(), ['read']));
      await expectCode(call(reader, 'intake.preview', repeated), 'forbidden');
      await expectCode(call(reader, 'intake.apply', {}), 'forbidden');
      const saved = await save(writer, repeated);
      for (const method of ['intake.get', 'intake.compare', 'intake.history']) {
        await expectCode(call(writer, method, { id: saved.id }), 'forbidden');
      }
      expect(await call(reader, 'intake.get', { id: saved.id })).toMatchObject({
        report: { actor_kind: 'token', id: saved.id },
      });
    }));
  it('keeps the channel named scanner for the system, however a caller spells it', () =>
    withRuntimeTestDb(async (db) => {
      const token = tokenActor(randomUUID(), ['run']);
      const pipeline = ctxFor(db, token);
      const components = bill([{ type: 'library', name: 'left-pad', version: '1.3.0' }]);
      for (const channel of [SCANNER_CHANNEL, 'Scanner', 'SCANNER']) {
        const labelled = { ...components, channel };
        const digest = inspectDocument(labelled).summary.digest;
        // The input rule refuses a typed channel and names the field, so a client can say why.
        const refused = await expectCode(
          call(pipeline, 'intake.preview', labelled),
          'invalid_input'
        );
        expect(refused.details).toEqual([
          expect.objectContaining({ path: ['channel'], message: SCANNER_CHANNEL_KEPT }),
        ]);
        // A caller that skips the preview and works the digest out itself is refused as well.
        await expectCode(call(pipeline, 'intake.apply', { ...labelled, digest }), 'invalid_input');
        // So is a caller that reaches the save past the input rule: only the system may file here.
        const direct = await expectCode(
          db.begin((tx) => applyReport(tx, token, NOW, { ...labelled, digest })),
          'invalid_input'
        );
        expect(direct.message).toBe(SCANNER_CHANNEL_KEPT);
      }
      expect(await db`select id from intake_reports`).toHaveLength(0);

      // The scanner files as the system, the way its sync does. A pipeline keeps every other name.
      const scanned = { ...components, channel: SCANNER_CHANNEL };
      const own = await db.begin((tx) =>
        applyReport(tx, SYSTEM, NOW, {
          ...scanned,
          digest: inspectDocument(scanned).summary.digest,
        })
      );
      const other = await save(pipeline, { ...components, channel: 'scanner-ci' });
      const rows = await db<{ id: string; channel: string; actor_kind: string }[]>`
        select id, channel, actor_kind from intake_reports order by channel`;
      expect(rows).toEqual([
        { id: own.id, channel: 'scanner', actor_kind: 'system' },
        { id: other.id, channel: 'scanner-ci', actor_kind: 'token' },
      ]);
    }));
  it('refuses a file whose own tool name would make its default channel scanner', () =>
    withRuntimeTestDb(async (db) => {
      const pipeline = ctxFor(db, tokenActor(randomUUID(), ['run']));
      // With no channel given, an Issues file is filed under its tool and a SARIF file under its driver.
      const named = [
        input({ format: 'issues-v1', tool: 'Scanner', issues: [row] }),
        input({
          version: '2.1.0',
          runs: [{ tool: { driver: { name: 'scanner', rules: [rule] } }, results: [reported] }],
        }),
      ];
      for (const document of named) {
        expect(inspect(document).summary.channel.text.toLowerCase()).toBe(SCANNER_CHANNEL);
        await expectCode(call(pipeline, 'intake.preview', document), 'invalid_input');
        const digest = inspect(document).summary.digest;
        await expectCode(call(pipeline, 'intake.apply', { ...document, digest }), 'invalid_input');
      }
      expect(await db`select id from intake_reports`).toHaveLength(0);
      // Naming another channel is the way out.
      for (const document of named) await save(pipeline, { ...document, channel: 'lint' });
      const kept = await db<{ format: string; channel: string }[]>`
        select format, channel from intake_reports order by format`;
      expect(kept.map((r) => ({ ...r }))).toEqual([
        { format: 'issues', channel: 'lint' },
        { format: 'sarif', channel: 'lint' },
      ]);
    }));
});

describe('existing OpenGrep reports', () => {
  const extra = {
    severity: 'WARNING',
    is_ignored: false,
    fingerprint: 'd'.repeat(128) + '_0',
    lines: 'discard this',
    message: 'discard this',
    metavars: { title: 'discard this' },
  };
  const result = {
    check_id: 'order-label',
    path: 'src/orders.ts',
    start: { line: 12, col: 4 },
    extra,
  };
  const document = { version: '2.1.0', errors: [], results: [result], skipped_rules: [] };
  it('uses the declared severity and counts ignored and repeated results without retaining code', () => {
    for (const [raw, severity] of Object.entries({
      ERROR: 'high',
      WARNING: 'medium',
      INFO: 'info',
      CRITICAL: 'critical',
      HIGH: 'high',
      MEDIUM: 'medium',
      LOW: 'low',
    })) {
      const item = { ...result, extra: { ...extra, severity: raw } };
      const plan = inspect(
        input({
          ...document,
          results: [item, item, { ...item, extra: { ...item.extra, is_ignored: true } }],
        })
      );
      expect(plan.summary).toMatchObject({
        channel: untrusted('OpenGrep'),
        format: 'opengrep',
        count: 1,
        skipped: 1,
        duplicates: 1,
      });
      expect(plan.items).toMatchObject([
        {
          severity,
          line: 12,
          name: untrusted('OpenGrep / order-label'),
          path: untrusted('apps/cart/src/orders.ts'),
        },
      ]);
      expect(JSON.stringify(plan)).not.toContain('discard this');
      expect(JSON.stringify(plan)).not.toContain(extra.fingerprint);
    }
  });
  it('rejects incomplete, mixed, malformed, invalid and oversized exports', () => {
    for (const patch of [
      { errors: [{}] },
      { errors: undefined },
      { skipped_rules: [{}] },
      { runs: [] },
      { version: 'old' },
      { results: Array.from({ length: 501 }, () => result) },
      ...[
        { extra: { severity: 'unknown' } },
        { path: '/tmp/form.ts' },
        { path: '../shared.ts' },
        { start: { line: 0 } },
        { extra: { ...extra, fingerprint: 'not a digest' } },
      ].map((v) => ({ results: [{ ...result, ...v }] })),
    ]) {
      expect(() => inspect(input({ ...document, ...patch }))).toThrow();
    }
  });
  it('uses existing OpenGrep SARIF metadata and rejects failed invocations', () => {
    const upload = (success: boolean) =>
      input({
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'OpenGrep',
                rules: [{ id: 'order-label', defaultConfiguration: { level: 'warning' } }],
              },
            },
            invocations: [{ executionSuccessful: success }],
            results: [
              {
                ruleId: 'order-label',
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/orders.ts' },
                      region: { startLine: 12, startColumn: 4, snippet: { text: 'discard this' } },
                    },
                  },
                ],
                message: { text: 'discard this' },
              },
            ],
          },
        ],
      });
    const plan = inspect(upload(true));
    expect(plan.items).toMatchObject([
      {
        severity: 'medium',
        line: 12,
        name: untrusted('OpenGrep / order-label'),
        path: untrusted('apps/cart/src/orders.ts'),
      },
    ]);
    expect(JSON.stringify(plan)).not.toContain('discard this');
    expect(() => inspect(upload(false))).toThrow();
  });
  it('deduplicates identical native submissions, keeps a stable issue across line moves and omits raw context from storage', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const one = await save(ctx, input(document));
      const retry = await save(ctx, input(document));
      expect(retry).toMatchObject({ id: one.id, reused: true });
      const two = await save(ctx, {
        ...input({ ...document, results: [{ ...result, start: { line: 16, col: 2 } }] }),
        commit_sha: 'c'.repeat(40),
      });
      const preview = await call(ctx, 'intake.compare', { id: two.id });
      expect(preview).toMatchObject({ changed: 1, added: 0, omitted: 0 });
      const stored = await db`select * from findings`;
      expect(stored).toHaveLength(1);
      const snapshot = JSON.stringify([
        stored,
        await db`select * from intake_entries`,
        await db`select * from intake_reports`,
        await auditRows(db),
      ]);
      expect(snapshot).not.toContain('discard this');
      expect(snapshot).not.toContain(extra.fingerprint);
    }));
});
