import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import {
  releaseDraft,
  releasePolicyView,
  releasePreview,
  releaseSummary,
  releaseDetails,
  releasesRecords,
  type ReleaseDraft,
} from '@panoptes/core/releases';
import type { Ctx } from './define.js';
import { invokeWith } from './invoke.js';
import { releasesCapabilities } from './releases.js';
import { intakeApply, intakePreview, intakeCapabilities } from './intake.js';
import { reviewTools } from './workflow-review.js';
import { findingsTriage } from './findings.js';
import {
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  SYSTEM,
  tokenActor,
} from './test-support.js';

const [preview, activate, retire, policies, evaluate, history, get] = releasesCapabilities;
const registry = [...releasesCapabilities, ...intakeCapabilities, ...reviewTools, findingsTriage];
const base = 'a'.repeat(40);
const head = 'b'.repeat(40);
const scope = { repository: 'demo/shop', workspace: 'apps/store', branch: 'release' };
const draft: ReleaseDraft = {
  ...scope,
  baseline_branch: 'main',
  baseline_sha: base,
  streams: [{ format: 'issues', channel: 'Forms' }],
  threshold: 'high',
  previous_id: null,
};
const candidate = { ...scope, version: 1, commit_sha: head };
const field = (rule: string, severity = 'high') => ({
  rule,
  path: 'src/form.tsx',
  line: 14,
  severity,
  fingerprint: rule,
});
const issues = (...rows: unknown[]) => ({ format: 'issues-v1', tool: 'Forms', issues: rows });
const bill = (empty = false) => ({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  components: empty ? [] : [{ type: 'library', name: 'ui' }],
});
const sarif = (skip: boolean) => ({
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'Forms' } },
      results: [
        {
          ruleId: 'input-label',
          partialFingerprints: { primaryLocationLineHash: 'input-label' },
          level: 'error',
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'src/form.tsx' },
                region: { startLine: 14 },
              },
            },
          ],
        },
        ...(skip ? [{ kind: 'pass' }] : []),
      ],
    },
  ],
});

const call = (ctx: Ctx, name: string, input: unknown) => invokeWith(registry, ctx, name, input);
async function admin(db: Sql, owner: Sql) {
  const id = await insertAccount(owner);
  return ctxFor(db, { kind: 'account', id, scopes: ['admin'] });
}
async function upload(
  ctx: Ctx,
  data: object,
  baseline = false,
  extra: Record<string, string> = {}
) {
  const q = {
    ...scope,
    branch: baseline ? 'main' : scope.branch,
    commit_sha: baseline ? base : head,
    ...extra,
    report: JSON.stringify(data),
  };
  const { digest } = intakePreview.output.parse(await call(ctx, intakePreview.name, q));
  return intakeApply.output.parse(await call(ctx, intakeApply.name, { ...q, digest }));
}
const previewRule = async (ctx: Ctx, rule = draft) =>
  releasePreview.parse(await call(ctx, preview.name, rule));
async function save(ctx: Ctx, rule = draft) {
  const { digest } = await previewRule(ctx, rule);
  return releasePolicyView.parse(await call(ctx, activate.name, { ...rule, digest }));
}
async function check(ctx: Ctx, q = candidate) {
  return releaseSummary.parse(await call(ctx, evaluate.name, q));
}
async function details(ctx: Ctx, id: string) {
  return releaseDetails.parse(await call(ctx, get.name, { id }));
}

describe('release policy revisions', () => {
  it('requires an issue stream, exact supported source, unique channels and a full baseline', () => {
    for (const fields of [
      { streams: [] },
      { streams: [...draft.streams, ...draft.streams] },
      { streams: [{ format: 'cyclonedx', channel: 'Inventory' }] },
      { streams: Array.from({ length: 5 }, (_, i) => ({ format: 'issues', channel: 'Job ' + i })) },
      { streams: [{ format: 'issues', channel: '' }] },
      { branch: 'invalid..branch' },
      { workspace: '../shop' },
      { baseline_sha: 'short' },
      { baseline_branch: '../main' },
      { threshold: 'other' },
    ])
      expect(releaseDraft.safeParse({ ...draft, ...fields }).success).toBe(false);
  });
  it('pins the exact baseline and rejects changes between preview and activation', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      expect(await previewRule(ctx)).toMatchObject({
        digest: null,
        baseline: [{ state: 'missing' }],
      });
      await upload(ctx, issues(), true, { branch: 'release' });
      await upload(ctx, issues(), true, { channel: 'forms' });
      expect((await previewRule(ctx)).digest).toBeNull();
      await upload(ctx, issues(), true);
      const review = await previewRule(ctx);
      expect(review.digest).not.toBeNull();
      expect(await db`select id from release_policies`).toHaveLength(0);
      await expectCode(
        call(ctx, activate.name, { ...draft, threshold: 'low', digest: review.digest }),
        'conflict'
      );
      const pin = await upload(ctx, issues(field('old')), true);
      await expectCode(call(ctx, activate.name, { ...draft, digest: review.digest }), 'conflict');
      const policy = await save(ctx);
      expect(policy.streams[0]?.baseline_id).toBe(pin.id);
      await upload(ctx, issues(field('old'), field('new')), true);
      await upload(ctx, issues(field('old'), field('new')));
      expect(await check(ctx)).toMatchObject({ outcome: 'block', introduced: 1, existing: 1 });
      const [raw] = await db`select * from release_policies`;
      expect(releasesRecords.release_policies.fromRow(raw).streams[0]?.channel).toEqual({
        untrusted: true,
        text: 'Forms',
      });
    }));
  it('serializes replacements and retirement, rejecting reused versions and marking prior decisions stale', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(), true);
      const { digest } = await previewRule(ctx);
      const pair = await Promise.allSettled(
        [1, 2].map(() => call(ctx, activate.name, { ...draft, digest }))
      );
      expect(pair.filter((x) => x.status === 'fulfilled')).toHaveLength(1);
      const original = policies.output.parse(await call(ctx, policies.name, {})).items[0]!;
      const prior = await check(ctx);
      const next = await save(ctx, { ...draft, threshold: 'low', previous_id: original.id });
      expect(next.version).toBe(2);
      expect((await details(ctx, prior.id)).decision.stale).toBe('policy');
      await expectCode(call(ctx, retire.name, { id: original.id }), 'conflict');
      await expectCode(check(ctx), 'conflict');
      expect(await call(ctx, retire.name, { id: next.id })).toMatchObject({
        active: false,
        version: 3,
      });
      await expectCode(check(ctx, { ...candidate, version: 3 }), 'conflict');
      const retired = policies.output.parse(await call(ctx, policies.name, {})).items[0]!;
      await expectCode(call(ctx, retire.name, { id: retired.id }), 'conflict');
      expect(await save(ctx, { ...draft, previous_id: retired.id })).toMatchObject({
        version: 4,
        active: true,
      });
      expect(await db`select id from release_policies`).toHaveLength(4);
    }));
  it('requires a live signed-in administrator and separates run from read access', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      const uid = ctx.actor.kind === 'account' ? ctx.actor.id : '';
      const member = ctxFor(db, { kind: 'account', id: uid, scopes: ['run', 'read'] });
      for (const actor of [SYSTEM, tokenActor(randomUUID(), ['admin']), member.actor]) {
        for (const cap of [activate, preview, retire])
          await expectCode(call(ctxFor(db, actor), cap.name, {}), 'forbidden');
      }
      await upload(ctx, issues(), true);
      const { digest } = await previewRule(ctx);
      await owner`update accounts set role='member' where id=${uid}`;
      await expectCode(call(ctx, activate.name, { ...draft, digest }), 'forbidden');
      await owner`update accounts set role='admin' where id=${uid}`;
      const policy = await save(ctx);
      const readOnly = ctxFor(db, { kind: 'account', id: uid, scopes: ['read'] });
      await expectCode(check(readOnly), 'forbidden');
      const result = await check(member);
      expect(await details(readOnly, result.id)).toMatchObject({
        decision: { outcome: 'incomplete' },
      });
      const runner = ctxFor(db, { kind: 'account', id: uid, scopes: ['run'] });
      for (const cap of [history, policies, get])
        await expectCode(call(runner, cap.name, {}), 'forbidden');
      await owner`update accounts set disabled_at=now() where id=${uid}`;
      await expectCode(call(ctx, retire.name, { id: policy.id }), 'forbidden');
      await expectCode(check(member), 'forbidden');
      await expect(db`update release_policies set active=false`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(db`delete from release_decisions`).rejects.toMatchObject({ code: '42501' });
      const audit = await auditRows(db);
      expect(audit.some((a) => a.capability === activate.name && a.outcome === 'denied')).toBe(
        true
      );
      expect(
        audit.filter((a) => a.capability === evaluate.name && a.outcome === 'ok')
      ).toHaveLength(1);
    }));
});

describe('commit decisions', () => {
  it('requires exact repository, workspace, target branch, full candidate SHA, format and channel', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await expectCode(check(ctx), 'not_found');
      await upload(ctx, issues(), true);
      await save(ctx);
      await expectCode(check(ctx, { ...candidate, commit_sha: base }), 'invalid_input');
      await expectCode(check(ctx, { ...candidate, commit_sha: 'abc' }), 'invalid_input');
      await expectCode(check(ctx, { ...candidate, branch: 'other' }), 'not_found');
      for (const extra of [
        { repository: 'demo/shop2' },
        { workspace: 'apps/store2' },
        { branch: 'main' },
        { channel: 'Forms v2' },
        { commit_sha: 'c'.repeat(40) },
      ]) {
        await upload(ctx, issues(), false, extra);
      }
      await upload(ctx, sarif(false));
      const incomplete = await check(ctx);
      expect(incomplete).toMatchObject({ outcome: 'incomplete', evidence: [{ state: 'missing' }] });
      await upload(ctx, issues(), false, { commit_sha: head.toUpperCase() });
      const pass = await check(ctx);
      expect(pass.outcome).toBe('pass');
      expect((await details(ctx, incomplete.id)).decision).toMatchObject({
        outcome: 'incomplete',
        stale: 'reports',
      });
      await upload(ctx, issues(field('new')));
      expect((await details(ctx, pass.id)).decision).toMatchObject({
        outcome: 'pass',
        stale: 'reports',
      });
      expect((await check(ctx)).outcome).toBe('block');
      expect(await db`select id from jobs`).toHaveLength(0);
    }));
  it('never passes skipped, missing, empty inventory or inconsistent reports and deduplicates across streams', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      const rule: ReleaseDraft = {
        ...draft,
        streams: [
          ...draft.streams,
          { format: 'sarif', channel: 'Forms' },
          { format: 'cyclonedx', channel: 'Components' },
        ],
      };
      const clean = {
        version: '2.1.0',
        runs: [{ tool: { driver: { name: 'Forms' } }, results: [] }],
      };
      await upload(ctx, issues(), true);
      await upload(ctx, sarif(true), true);
      await upload(ctx, bill(true), true);
      expect(await previewRule(ctx, rule)).toMatchObject({
        digest: null,
        baseline: [{ state: 'complete' }, { state: 'skipped' }, { state: 'empty_inventory' }],
      });
      await upload(ctx, clean, true);
      await upload(ctx, bill(), true);
      await save(ctx, rule);
      const first = await upload(ctx, issues(field('input-label', 'low')));
      await upload(ctx, sarif(true));
      await upload(ctx, bill(true));
      expect(await check(ctx)).toMatchObject({
        outcome: 'incomplete',
        evidence: [{ state: 'complete' }, { state: 'skipped' }, { state: 'empty_inventory' }],
      });
      await upload(ctx, bill());
      await upload(ctx, sarif(false));
      expect(await check(ctx)).toMatchObject({ outcome: 'block', blocked: 1, introduced: 1 });
      await owner`update intake_reports set count=2 where id=${first.id}`;
      expect(await check(ctx)).toMatchObject({
        outcome: 'incomplete',
        evidence: [{ state: 'inconsistent' }, { state: 'complete' }, { state: 'complete' }],
      });
    }));
  it('compares stable identities, separates below-threshold items, honors fixes and false positives', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(field('known', 'low'), field('absent')), true);
      await save(ctx);
      await upload(
        ctx,
        issues(field('known', 'critical'), field('hint', 'medium'), field('one'), field('two'))
      );
      const result = await check(ctx);
      expect(result).toMatchObject({
        outcome: 'block',
        blocked: 2,
        introduced: 3,
        existing: 1,
        omitted: 1,
      });
      const first = await details(ctx, result.id);
      expect(first.items.find((i) => i.reason === 'existing')).toMatchObject({
        current: 'critical',
        prior: 'low',
      });
      expect(first.items.some((i) => i.reason === 'below')).toBe(true);
      for (const [i, status] of ['fixed', 'false_positive'].entries()) {
        await call(ctx, findingsTriage.name, {
          id: first.items[i]?.id,
          status,
          reason: 'Reviewed in this release',
        });
      }
      const next = await check(ctx);
      expect(next).toMatchObject({ outcome: 'pass', blocked: 0 });
      expect((await details(ctx, next.id)).items.map((i) => i.reason)).toContain('fixed');
      expect((await details(ctx, result.id)).decision.stale).toBe('dispositions');
      expect(await db`select status from findings where status='open'`).toHaveLength(3);
    }));
  it('pins the reviewed severity even when the next report preserves a false-positive status', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(), true);
      await save(ctx);
      const earlier = 'c'.repeat(40);
      await upload(ctx, issues(field('reviewed', 'low')), false, { commit_sha: earlier });
      const [finding] = await db<{ id: string }[]>`select id from findings`;
      const triage = (expected_severity: string, status = 'false_positive') =>
        call(ctx, findingsTriage.name, {
          id: finding?.id,
          status,
          expected_severity,
          reason: 'Reviewed the candidate evidence',
        });
      await triage('low');
      const original = await check(ctx, { ...candidate, commit_sha: earlier });
      expect(original.outcome).toBe('pass');
      await upload(ctx, issues(field('reviewed', 'critical')));
      expect(await db`select status,severity,false_positive_severity from findings`).toEqual([
        { status: 'false_positive', severity: 'critical', false_positive_severity: 'low' },
      ]);
      const stopped = await check(ctx);
      expect(stopped).toMatchObject({ outcome: 'block', blocked: 1 });
      expect((await details(ctx, stopped.id)).items[0]).toMatchObject({
        reason: 'review_required',
        current: 'critical',
        blocks: true,
      });
      await expectCode(triage('low'), 'conflict');
      expect((await check(ctx)).outcome).toBe('block');
      expect(await db`select id from finding_comments`).toHaveLength(1);
      await triage('critical');
      const accepted = await check(ctx);
      expect(accepted.outcome).toBe('pass');
      expect((await details(ctx, accepted.id)).items[0]?.reason).toBe('false_positive');
      const history = await details(ctx, stopped.id);
      expect(history.decision).toMatchObject({ outcome: 'block', stale: 'dispositions' });
      expect(history.items[0]?.reason).toBe('review_required');
      expect((await details(ctx, original.id)).items[0]?.current).toBe('low');
      expect(await db`select id from finding_comments`).toHaveLength(2);
      await upload(ctx, issues(field('reviewed', 'critical')), false, {
        commit_sha: 'd'.repeat(40),
      });
      expect((await check(ctx, { ...candidate, commit_sha: 'd'.repeat(40) })).outcome).toBe('pass');
      await triage('critical', 'open');
      expect(await db`select false_positive_severity from findings`).toEqual([
        { false_positive_severity: null },
      ]);
      expect((await check(ctx)).outcome).toBe('block');
    }));
  it('holds a missing decision level and checks each receipt against the level actually reviewed', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(), true);
      await save(ctx);
      const first = 'd'.repeat(40);
      await upload(ctx, issues(field('reviewed', 'high')), false, { commit_sha: first });
      const [f] = await db<{ id: string }[]>`select id from findings`;
      const review = () =>
        call(ctx, findingsTriage.name, {
          id: f?.id,
          status: 'false_positive',
          reason: 'Reviewed this report',
        });
      await review();
      const original = await check(ctx, { ...candidate, commit_sha: first });
      expect(original.outcome).toBe('pass');
      await owner`update findings set false_positive_severity=null`;
      expect((await check(ctx, { ...candidate, commit_sha: first })).outcome).toBe('block');
      await review();
      await upload(ctx, issues(field('reviewed', 'low')), false, { commit_sha: 'e'.repeat(40) });
      expect((await check(ctx, { ...candidate, commit_sha: 'e'.repeat(40) })).outcome).toBe('pass');
      await upload(ctx, issues(field('reviewed', 'critical')));
      expect((await check(ctx)).outcome).toBe('block');
      expect((await details(ctx, original.id)).decision).toMatchObject({
        outcome: 'pass',
        stale: 'dispositions',
      });
      expect((await check(ctx, { ...candidate, commit_sha: first })).outcome).toBe('block');
    }));
  it('requires a matching approval and respects the exact exception cutoff without waiting for a worker', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(), true);
      await save(ctx);
      await upload(ctx, issues(field('label')));
      const [f] = await db<{ id: string }[]>`select id from findings`;
      const { id } = z.object({ id: z.guid() }).parse(
        await call(ctx, 'workflow.exceptions_request', {
          finding_id: f?.id,
          days: 1,
          reason: 'Temporary approval',
        })
      );
      expect((await check(ctx)).outcome).toBe('block');
      await call(ctx, 'workflow.exceptions_decide', {
        id,
        decision: 'approve',
        note: 'Release reviewed',
      });
      const approved = await check(ctx);
      expect(approved.outcome).toBe('pass');
      const expires = ctx.now().getTime() + 86400000;
      expect((await check(ctxFor(db, ctx.actor, new Date(expires - 1)))).outcome).toBe('pass');
      const later = ctxFor(db, ctx.actor, new Date(expires));
      const expired = await check(later);
      expect(expired.outcome).toBe('block');
      expect((await details(later, expired.id)).items[0]?.reason).toBe('expired');
      expect((await details(later, approved.id)).decision.stale).toBe('dispositions');
      await owner`update workflow_exceptions set state='superseded' where id=${id}`;
      const unverified = await check(ctx);
      expect((await details(ctx, unverified.id)).items[0]).toMatchObject({
        reason: 'unverified',
        blocks: true,
      });
    }));
  it('pages decisions, policies and comparisons without reusing a cursor on another receipt', () =>
    withRuntimeTestDb(async (db, owner) => {
      const ctx = await admin(db, owner);
      await upload(ctx, issues(), true);
      for (const branch of ['canary', 'release']) await save(ctx, { ...draft, branch });
      const a = policies.output.parse(await call(ctx, policies.name, { limit: 1 }));
      expect(await call(ctx, policies.name, { cursor: a.next_cursor })).toMatchObject({
        items: [{ branch: { text: 'canary' } }],
      });
      await upload(ctx, issues(field('one'), field('two'), field('three')));
      const one = await check(ctx);
      const two = await check(ctxFor(db, ctx.actor, new Date(ctx.now().getTime() + 1000)));
      const h = history.output.parse(await call(ctx, history.name, { limit: 1 }));
      expect(h.items[0]?.id).toBe(two.id);
      expect(await call(ctx, history.name, { cursor: h.next_cursor })).toMatchObject({
        items: [{ id: one.id, stale: null }],
      });
      const page = releaseDetails.parse(await call(ctx, get.name, { id: one.id, limit: 2 }));
      expect(await call(ctx, get.name, { id: one.id, cursor: page.next_cursor })).toMatchObject({
        next_cursor: null,
      });
      await expectCode(
        call(ctx, get.name, { id: two.id, cursor: page.next_cursor }),
        'invalid_input'
      );
      await expectCode(call(ctx, history.name, { cursor: a.next_cursor }), 'invalid_input');
      await expectCode(details(ctx, randomUUID()), 'not_found');
    }));
});

it('evaluates native OpenGrep receipts as a distinct stream and never accepts ignored entries as a clean release', () =>
  withRuntimeTestDb(async (db, owner) => {
    const ctx = await admin(db, owner);
    const result = {
      check_id: 'order-label',
      path: 'src/orders.ts',
      start: { line: 12, col: 4 },
      extra: { severity: 'ERROR' },
    };
    const report = { version: '2.1.0', errors: [], results: [result] };
    await upload(ctx, { ...report, results: [] }, true);
    await save(ctx, { ...draft, streams: [{ format: 'opengrep', channel: 'OpenGrep' }] });
    expect((await check(ctx)).outcome).toBe('incomplete');
    await upload(ctx, {
      ...report,
      results: [{ ...result, extra: { severity: 'ERROR', is_ignored: true } }],
    });
    expect((await check(ctx)).outcome).toBe('incomplete');
    await upload(ctx, report);
    expect(await check(ctx)).toMatchObject({ outcome: 'block', introduced: 1 });
  }));
