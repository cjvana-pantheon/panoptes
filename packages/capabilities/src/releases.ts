import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { PanoptesError, untrusted } from '@panoptes/core';
import {
  releaseDetails,
  releaseDraft,
  releaseEvaluation,
  releasePolicyView,
  releasePreview,
  releasesRecords,
  releaseSummary,
  type ReleaseDraft,
  type ReleaseRule,
  type ReleaseSummary,
} from '@panoptes/core/releases';
import type { TransactionSql } from '@panoptes/db';
import {
  cursorSchema,
  defineCapability,
  encodeCursor,
  pageFrom,
  pageSchema,
  type HandlerCtx,
} from './define.js';
import { reportKey } from './intake-document.js';
import { assessRelease, latestReports, lockStreams } from './releases-assess.js';

const rules = releasesRecords.release_policies;
const decisions = releasesRecords.release_decisions;
type Scope = Pick<ReleaseRule, 'repository' | 'workspace' | 'branch'>;
type Decision = z.output<typeof decisions.row>;

function view(rule: ReleaseRule) {
  const item = rules.fromRow(rule);
  return { ...item, created_at: item.created_at.toISOString() };
}
function summary(rule: ReleaseRule, decision: Decision, stale: ReleaseSummary['stale']) {
  const data = decisions.schema.omit({ items: true }).parse(decisions.fromRow(decision));
  return { ...data, checked_at: data.checked_at.toISOString(), policy: view(rule), stale };
}

async function current(db: TransactionSql, scope: Scope) {
  const [row] = await db`select * from release_policies where repository=${scope.repository}
    and workspace=${scope.workspace} and branch=${scope.branch} order by version desc limit 1`;
  return row ? rules.row.parse(row) : null;
}
async function ruleById(db: TransactionSql, id: string) {
  const [row] = await db`select * from release_policies where id=${id}`;
  if (!row) throw new PanoptesError('not_found', 'No such policy.');
  return rules.row.parse(row);
}
async function lockScope(db: TransactionSql, scope: Scope) {
  const key = reportKey(['releases', scope.repository, scope.workspace, scope.branch]);
  await db`select pg_advisory_xact_lock(hashtextextended(${key}::text,0))`;
}
async function administrator({ actor, db }: HandlerCtx, lock: boolean) {
  if (actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'Sign in as an administrator.');
  const [user] =
    await db`select id from accounts where id=${actor.id} and disabled_at is null and role='admin'
    ${lock ? db`for share` : db``}`;
  if (!user) throw new PanoptesError('forbidden', 'An active administrator is required.');
  return actor.id;
}
function changed(): never {
  throw new PanoptesError('conflict', 'The policy or its baseline changed. Review it again.');
}

async function previewRule(ctx: HandlerCtx, draft: ReleaseDraft, lock: boolean) {
  const caller = await administrator(ctx, lock);
  const { db } = ctx;
  if (lock) await lockScope(db, draft);
  const prior = await current(db, draft);
  if ((prior?.id ?? null) !== draft.previous_id) changed();
  if (lock) await lockStreams(db, draft, draft.baseline_branch);
  const version = (prior?.version ?? 0) + 1;
  const baseline = await latestReports(db, draft, draft.baseline_branch, draft.baseline_sha);
  const digest = baseline.every((r) => r.state === 'complete')
    ? reportKey([caller, draft, version, baseline.map((r) => r.id)])
    : null;
  return { version, baseline, digest };
}

const preview = defineCapability({
  name: 'releases.preview',
  title: 'Preview release policy',
  scope: 'admin',
  write: false,
  accountOnly: true,
  description:
    'Check an exact baseline and report channels for a new policy revision. Only a complete baseline yields an activation digest.',
  input: releaseDraft,
  output: releasePreview,
  handler: (ctx, draft) => previewRule(ctx, draft, false),
});

async function append(
  ctx: HandlerCtx,
  rule: Omit<ReleaseRule, 'id' | 'created_at' | 'created_by'>
) {
  if (ctx.actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'Sign in to edit policies.');
  const { db } = ctx;
  const [saved] = await db`insert into release_policies
    (repository,workspace,branch,version,active,threshold,baseline_branch,baseline_sha,streams,created_by)
    values(${rule.repository},${rule.workspace},${rule.branch},${rule.version},${rule.active},
     ${rule.threshold},${rule.baseline_branch},${rule.baseline_sha},${db.json(rule.streams)},${ctx.actor.id})
    returning *`;
  return view(rules.row.parse(saved));
}

const activate = defineCapability({
  name: 'releases.activate',
  title: 'Activate release policy',
  scope: 'admin',
  write: true,
  accountOnly: true,
  description:
    'Append a revision after rechecking the administrator, previous revision and exact reviewed baseline receipts.',
  input: releaseDraft.extend({ digest: z.string().regex(/^[a-f0-9]{64}$/) }),
  output: releasePolicyView,
  async handler(ctx, { digest, ...draft }) {
    const result = await previewRule(ctx, draft, true);
    if (result.digest !== digest) changed();
    const streams = draft.streams.map((s, i) => ({
      ...s,
      baseline_id: z.guid().parse(result.baseline[i]?.id),
    }));
    return append(ctx, { ...draft, streams, version: result.version, active: true });
  },
});

const retire = defineCapability({
  name: 'releases.retire',
  title: 'Retire release policy',
  scope: 'admin',
  write: true,
  accountOnly: true,
  description:
    'Stop new checks under this exact current revision. Existing policies and decisions remain available.',
  input: z.strictObject({ id: z.guid() }),
  output: releasePolicyView,
  async handler(ctx, { id }) {
    await administrator(ctx, true);
    const rule = await ruleById(ctx.db, id);
    await lockScope(ctx.db, rule);
    if (!rule.active || (await current(ctx.db, rule))?.id !== id) changed();
    return append(ctx, { ...rule, version: rule.version + 1, active: false });
  },
});

const policies = defineCapability({
  name: 'releases.policies',
  title: 'Browse release policies',
  scope: 'read',
  write: false,
  description:
    'Read the most recent revision for each repository, workspace and branch, including retired policies.',
  input: z.strictObject({
    limit: z.int().min(1).max(30).default(10),
    cursor: cursorSchema(z.tuple([z.literal('policies'), z.guid()])).optional(),
  }),
  output: pageSchema(releasePolicyView),
  async handler({ db }, { limit, cursor }) {
    const rows = await db`with latest as (
      select distinct on(repository,workspace,branch) * from release_policies
      order by repository,workspace,branch,version desc
    ) select * from latest
      ${cursor ? db`where (created_at,id)<(select created_at,id from release_policies where id=${cursor[1]})` : db``}
      order by created_at desc,id desc limit ${limit + 1}`;
    return pageFrom(
      rows,
      limit,
      (row) => view(rules.row.parse(row)),
      (row) => ['policies', z.guid().parse(row.id)]
    );
  },
});

async function activeRunner({ actor, db, now }: HandlerCtx) {
  if (actor.kind === 'account') {
    const [account] =
      await db`select id from accounts where id=${actor.id} and disabled_at is null for share`;
    if (account) return actor;
  }
  if (actor.kind === 'token') {
    const [live] = await db`select t.id from api_tokens t join accounts a on a.id=t.owner_account_id
      where t.id=${actor.id} and a.disabled_at is null and t.revoked_at is null and t.expires_at>${now()}
      and t.scopes && array['run','admin']::text[] for share of t,a`;
    if (live) return actor;
  }
  throw new PanoptesError('forbidden', 'Use an active account or a local runner.');
}

const evaluate = defineCapability({
  name: 'releases.evaluate',
  title: 'Check a release commit',
  scope: 'run',
  write: true,
  mcp: false,
  description:
    'Evaluate a different full commit under the exact active policy revision. Append a decision and return pass, block or incomplete. No deployment is triggered.',
  input: releaseEvaluation,
  output: releaseSummary,
  async handler(ctx, request) {
    const { db } = ctx;
    const actor = await activeRunner(ctx);
    await lockScope(db, request);
    const rule = await current(db, request);
    if (!rule) throw new PanoptesError('not_found', 'No release policy covers this branch.');
    if (!rule.active || request.version !== rule.version) changed();
    if (rule.baseline_sha === request.commit_sha)
      throw new PanoptesError('invalid_input', 'The candidate must differ from the baseline.');
    const result = await assessRelease(db, rule, request.commit_sha, ctx.now, true);
    const [saved] = await db`insert into release_decisions
      (policy_id,commit_sha,actor_kind,actor_id,checked_at,outcome,introduced,existing,omitted,blocked,evidence,items)
      values (${rule.id},${request.commit_sha},${actor.kind},${actor.id},${result.checked_at},${result.outcome},
        ${result.introduced},${result.existing},${result.omitted},${result.blocked},
        ${db.json(result.evidence)},${db.json(result.items)})
      returning *`;
    return summary(rule, decisions.row.parse(saved), null);
  },
});

async function historical({ db, now }: HandlerCtx, record: Decision) {
  const rule = await ruleById(db, record.policy_id);
  const latest = await current(db, rule);
  if (latest?.id !== rule.id || !latest.active) return summary(rule, record, 'policy');
  const fresh = await assessRelease(db, rule, record.commit_sha, now, false);
  const stale = !isDeepStrictEqual(fresh.evidence, record.evidence)
    ? 'reports'
    : !isDeepStrictEqual(fresh.items, record.items)
      ? 'dispositions'
      : null;
  return summary(rule, record, stale);
}

const history = defineCapability({
  name: 'releases.history',
  title: 'Release decisions',
  scope: 'read',
  write: false,
  description:
    'Read immutable decisions, newest first. Mark decisions stale when a policy, target receipt or relevant disposition changed.',
  input: z.strictObject({
    limit: z.int().min(1).max(8).default(6),
    cursor: cursorSchema(z.tuple([z.literal('history'), z.guid()])).optional(),
  }),
  output: pageSchema(releaseSummary),
  async handler(ctx, { limit, cursor }) {
    const { db } = ctx;
    const rows = await db`select * from release_decisions
      ${cursor ? db`where (checked_at,id)<(select checked_at,id from release_decisions where id=${cursor[1]})` : db``}
      order by checked_at desc,id desc limit ${limit + 1}`;
    const page = pageFrom(
      rows,
      limit,
      (r) => decisions.row.parse(r),
      (r) => ['history', z.guid().parse(r.id)]
    );
    const items = [];
    for (const d of page.items) items.push(await historical(ctx, d));
    return { ...page, items };
  },
});

const get = defineCapability({
  name: 'releases.get',
  title: 'Inspect release decision',
  scope: 'read',
  write: false,
  description:
    'Read one decision, exact receipt IDs and a bounded page of its original comparison with blocking items first.',
  input: z
    .strictObject({
      id: z.guid(),
      limit: z.int().min(1).max(50).default(20),
      cursor: cursorSchema(z.tuple([z.guid(), z.string().regex(/^[1-9][0-9]{0,3}$/)])).optional(),
    })
    .refine((v) => !v.cursor || v.cursor[0] === v.id, 'Use the cursor for this decision.'),
  output: releaseDetails,
  async handler(ctx, { id, limit, cursor }) {
    const { db } = ctx;
    const [row] = await db`select * from release_decisions where id=${id}`;
    if (!row) throw new PanoptesError('not_found', 'No such release decision.');
    const stored = decisions.row.parse(row);
    const start = Number(cursor?.[1] ?? 0);
    const part = stored.items.slice(start, start + limit);
    const names = new Map<string, string>();
    if (part.length) {
      const titleRows = await db<{ finding_id: string; name: string }[]>`
        select e.finding_id,e.name from intake_entries e
        join unnest(${part.map((t) => t.report_id)}::uuid[],${part.map((t) => t.id)}::uuid[]) as p(report_id,finding_id)
          using(report_id,finding_id)`;
      for (const item of titleRows) names.set(item.finding_id, item.name);
    }
    const end = start + part.length;
    return {
      decision: await historical(ctx, stored),
      items: part.map((item) => ({
        ...item,
        name: untrusted(names.get(item.id) ?? 'Reported finding'),
      })),
      next_cursor: end < stored.items.length ? encodeCursor([id, String(end)]) : null,
    };
  },
});
export const releasesCapabilities = [
  preview,
  activate,
  retire,
  policies,
  evaluate,
  history,
  get,
] as const;
