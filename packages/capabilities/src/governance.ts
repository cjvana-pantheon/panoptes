import { createHash } from 'node:crypto';
import {
  DATA_CLASSES,
  PanoptesError,
  REVIEW_KINDS,
  governanceReviewFromRow,
  governanceReviewSchema,
  type GovernanceReview,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import {
  type HandlerCtx,
  cursorBigintPart,
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import {
  accessInventory,
  changed,
  grantKinds,
  grantMetadata,
  policyInput,
  policyView,
  readScope,
  requireReviewer,
  writeScope,
} from './governance-access.js';
import { dataInventory, dataMetadata } from './governance-data.js';

const dayMs = 86_400_000;
const digest = z.string().regex(/^[a-f0-9]{64}$/);
function key(...parts: unknown[]) {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}
const itemRef = { id: digest, revision: digest, review: governanceReviewSchema.nullable() };
const accessStates = ['unreviewed', 'changed', 'expired', 'kept', 'remove_requested'] as const;
const dataStates = ['automatic', 'marked', 'changed'] as const;
const grant = grantMetadata.extend({
  ...itemRef,
  status: z.enum(accessStates),
  due_at: z.date().nullable(),
});
const label = dataMetadata.extend({
  ...itemRef,
  status: z.enum(dataStates),
  data_class: z.enum(DATA_CLASSES),
});
const paging = {
  q: storedTextSchema(1, 200).optional(),
  limit: pageLimitSchema,
  cursor: cursorSchema(z.tuple([digest, digest])).optional(),
};
const totals = { snapshot: digest, total: z.int(), matching: z.int(), invalid: z.int() };
const decision = {
  id: digest,
  revision: digest,
  reason: storedTextSchema(1, 1000).refine(
    (raw) => raw.trim().length > 0 && auditText(raw) === raw
  ),
};
const manual = { scope: 'admin', write: true, accountOnly: true, mcp: false } as const;

type Kind = GovernanceReview['kind'];
type Subject = { id: string; material: string };
async function priorDecisions(ctx: HandlerCtx, kind: Kind, subjects: Subject[]) {
  const reviews = new Map<string, GovernanceReview>();
  if (!subjects.length) return reviews;
  const rows = await ctx.db`select distinct on (subject) * from governance_reviews
    where kind=${kind} and subject=any(${subjects.map((s) => s.id)}::text[]) order by subject,id desc`;
  for (const raw of rows) {
    const previous = governanceReviewFromRow(raw);
    reviews.set(previous.subject, previous);
  }
  return reviews;
}

function needsReview(state: (typeof accessStates)[number]) {
  return state === 'unreviewed' || state === 'changed' || state === 'expired';
}

async function grants(ctx: HandlerCtx) {
  const { items, summary } = await accessInventory(ctx);
  const active = items.map(({ metadata, groups, projects }) => {
    const id = key('access', metadata.kind, metadata.identity_id);
    // A new role or group invalidates the previous review. Ordinary activity,
    // display metadata and the order of a set of permissions do not.
    const material = key(
      id,
      metadata.created_at,
      metadata.expires_at,
      metadata.role,
      metadata.team_admin,
      metadata.audience,
      metadata.scopes,
      groups,
      projects
    );
    return { id, material, metadata };
  });
  const prior = await priorDecisions(ctx, 'grant', active);
  const now = ctx.now();
  const entries = active.map(({ id, material, metadata }) => {
    const review = prior.get(id) ?? null;
    const revision = key(material, review?.id, summary.policy.version);
    const modified = review !== null && review.revision !== material;
    const end =
      review?.expires_at && !modified
        ? new Date(
            Math.min(
              review.expires_at.getTime(),
              review.reviewed_at.getTime() + dayMs * summary.policy.review_days
            )
          )
        : null;
    const status: z.output<typeof grant>['status'] = !review
      ? 'unreviewed'
      : modified
        ? 'changed'
        : review.decision === 'remove_requested'
          ? 'remove_requested'
          : end && end > now
            ? 'kept'
            : 'expired';
    const expiry = new Date(
      Math.min(
        now.getTime() + dayMs * summary.policy.review_days,
        metadata.expires_at?.getTime() ?? Infinity
      )
    );
    return { material, expiry, item: { ...metadata, id, revision, review, status, due_at: end } };
  });
  return { entries, summary };
}

async function classes(ctx: HandlerCtx) {
  const { items, summary } = await dataInventory(ctx.db);
  const active = items.map(({ metadata, shape }) => {
    const id = key('field', metadata.asset_id, metadata.column?.text);
    const material = key(
      id,
      metadata.asset_key.text,
      metadata.table.text,
      metadata.type?.text,
      shape
    );
    return { id, metadata, material };
  });
  const prior = await priorDecisions(ctx, 'data', active);
  const entries = active.map(({ id, metadata, material }) => {
    const review = prior.get(id) ?? null;
    const revision = key(material, review?.id);
    const status: z.output<typeof label>['status'] =
      !review || review.decision === 'automatic'
        ? 'automatic'
        : review.revision === material
          ? 'marked'
          : 'changed';
    const data_class =
      status === 'marked' ? z.enum(DATA_CLASSES).parse(review?.decision) : metadata.suggested;
    return {
      material,
      expiry: null,
      item: { ...metadata, id, revision, review, status, data_class },
    };
  });
  return { entries, summary };
}

function includes(query: string | undefined, values: (string | null | undefined)[]) {
  return !query || values.some((value) => value?.toLowerCase().includes(query.toLowerCase()));
}

// Bind the cursor to the filtered contents and coverage summary. Never join
// different versions of the same review into an apparently complete download.
function page<T extends { id: string }>(
  rows: T[],
  summary: object,
  input: { limit: number; cursor?: [string, string] | undefined }
) {
  const state = createHash('sha256').update(JSON.stringify(summary));
  for (const row of rows) state.update(JSON.stringify(row));
  const snapshot = state.digest('hex');
  const after = input.cursor;
  const start = after ? rows.findIndex((row) => row.id === after[1]) + 1 : 0;
  if (after && (after[0] !== snapshot || start === 0)) return changed();
  return {
    ...pageFrom(
      rows.slice(start, start + input.limit + 1),
      input.limit,
      (row) => row,
      (row) => [snapshot, row.id]
    ),
    snapshot,
    matching: rows.length,
  };
}

export const governanceScopeGet = defineCapability({
  name: 'governance.scope_get',
  title: 'Read access review settings',
  description:
    'Returns the review interval, selected record count, active in-scope subject count, and explicit empty-scope warnings when zero active identities are in scope. Selected IDs are visible to a signed-in administrator.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: policyView,
  handler: readScope,
});
export const governanceScopeSet = defineCapability({
  name: 'governance.scope_set',
  title: 'Set access review scope',
  description:
    'Confirm a list of internal identity record IDs and a review interval. Provide the current settings version to prevent overwriting another administrator.',
  ...manual,
  input: policyInput,
  output: policyView,
  handler: writeScope,
});

export const governanceGrants = defineCapability({
  name: 'governance.grants',
  title: 'Review internal access',
  description:
    'Show only the selected active users and API key records. Includes assigned permissions, deadlines, the latest review, and explicit empty_scope_warning / scope_warnings when zero active subjects are in scope. Inactive and invalid counts identify omissions.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    ...paging,
    kind: z.enum(grantKinds).optional(),
    status: z.enum(['due', ...accessStates]).optional(),
  }),
  output: pageSchema(grant).extend({
    ...totals,
    policy: policyView,
    configured: z.boolean(),
    unconfigured_reason: z.string().nullable(),
    export_enabled: z.boolean(),
    export_disabled_reason: z.string().nullable(),
    due: z.int(),
    removals: z.int(),
    excluded: z.int(),
    empty_scope_warning: z.boolean(),
    scope_warnings: z.array(z.string()),
  }),
  async handler(ctx, input) {
    const { entries, summary } = await grants(ctx);
    const all = entries.map((e) => e.item);
    const subset = all.filter(
      (row) =>
        (!input.kind || row.kind === input.kind) &&
        (!input.status ||
          (input.status === 'due' ? needsReview(row.status) : row.status === input.status)) &&
        includes(input.q, [
          row.identity_id,
          row.role?.text,
          row.plan?.text,
          row.audience?.text,
          ...row.scopes.map((s) => s.text),
        ])
    );
    const configured = summary.policy.configured;
    const unconfigured_reason = summary.policy.unconfigured_reason;
    const export_enabled = subset.length > 0;
    const export_disabled_reason = export_enabled
      ? null
      : !configured
        ? 'Export is disabled because 0 identities are selected in the access review scope.'
        : all.length === 0
          ? 'Export is disabled because none of the selected identities are currently active.'
          : 'Export is disabled because no active review records match the current filters.';
    const result = {
      ...summary,
      configured,
      unconfigured_reason,
      export_enabled,
      export_disabled_reason,
      total: all.length,
      due: all.filter((r) => needsReview(r.status)).length,
      removals: all.filter((r) => r.status === 'remove_requested').length,
      empty_scope_warning: summary.policy.empty_scope_warning,
      scope_warnings: summary.policy.scope_warnings,
    };
    return { ...result, ...page(subset, result, input) };
  },
});

export const governanceData = defineCapability({
  name: 'governance.data',
  title: 'Review declared data classes',
  description:
    'List database object assets and their declared columns with suggestions based on names and types. Labels describe metadata only. No table rows are read.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    ...paging,
    status: z.enum(dataStates).optional(),
    data_class: z.enum(DATA_CLASSES).optional(),
  }),
  output: pageSchema(label).extend({
    ...totals,
    export_enabled: z.boolean(),
    export_disabled_reason: z.string().nullable(),
    partial: z.boolean(),
    clipped: z.int(),
    names_only: z.int(),
    counts: z.array(z.object({ data_class: z.enum(DATA_CLASSES), count: z.int() })),
  }),
  async handler(ctx, input) {
    const { entries, summary } = await classes(ctx);
    const all = entries.map((e) => e.item);
    const subset = all.filter(
      (r) =>
        (!input.status || r.status === input.status) &&
        (!input.data_class || r.data_class === input.data_class) &&
        includes(input.q, [r.table.text, r.column?.text, r.type?.text, r.asset_key.text])
    );
    const counts = DATA_CLASSES.map((data_class) => ({
      data_class,
      count: all.filter((r) => r.data_class === data_class).length,
    }));
    const export_enabled = subset.length > 0;
    const export_disabled_reason = export_enabled
      ? null
      : all.length === 0
        ? 'Export is disabled because no database object assets have been imported for data classification.'
        : 'Export is disabled because no data classification records match the current filters.';
    const result = {
      ...summary,
      export_enabled,
      export_disabled_reason,
      total: all.length,
      counts,
    };
    return { ...result, ...page(subset, result, input) };
  },
});

async function current(ctx: HandlerCtx, kind: Kind, id: string) {
  const queue = kind === 'grant' ? await grants(ctx) : await classes(ctx);
  return queue.entries.find((entry) => entry.item.id === id);
}

async function decide(
  ctx: HandlerCtx,
  kind: Kind,
  input: { id: string; revision: string; decision: GovernanceReview['decision']; reason: string }
) {
  const reviewer = await requireReviewer(ctx);
  const subject = await current(ctx, kind, input.id);
  if (!subject || subject.item.revision !== input.revision) return changed();
  const at = ctx.now();
  if (subject.expiry && subject.expiry <= at) return changed();
  const [record] = await ctx.db`
   insert into governance_reviews(kind,subject,revision,decision,reason,reviewer_id,reviewed_at,expires_at)
    values (${kind},${input.id},${subject.material},${input.decision},${input.reason.trim()},${reviewer},${at},${subject.expiry})
    returning *`;
  return governanceReviewFromRow(record);
}

export const governanceAttest = defineCapability({
  name: 'governance.attest',
  title: 'Record an access decision',
  description:
    'Record keep or remove_requested and a reason against a current access revision. Removal requests are local follow-up records and never revoke privileges.',
  ...manual,
  input: z.strictObject({ ...decision, decision: z.enum(['keep', 'remove_requested']) }),
  output: governanceReviewSchema,
  handler: (ctx, input) => decide(ctx, 'grant', input),
});
export const governanceClassify = defineCapability({
  name: 'governance.classify',
  title: 'Assign a data class',
  description:
    'Record a reasoned label for a table or column. Choose automatic to restore the name and type rule.',
  ...manual,
  input: z.strictObject({ ...decision, decision: z.enum(['automatic', ...DATA_CLASSES]) }),
  output: governanceReviewSchema,
  handler: (ctx, input) => decide(ctx, 'data', input),
});
export const governanceHistory = defineCapability({
  name: 'governance.history',
  title: 'Read decision history',
  description:
    'Show decisions, reasons and reviewer identifiers for a currently selected record or active data item, newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    kind: z.enum(REVIEW_KINDS),
    id: digest,
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorBigintPart])).optional(),
  }),
  output: pageSchema(governanceReviewSchema),
  async handler(ctx, input) {
    if (!(await current(ctx, input.kind, input.id)))
      throw new PanoptesError('not_found', 'The item is outside this review');
    const { db } = ctx;
    const records = await db`
      select * from governance_reviews where kind=${input.kind} and subject=${input.id}
      ${input.cursor ? db`and id < ${input.cursor[0]}::bigint` : db``}
      order by id desc limit ${input.limit + 1}`;
    return pageFrom(
      records.map(governanceReviewFromRow),
      input.limit,
      (row) => row,
      (row) => [row.id]
    );
  },
});

export const governanceCapabilities = [
  governanceScopeGet,
  governanceScopeSet,
  governanceGrants,
  governanceAttest,
  governanceData,
  governanceClassify,
  governanceHistory,
] as const;
