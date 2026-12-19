import { PanoptesError, untrusted } from '@panoptes/core';
import {
  CONTROL_LIMIT,
  CONTROL_NOTE,
  REFERENCE_PATTERN,
  controlChange,
  controlOwners,
  controlPacket,
  controlRegister,
  controlsRecords,
  controlSaved,
} from '@panoptes/core/controls';
import { z } from 'zod';
import { auditText } from './audit.js';
import {
  type HandlerCtx,
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { frameworkMapping } from './reports-coverage.js';

const read = { accountOnly: true, mcp: false, scope: 'read', write: false } as const;
const framework = storedTextSchema(1, 80);
const target = { framework, control_id: storedTextSchema(1, 40) };
const revision = { ...target, revision: z.int().min(0).max(2_147_483_647) };
const slot = z.int().min(1).max(CONTROL_LIMIT);
const note = storedTextSchema(1, 300).refine((v) => v.trim().length > 0 && auditText(v) === v);
const attachment = {
  reference: storedTextSchema(1, 96).refine(
    (v) => REFERENCE_PATTERN.test(v.trim()) && auditText(v) === v
  ),
  summary: note,
  valid_through: z.iso.date(),
};
const edit = z.discriminatedUnion('action', [
  z.strictObject({
    ...revision,
    action: z.literal('assign'),
    owner_account_id: z.guid().toLowerCase().nullable(),
  }),
  z.strictObject({ ...revision, action: z.literal('submit'), ...attachment }),
  z.strictObject({ ...revision, action: z.literal('correct'), slot, ...attachment }),
  z.strictObject({
    ...revision,
    action: z.enum(['approve', 'return', 'expire']),
    slot,
    review_note: note,
  }),
]);
const changeView = controlChange(z.date());
const registerView = controlRegister(z.date());
type Register = z.output<typeof registerView>;
type Control = Register['controls'][number];
type Evidence = Control['evidence'][number];

function changed(): never {
  throw new PanoptesError('conflict', 'Refresh the control before making another decision.');
}
function outsideScope(): never {
  throw new PanoptesError('invalid_input', 'Choose a declared framework and control.');
}
function deny(): never {
  throw new PanoptesError('forbidden', 'An active account with the required role is needed.');
}

function catalog(name?: string, id?: string) {
  const { frameworks, mappings } = frameworkMapping();
  const selected = name === undefined ? frameworks[0] : frameworks.find((f) => f.name === name);
  if (!selected || (id !== undefined && !selected.controls.some((c) => c.id === id)))
    return outsideScope();
  const ids = selected.controls.map((c) => c.id);
  if (!ids.length || ids.length > 100 || new Set(ids).size !== ids.length)
    throw new Error('Invalid control map');
  return { frameworks: frameworks.map((f) => f.name), selected, ids, mappings };
}

async function active(ctx: HandlerCtx) {
  if (ctx.actor.kind !== 'account') return deny();
  const [operator] =
    await ctx.db`select role from accounts where id=${ctx.actor.id} and disabled_at is null`;
  if (!operator) return deny();
  return operator.role === 'admin' && ctx.actor.scopes.includes('admin');
}

function decode(raw: Record<string, unknown>) {
  const {
    revision,
    slot,
    action,
    at,
    expires_at,
    reference,
    summary,
    review_note,
    owner_account_id,
    control_id,
  } = controlsRecords.control_changes.fromRow(raw);
  return {
    control_id,
    owner_account_id,
    owner_active: raw.owner_active === true,
    item: {
      revision,
      slot,
      action,
      at,
      expires_at,
      reference,
      summary,
      review_note,
      actor: untrusted(z.string().parse(raw.actor_name)),
      owner: owner_account_id ? untrusted(z.string().parse(raw.owner_name)) : null,
    },
  };
}

function evidence(item: z.output<typeof changeView>, now: Date): Evidence {
  const { expires_at, reference, summary } = item;
  if (!expires_at || !reference || !summary) throw new Error('Incomplete evidence record');
  const status =
    expires_at <= now || item.action === 'expire'
      ? 'expired'
      : item.action === 'approve'
        ? 'approved'
        : item.action === 'return'
          ? 'changes'
          : 'pending';
  return { ...item, reference, summary, expires_at, status };
}

async function latest(ctx: HandlerCtx, name: string, ids: string[], now: Date) {
  const { db } = ctx;
  const rows = await db`with latest as (
    select distinct on(control_id,slot) * from control_changes
    where framework=${name} and control_id=any(${ids}::text[])
    order by control_id,slot,revision desc
   ) select c.*,left(a.display_name,120) as actor_name,left(o.display_name,120) as owner_name,
     (o.id is not null and o.disabled_at is null) as owner_active
   from latest c join accounts a on a.id=c.actor_id left join accounts o on o.id=c.owner_account_id
   order by c.control_id,c.slot`;
  const byId = new Map<string, Omit<Control, 'id' | 'title' | 'area'>>();
  for (const raw of rows) {
    const change = decode(raw);
    const value = byId.get(change.control_id) ?? blank();
    value.revision = Math.max(value.revision, change.item.revision);
    if (change.item.slot === 0) {
      value.owner_id = change.owner_account_id;
      value.owner = change.item.owner;
      value.owner_active = change.owner_active;
    } else value.evidence.push(evidence(change.item, now));
    byId.set(change.control_id, value);
  }
  return byId;
}

function blank(): Omit<Control, 'id' | 'title' | 'area'> {
  return { owner: null, owner_id: null, owner_active: false, revision: 0, evidence: [] };
}

async function snapshot(ctx: HandlerCtx, name?: string): Promise<Register> {
  const can_edit = await active(ctx);
  const { frameworks, selected, ids, mappings } = catalog(name);
  const as_of = ctx.now();
  const state = await latest(ctx, selected.name, ids, as_of);
  return {
    frameworks,
    framework: selected.name,
    can_edit,
    as_of,
    controls: selected.controls.map((c) => {
      const values = state.get(c.id) ?? blank();
      return {
        ...c,
        ...values,
        owner_id: can_edit ? values.owner_id : null,
        area: mappings.find((m) => m.ids.includes(c.id))?.family ?? null,
      };
    }),
  };
}

export const controlsRegister = defineCapability({
  ...read,
  name: 'controls.register',
  title: 'Read the control register',
  description:
    'Declared controls in one selected framework, current owners and the latest five evidence slots. No attachments or third-party checks.',
  input: z.strictObject({ framework: framework.optional() }),
  output: registerView,
  handler: (ctx, input) => snapshot(ctx, input.framework),
});

const owners = defineCapability({
  ...read,
  scope: 'admin',
  name: 'controls.owners',
  title: 'Find control owners',
  description:
    'Find active accounts by literal display name. Returns up to 25 candidates and whether the search needs narrowing.',
  input: z.strictObject({ search: storedTextSchema(0, 120).default('') }),
  output: controlOwners,
  async handler(ctx, { search }) {
    if (!(await active(ctx))) return deny();
    const rows =
      await ctx.db`select id,left(display_name,120) as name from accounts where disabled_at is null
   and strpos(lower(display_name),lower(${search.trim()}))>0 order by display_name,id limit 26`;
    return {
      items: rows
        .slice(0, 25)
        .map((r) => ({ id: z.guid().parse(r.id), name: untrusted(z.string().parse(r.name)) })),
      more: rows.length === 26,
    };
  },
});

export const controlsHistory = defineCapability({
  ...read,
  name: 'controls.history',
  title: 'Read control history',
  description:
    'Ownership and reference changes including the administrator and note at each revision. Newest changes first.',
  input: z.strictObject({
    ...target,
    limit: pageLimitSchema,
    cursor: cursorSchema(
      z.tuple([
        framework,
        target.control_id,
        z
          .string()
          .regex(/^[1-9][0-9]{0,9}$/)
          .refine((n) => Number(n) <= 2147483647),
      ])
    ).optional(),
  }),
  output: pageSchema(changeView),
  async handler(ctx, input) {
    await active(ctx);
    const { db } = ctx;
    const { framework, control_id, cursor } = input;
    catalog(framework, control_id);
    if (cursor && (cursor[0] !== framework || cursor[1] !== control_id)) return outsideScope();
    const limit = Math.min(input.limit, 25);
    const rows =
      await db`select c.*,left(a.display_name,120) as actor_name,left(o.display_name,120) as owner_name
   from control_changes c join accounts a on a.id=c.actor_id left join accounts o on o.id=c.owner_account_id
   where c.framework=${framework} and c.control_id=${control_id} ${cursor ? db`and c.revision<${Number(cursor[2])}` : db``}
   order by c.revision desc limit ${limit + 1}`;
    return pageFrom(
      rows.map((r) => decode(r).item),
      limit,
      (r) => r,
      (r) => [framework, control_id, String(r.revision)]
    );
  },
});

// Hold one control lock through the permission recheck, revision check and
// append. Account locks follow the same order as people.update.
async function operator(ctx: HandlerCtx, input: z.output<typeof edit>) {
  const { actor, db } = ctx;
  if (actor.kind !== 'account') return deny();
  const selected = input.action === 'assign' ? input.owner_account_id : null;
  await db`select pg_advisory_xact_lock(hashtextextended(${JSON.stringify(['control', input.framework, input.control_id])},0))`;
  const ids = selected ? [actor.id, selected] : [actor.id];
  const accounts =
    await db`select id,role from accounts where id=any(${ids}::uuid[]) and disabled_at is null order by id for share`;
  if (!accounts.some((a) => a.id === actor.id && a.role === 'admin')) return deny();
  if (selected && !accounts.some((a) => a.id === selected))
    throw new PanoptesError('invalid_input', 'Choose an active owner.');
  return actor.id;
}

const day = 86_400_000;
function expiry(validThrough: string, now: Date) {
  const end = Date.parse(validThrough + 'T00:00:00Z') + day;
  const max = Math.floor(now.getTime() / day) * day + 365 * day;
  if (!Number.isFinite(end) || end <= now.getTime() || end > max)
    throw new PanoptesError('invalid_input', 'Choose a date within the next 365 days.');
  return new Date(end);
}

const update = defineCapability({
  ...read,
  scope: 'admin',
  write: true,
  name: 'controls.update',
  title: 'Record a control change',
  description:
    'Assign an owner, submit or correct a short reference, approve, request changes or expire it. Each signed-in decision appends a new revision.',
  input: edit,
  output: controlSaved,
  async handler(ctx, input) {
    const { framework, control_id, action } = input;
    catalog(framework, control_id);
    const actor = await operator(ctx, input);
    const now = ctx.now();
    const current = (await latest(ctx, framework, [control_id], now)).get(control_id) ?? blank();
    if (current.revision !== input.revision) return changed();
    const revision = current.revision + 1;
    let number = 0;
    let owner: string | null = null,
      reference: string | null = null,
      summary: string | null = null,
      reason: string | null = null;
    let end: Date | null = null;
    if (action === 'assign') {
      owner = input.owner_account_id;
      if (owner === current.owner_id) return changed();
    } else if (action === 'submit' || action === 'correct') {
      const prior =
        action === 'correct' ? current.evidence.find((r) => r.slot === input.slot) : undefined;
      if (action === 'correct' && !prior) return changed();
      number = prior?.slot ?? current.evidence.length + 1;
      if (number > CONTROL_LIMIT) return changed();
      reference = input.reference.trim();
      summary = input.summary.trim();
      end = expiry(input.valid_through, now);
      const normalized = reference.toLowerCase();
      if (
        current.evidence.some(
          (r) => r.slot !== number && r.reference.text.toLowerCase() === normalized
        )
      )
        throw new PanoptesError('invalid_input', 'The control already has this reference.');
      if (
        prior &&
        prior.reference.text === reference &&
        prior.summary.text === summary &&
        prior.expires_at.getTime() === end.getTime()
      )
        throw new PanoptesError(
          'invalid_input',
          'Change the reference, description or validity date.'
        );
    } else {
      const prior = current.evidence.find((r) => r.slot === input.slot);
      if (
        !prior ||
        prior.status === 'expired' ||
        (action === 'approve' && prior.status !== 'pending') ||
        (action === 'return' && prior.status === 'changes')
      )
        return changed();
      number = input.slot;
      reference = prior.reference.text;
      summary = prior.summary.text;
      reason = input.review_note.trim();
      end = action === 'expire' ? now : prior.expires_at;
    }
    await ctx.db`insert into control_changes(framework,control_id,revision,slot,action,actor_id,
   owner_account_id,reference,summary,review_note,expires_at,at)
   values(${framework},${control_id},${revision},${number},${action},${actor},${owner},${reference},${summary},${reason},${end},${now})`;
    return { revision };
  },
});

const packet = defineCapability({
  ...read,
  name: 'controls.packet',
  title: 'Download a control evidence packet',
  description:
    'Current evidence and owner display names for every declared control in the requested framework. Excludes account identifiers and prior revisions.',
  input: z.strictObject({ framework }),
  output: controlPacket,
  async handler(ctx, input) {
    const data = await snapshot(ctx, input.framework);
    const controls = data.controls.map((c) => ({
      id: c.id,
      title: c.title,
      area: c.area,
      revision: c.revision,
      owner: c.owner?.text ?? null,
      owner_active: c.owner_active,
      evidence: c.evidence.map((r) => ({
        slot: r.slot,
        revision: r.revision,
        reference: r.reference.text,
        summary: r.summary.text,
        status: r.status,
        expires_at: r.expires_at,
        last_action: r.action,
        changed_by: r.actor.text,
        at: r.at,
        review_note: r.review_note?.text ?? null,
      })),
    }));
    const json = JSON.stringify(
      {
        format: 'control-evidence-v1',
        framework: data.framework,
        as_of: data.as_of,
        scope: CONTROL_NOTE,
        controls,
      },
      null,
      2
    );
    return { json: untrusted(json), day: data.as_of.toISOString().slice(0, 10) };
  },
});

export const controlsCapabilities = [
  controlsRegister,
  owners,
  controlsHistory,
  update,
  packet,
] as const;
