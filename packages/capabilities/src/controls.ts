import { PanoptesError, untrusted } from '@panoptes/core';
import {
  CONTROL_DRILL_OUTCOMES,
  CONTROL_EVIDENCE_KINDS,
  CONTROL_EXPIRING_SOON_DAYS,
  CONTROL_LIMIT,
  CONTROL_NOTE,
  REFERENCE_PATTERN,
  type ControlDrillOutcome,
  type ControlEvidenceKind,
  controlChange,
  controlOwners,
  controlPacket,
  controlRegister,
  controlsRecords,
  controlSaved,
} from '@panoptes/core/controls';
import { z } from 'zod';
import { auditText } from './audit.js';
import { resolveServiceScope } from './compliance-scope.js';
import { evaluateAccessReviewScopeHealth } from './governance-access.js';
import {
  type HandlerCtx,
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { resolveInstallationIdentity } from './installation.js';
import { frameworkMapping } from './reports-coverage.js';

const read = { accountOnly: true, mcp: false, scope: 'read', write: false } as const;
const framework = storedTextSchema(1, 80);
const optionalServiceId = z.guid().toLowerCase().nullable().optional();
const target = { framework, control_id: storedTextSchema(1, 40) };
const revision = {
  ...target,
  service_id: optionalServiceId,
  revision: z.int().min(0).max(2_147_483_647),
};
const slot = z.int().min(1).max(CONTROL_LIMIT);
const note = storedTextSchema(1, 300).refine((v) => v.trim().length > 0 && auditText(v) === v);
const attachment = {
  reference: storedTextSchema(1, 96).refine(
    (v) => REFERENCE_PATTERN.test(v.trim()) && auditText(v) === v
  ),
  summary: note,
  valid_through: z.iso.date(),
  evidence_kind: z.enum(CONTROL_EVIDENCE_KINDS).default('document'),
  evidence_owner_account_id: z.guid().toLowerCase().nullable().optional(),
  drill_outcome: z.enum(CONTROL_DRILL_OUTCOMES).nullable().optional(),
  next_due_date: z.iso.date().nullable().optional(),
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
    service_id,
    evidence_owner_account_id,
    evidence_kind,
    reviewed_at,
    drill_outcome,
    next_due_at,
  } = controlsRecords.control_changes.fromRow(raw);
  return {
    control_id,
    owner_account_id,
    owner_active: raw.owner_active === true,
    evidence_owner_account_id,
    evidence_owner_active: raw.evidence_owner_active === true,
    item: {
      revision,
      slot,
      action,
      at,
      expires_at,
      reference,
      summary,
      review_note,
      service_id,
      evidence_kind,
      reviewed_at,
      drill_outcome,
      next_due_at,
      actor: untrusted(z.string().parse(raw.actor_name)),
      owner: owner_account_id ? untrusted(z.string().parse(raw.owner_name)) : null,
      evidence_owner: evidence_owner_account_id
        ? untrusted(z.string().parse(raw.evidence_owner_name))
        : null,
    },
  };
}

const day = 86_400_000;
const expiringSoonWindowMs = CONTROL_EXPIRING_SOON_DAYS * day;

function evidence(decoded: ReturnType<typeof decode>, now: Date, exposeIds: boolean): Evidence {
  const item = decoded.item;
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
  const expiring_soon =
    status !== 'expired' && expires_at.getTime() - now.getTime() <= expiringSoonWindowMs;
  return {
    ...item,
    reference,
    summary,
    expires_at,
    status,
    evidence_kind: item.evidence_kind,
    evidence_owner_id: exposeIds ? decoded.evidence_owner_account_id : null,
    evidence_owner: item.evidence_owner,
    evidence_owner_active: decoded.evidence_owner_active,
    reviewed_at: item.reviewed_at,
    expiring_soon,
    drill_outcome: item.drill_outcome,
    next_due_at: item.next_due_at,
  };
}

async function latest(
  ctx: HandlerCtx,
  name: string,
  ids: string[],
  now: Date,
  serviceId: string | null,
  exposeIds: boolean
) {
  const { db } = ctx;
  const rows = await db`with latest as (
    select distinct on(control_id,slot) * from control_changes
    where framework=${name}
      and control_id=any(${ids}::text[])
      and service_id is not distinct from ${serviceId}::uuid
    order by control_id,slot,revision desc
   ) select c.*,left(a.display_name,120) as actor_name,
     left(o.display_name,120) as owner_name,
     (o.id is not null and o.disabled_at is null) as owner_active,
     left(eo.display_name,120) as evidence_owner_name,
     (eo.id is not null and eo.disabled_at is null) as evidence_owner_active
   from latest c
   join accounts a on a.id=c.actor_id
   left join accounts o on o.id=c.owner_account_id
   left join accounts eo on eo.id=c.evidence_owner_account_id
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
    } else value.evidence.push(evidence(change, now, exposeIds));
    byId.set(change.control_id, value);
  }
  return byId;
}

function blank(): Omit<Control, 'id' | 'title' | 'area'> {
  return { owner: null, owner_id: null, owner_active: false, revision: 0, evidence: [] };
}

async function snapshot(
  ctx: HandlerCtx,
  name?: string,
  serviceId?: string | null
): Promise<Register> {
  const can_edit = await active(ctx);
  const { frameworks, selected, ids, mappings } = catalog(name);
  const scope = await resolveServiceScope(ctx.db, serviceId ?? null);
  const as_of = ctx.now();
  const [state, accessScopeHealth] = await Promise.all([
    latest(ctx, selected.name, ids, as_of, scope.serviceId, can_edit),
    evaluateAccessReviewScopeHealth(ctx.db, as_of),
  ]);
  return {
    frameworks,
    framework: selected.name,
    can_edit,
    as_of,
    service_scope: {
      mode: scope.mode,
      service_id: scope.serviceId,
      service_name: scope.serviceName === null ? null : untrusted(scope.serviceName),
    },
    empty_scope_warning: accessScopeHealth.empty_scope_warning,
    scope_warnings: accessScopeHealth.scope_warnings,
    not_audit_attestation_notice: CONTROL_NOTE,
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
    'Declared controls in one selected framework (installation-wide or scoped to a single service), current owners, evidence owners, review dates, expiry flags, drill metadata, and the latest five evidence slots. No attachments or third-party checks.',
  input: z.strictObject({
    framework: framework.optional(),
    service_id: optionalServiceId,
  }),
  output: registerView,
  handler: (ctx, input) => snapshot(ctx, input.framework, input.service_id ?? null),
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
    'Ownership and reference changes including the administrator, evidence owner, review date, drill metadata, and note at each revision. Newest changes first.',
  input: z.strictObject({
    ...target,
    service_id: optionalServiceId,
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
    const scope = await resolveServiceScope(db, input.service_id ?? null);
    if (cursor && (cursor[0] !== framework || cursor[1] !== control_id)) return outsideScope();
    const limit = Math.min(input.limit, 25);
    const rows = await db`select c.*,left(a.display_name,120) as actor_name,
     left(o.display_name,120) as owner_name,
     left(eo.display_name,120) as evidence_owner_name
   from control_changes c
   join accounts a on a.id=c.actor_id
   left join accounts o on o.id=c.owner_account_id
   left join accounts eo on eo.id=c.evidence_owner_account_id
   where c.framework=${framework}
     and c.control_id=${control_id}
     and c.service_id is not distinct from ${scope.serviceId}::uuid
     ${cursor ? db`and c.revision<${Number(cursor[2])}` : db``}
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
  const selected =
    input.action === 'assign'
      ? input.owner_account_id
      : input.action === 'submit' || input.action === 'correct'
        ? (input.evidence_owner_account_id ?? null)
        : null;
  await db`select pg_advisory_xact_lock(hashtextextended(${JSON.stringify(['control', input.framework, input.control_id])},0))`;
  const ids = selected ? [...new Set([actor.id, selected])] : [actor.id];
  const accounts =
    await db`select id,role from accounts where id=any(${ids}::uuid[]) and disabled_at is null order by id for share`;
  if (!accounts.some((a) => a.id === actor.id && a.role === 'admin')) return deny();
  if (selected && !accounts.some((a) => a.id === selected))
    throw new PanoptesError('invalid_input', 'Choose an active owner.');
  return actor.id;
}

function expiry(validThrough: string, now: Date) {
  const end = Date.parse(validThrough + 'T00:00:00Z') + day;
  const max = Math.floor(now.getTime() / day) * day + 365 * day;
  if (!Number.isFinite(end) || end <= now.getTime() || end > max)
    throw new PanoptesError('invalid_input', 'Choose a date within the next 365 days.');
  return new Date(end);
}

function optionalFutureDate(rawDate: string | null | undefined, now: Date): Date | null {
  if (!rawDate) return null;
  const targetTs = Date.parse(rawDate + 'T00:00:00Z') + day;
  const max = Math.floor(now.getTime() / day) * day + 730 * day;
  if (!Number.isFinite(targetTs) || targetTs < now.getTime() || targetTs > max) {
    throw new PanoptesError('invalid_input', 'Choose a next due date within the next 730 days.');
  }
  return new Date(targetTs);
}

const update = defineCapability({
  ...read,
  scope: 'admin',
  write: true,
  name: 'controls.update',
  title: 'Record a control change',
  description:
    'Assign an owner, submit or correct a short reference (optionally scoped to a service with evidence kind, evidence owner, drill outcome, and next due date), approve, request changes or expire it. Each signed-in decision appends a new revision.',
  input: edit,
  output: controlSaved,
  async handler(ctx, input) {
    const { framework, control_id, action } = input;
    catalog(framework, control_id);
    const scope = await resolveServiceScope(ctx.db, input.service_id ?? null, {
      requireActive: true,
    });
    const actor = await operator(ctx, input);
    const now = ctx.now();
    const current =
      (await latest(ctx, framework, [control_id], now, scope.serviceId, true)).get(control_id) ??
      blank();
    if (current.revision !== input.revision) return changed();
    const [maxRevRow] = await ctx.db<{ rev: number }[]>`
      select coalesce(max(revision), 0)::int as rev
      from control_changes
      where framework=${framework} and control_id=${control_id}`;
    const revision = Math.max(current.revision, maxRevRow?.rev ?? 0) + 1;
    let number = 0;
    let owner: string | null = null,
      reference: string | null = null,
      summary: string | null = null,
      reason: string | null = null;
    let end: Date | null = null;
    let evidenceOwner: string | null = null;
    let evidenceKind: ControlEvidenceKind = 'document';
    let reviewedAt: Date | null = null;
    let drillOutcome: ControlDrillOutcome | null = null;
    let nextDueAt: Date | null = null;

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
      evidenceKind = input.evidence_kind;
      evidenceOwner =
        input.evidence_owner_account_id !== undefined
          ? input.evidence_owner_account_id
          : (prior?.evidence_owner_id ?? null);
      drillOutcome =
        input.drill_outcome !== undefined
          ? input.drill_outcome
          : evidenceKind === 'drill'
            ? (prior?.drill_outcome ?? null)
            : null;
      if (drillOutcome !== null && evidenceKind !== 'drill') {
        throw new PanoptesError(
          'invalid_input',
          'Drill outcome may only be recorded when evidence_kind is drill.'
        );
      }
      nextDueAt =
        input.next_due_date !== undefined
          ? optionalFutureDate(input.next_due_date, now)
          : (prior?.next_due_at ?? null);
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
        prior.expires_at.getTime() === end.getTime() &&
        prior.evidence_kind === evidenceKind &&
        prior.evidence_owner_id === evidenceOwner &&
        prior.drill_outcome === drillOutcome &&
        (prior.next_due_at?.getTime() ?? null) === (nextDueAt?.getTime() ?? null)
      )
        throw new PanoptesError(
          'invalid_input',
          'Change the reference, description, metadata or validity date.'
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
      evidenceKind = prior.evidence_kind;
      evidenceOwner = prior.evidence_owner_id;
      drillOutcome = prior.drill_outcome;
      nextDueAt = prior.next_due_at;
      reviewedAt = action === 'approve' || action === 'return' ? now : prior.reviewed_at;
    }
    await ctx.db`insert into control_changes(framework,control_id,revision,slot,action,actor_id,
     owner_account_id,reference,summary,review_note,expires_at,at,
     service_id,evidence_owner_account_id,evidence_kind,reviewed_at,drill_outcome,next_due_at)
     values(${framework},${control_id},${revision},${number},${action},${actor},${owner},${reference},${summary},${reason},${end},${now},
     ${scope.serviceId},${evidenceOwner},${evidenceKind},${reviewedAt},${drillOutcome},${nextDueAt})`;
    return { revision };
  },
});

const packet = defineCapability({
  ...read,
  name: 'controls.packet',
  title: 'Download a control evidence packet',
  description:
    'Current evidence, owners, review dates, expiry status, and drill metadata for every declared control in the requested framework (installation-wide or service-scoped). Excludes account identifiers and prior revisions.',
  input: z.strictObject({ framework, service_id: optionalServiceId }),
  output: controlPacket,
  async handler(ctx, input) {
    const data = await snapshot(ctx, input.framework, input.service_id ?? null);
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
        evidence_kind: r.evidence_kind,
        evidence_owner: r.evidence_owner?.text ?? null,
        evidence_owner_active: r.evidence_owner_active,
        reference: r.reference.text,
        summary: r.summary.text,
        status: r.status,
        reviewed_at: r.reviewed_at,
        expires_at: r.expires_at,
        expiring_soon: r.expiring_soon,
        drill_outcome: r.drill_outcome,
        next_due_at: r.next_due_at,
        last_action: r.action,
        changed_by: r.actor.text,
        at: r.at,
        review_note: r.review_note?.text ?? null,
      })),
    }));
    const installation = resolveInstallationIdentity(ctx.env);
    const json = JSON.stringify(
      {
        format: 'control-evidence-v1',
        installation,
        framework: data.framework,
        as_of: data.as_of,
        scope_mode: data.service_scope.mode,
        service_name: data.service_scope.service_name?.text ?? null,
        empty_scope_warning: data.empty_scope_warning,
        scope_warnings: data.scope_warnings,
        scope: CONTROL_NOTE,
        not_audit_attestation_notice: CONTROL_NOTE,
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
