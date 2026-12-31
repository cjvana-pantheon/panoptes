// Case forensic evidence preservation deadlines, active cloud-resource maintenance holds,
// and dependency-ordered credential containment plans.
import {
  ASSET_HOLD_KINDS,
  CONTAINMENT_PHASES,
  CONTAINMENT_STEP_STATUSES,
  EVIDENCE_PRESERVATION_STATUSES,
  EVIDENCE_SOURCE_KINDS,
  PanoptesError,
  caseAssetHoldFromRow,
  caseAssetHoldSchema,
  caseContainmentStepFromRow,
  caseContainmentStepSchema,
  caseEvidencePreservationFromRow,
  caseEvidencePreservationSchema,
  evaluateContainmentReadiness,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import { CASE_NOTES_LIMIT } from './cases.js';
import { type Actor, defineCapability, storedTextSchema } from './define.js';
import { isoTimeSchema } from './events.js';
import { isLive } from './fleet-shared.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const MAX_RETENTION_DAYS = 3650;
const MAX_HOLD_DAYS = 365;
const EXPIRING_SOON_HOURS = 72;
const REMINDED_CASES = 50;
const REMINDED_ITEMS = 20;
const SOURCE_LABELS: Record<(typeof EVIDENCE_SOURCE_KINDS)[number], string> = {
  cdn_logs: 'CDN logs',
  idp_logs: 'Identity provider logs',
  cloud_audit_logs: 'Cloud audit logs',
  host_disk_snapshot: 'Host disk snapshot',
  database_backup: 'Database backup',
  application_logs: 'Application logs',
  other: 'Other evidence',
};

const trimmedText = (min: number, max: number) =>
  storedTextSchema(min, max).refine((v) => v.trim().length >= min, {
    message: `must contain at least ${min} non-whitespace character(s)`,
  });

async function lockCase(
  db: TransactionSql,
  caseId: string,
  options: { readonly allowClosed?: boolean } = {}
): Promise<{ readonly id: string; readonly status: string }> {
  const [row] = await db<{ id: string; status: string }[]>`
    select id, status from cases where id = ${caseId}::uuid for update`;
  if (!row) throw new PanoptesError('not_found', 'case not found');
  if (!options.allowClosed && row.status === 'closed') {
    throw new PanoptesError('conflict', 'cannot modify forensic plans on a closed case');
  }
  return row;
}

async function assertActiveAccount(
  db: TransactionSql,
  actor: Actor,
  requireAdmin = false
): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [acct] = await db<{ active: boolean; is_admin: boolean }[]>`
    select disabled_at is null as active, role = 'admin' as is_admin
    from accounts
    where id = ${actorId}
    for share`;
  if (actorId === null || acct?.active !== true) {
    throw new PanoptesError('forbidden', 'active signed-in account required');
  }
  if (requireAdmin && !acct.is_admin) {
    throw new PanoptesError('forbidden', 'administrator access required');
  }
  return actorId;
}

function validateBoundedDate(
  parsed: Date,
  now: Date,
  options: {
    readonly requireFuture: boolean;
    readonly maxFutureDays: number;
    readonly label: string;
  }
): Date {
  if (!Number.isFinite(parsed.getTime()) || parsed.getUTCFullYear() < 1970) {
    throw new PanoptesError(
      'invalid_input',
      `${options.label} must be a valid ISO timestamp in or after 1970 UTC`
    );
  }
  if (options.requireFuture && parsed.getTime() <= now.getTime()) {
    throw new PanoptesError('invalid_input', `${options.label} must be in the future`);
  }
  if (parsed.getTime() - now.getTime() > options.maxFutureDays * DAY_MS) {
    throw new PanoptesError(
      'invalid_input',
      `${options.label} cannot be more than ${options.maxFutureDays} days in the future`
    );
  }
  return parsed;
}

export const casesPreservationUpsert = defineCapability({
  name: 'cases.preservation_upsert',
  title: 'Track or update a forensic evidence preservation item',
  description:
    'Records an evidence source (CDN logs, IdP logs, cloud audit logs, VM disk snapshots, or ' +
    'database backups) with its retention expiry deadline, archive reference, and SHA-256 digest ' +
    'for an open incident case. Verifying an item, or changing a verified one, requires a ' +
    'signed-in account; omitting optional fields on update, status included, preserves stored ' +
    'values while passing null clears them. Changing the archive, digest or time window of a ' +
    'verified item also requires a status. A new item starts as requested.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    case_id: z.guid(),
    source_kind: z.enum(EVIDENCE_SOURCE_KINDS),
    source_ref: trimmedText(1, 300),
    window_start: isoTimeSchema.nullable().optional(),
    window_end: isoTimeSchema.nullable().optional(),
    retention_expires_at: isoTimeSchema,
    status: z.enum(EVIDENCE_PRESERVATION_STATUSES).optional(),
    archive_ref: trimmedText(1, 400).nullable().optional(),
    sha256_digest: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .nullable()
      .optional(),
    owner_account_id: z.guid().nullable().optional(),
    notes: trimmedText(1, 2000).nullable().optional(),
  }),
  output: caseEvidencePreservationSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    await lockCase(ctx.db, input.case_id);
    const sourceRef = input.source_ref.trim();

    const [existing] = await ctx.db<
      {
        id: string;
        status: (typeof EVIDENCE_PRESERVATION_STATUSES)[number];
        window_start: Date | null;
        window_end: Date | null;
        archive_ref: string | null;
        sha256_digest: string | null;
        owner_account_id: string | null;
        verified_by: string | null;
        verified_at: Date | null;
        notes: string | null;
        created_at: Date;
      }[]
    >`
      select id, status, window_start, window_end, archive_ref, sha256_digest,
             owner_account_id, verified_by, verified_at, notes, created_at
      from case_evidence_preservations
      where case_id = ${input.case_id}::uuid
        and source_kind = ${input.source_kind}
        and source_ref = ${sourceRef}
      for update`;
    const status = input.status ?? existing?.status ?? 'requested';

    // Enforce a future deadline when requesting a new item; allow updates after expiry so
    // operators can transition past-due items to expired, preserved, verified, or not_needed.
    const retentionExpiresAt = validateBoundedDate(input.retention_expires_at, now, {
      requireFuture: !existing && status === 'requested',
      maxFutureDays: MAX_RETENTION_DAYS,
      label: 'retention_expires_at',
    });
    if (
      existing &&
      status === 'requested' &&
      retentionExpiresAt.getTime() <= existing.created_at.getTime()
    ) {
      throw new PanoptesError(
        'invalid_input',
        'retention_expires_at must remain after created_at while status is requested'
      );
    }

    const windowStart =
      input.window_start !== undefined ? input.window_start : (existing?.window_start ?? null);
    const windowEnd =
      input.window_end !== undefined ? input.window_end : (existing?.window_end ?? null);
    if (windowStart) {
      validateBoundedDate(windowStart, now, {
        requireFuture: false,
        maxFutureDays: MAX_RETENTION_DAYS,
        label: 'window_start',
      });
    }
    if (windowEnd) {
      validateBoundedDate(windowEnd, now, {
        requireFuture: false,
        maxFutureDays: MAX_RETENTION_DAYS,
        label: 'window_end',
      });
    }
    if (windowStart && windowEnd && windowEnd.getTime() < windowStart.getTime()) {
      throw new PanoptesError('invalid_input', 'window_end must be on or after window_start');
    }

    const ownerAccountId =
      input.owner_account_id !== undefined
        ? input.owner_account_id
        : (existing?.owner_account_id ?? null);
    if (ownerAccountId !== null) {
      const [owner] = await ctx.db<{ id: string }[]>`
        select id from accounts where id = ${ownerAccountId}::uuid and disabled_at is null`;
      if (!owner) throw new PanoptesError('not_found', 'owner account not found');
    }

    let verifiedBy: string | null = null;
    let verifiedAt: Date | null = null;
    if (existing?.status === 'verified' || status === 'verified') {
      const actorId = await assertActiveAccount(ctx.db, ctx.actor);
      if (input.status === 'verified') {
        verifiedBy = actorId;
        verifiedAt = now;
      } else if (existing && status === 'verified') {
        verifiedBy = existing.verified_by;
        verifiedAt = existing.verified_at;
      }
    }

    const archiveRef =
      input.archive_ref !== undefined
        ? (input.archive_ref?.trim() ?? null)
        : (existing?.archive_ref ?? null);
    const sha256Digest =
      input.sha256_digest !== undefined ? input.sha256_digest : (existing?.sha256_digest ?? null);
    const notes =
      input.notes !== undefined ? (input.notes?.trim() ?? null) : (existing?.notes ?? null);

    // The stored verifier only vouches for the evidence they saw.
    if (
      existing?.status === 'verified' &&
      input.status === undefined &&
      (archiveRef !== existing.archive_ref ||
        sha256Digest !== existing.sha256_digest ||
        windowStart?.getTime() !== existing.window_start?.getTime() ||
        windowEnd?.getTime() !== existing.window_end?.getTime())
    ) {
      throw new PanoptesError(
        'conflict',
        'this evidence is verified; send a status to change its archive, digest or time window'
      );
    }

    if (existing) {
      const [updated] = await ctx.db`
        update case_evidence_preservations
        set window_start = ${windowStart},
            window_end = ${windowEnd},
            retention_expires_at = ${retentionExpiresAt},
            status = ${status},
            archive_ref = ${archiveRef},
            sha256_digest = ${sha256Digest},
            owner_account_id = ${ownerAccountId}::uuid,
            verified_by = ${verifiedBy}::uuid,
            verified_at = ${verifiedAt},
            notes = ${notes},
            updated_at = ${now}
        where id = ${existing.id}::uuid
        returning *`;
      return caseEvidencePreservationFromRow(updated);
    }

    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [saved] = await ctx.db`
      insert into case_evidence_preservations (
        case_id, source_kind, source_ref, window_start, window_end, retention_expires_at,
        status, archive_ref, sha256_digest, owner_account_id, verified_by, verified_at,
        notes, created_by, created_at, updated_at
      )
      values (
        ${input.case_id}::uuid, ${input.source_kind}, ${sourceRef},
        ${windowStart}, ${windowEnd}, ${retentionExpiresAt},
        ${status}, ${archiveRef}, ${sha256Digest},
        ${ownerAccountId}::uuid, ${verifiedBy}::uuid, ${verifiedAt},
        ${notes}, ${actorId}::uuid, ${now}, ${now}
      )
      returning *`;
    return caseEvidencePreservationFromRow(saved);
  },
});

const preservationListItemSchema = caseEvidencePreservationSchema.extend({
  hours_until_expiry: z.number(),
  expiring_soon: z.boolean(),
});

export const casesPreservationList = defineCapability({
  name: 'cases.preservation_list',
  title: 'List forensic evidence preservation deadlines',
  description:
    'Lists tracked evidence preservation records, open requested items first and then by earliest ' +
    'retention expiry, flagging requested items expiring within 72 hours so logs and backups are ' +
    'exported before loss. expiring_soon_count covers every record the filters match, not only ' +
    'the returned page.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    case_id: z.guid().optional(),
    status: z.enum(EVIDENCE_PRESERVATION_STATUSES).optional(),
    expiring_within_hours: z
      .int()
      .min(1)
      .max(24 * 365)
      .optional(),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    as_of: z.date(),
    expiring_soon_count: z.int().min(0),
    items: z.array(preservationListItemSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const cutoff =
      input.expiring_within_hours !== undefined
        ? new Date(now.getTime() + input.expiring_within_hours * HOUR_MS)
        : null;
    const soon = new Date(now.getTime() + EXPIRING_SOON_HOURS * HOUR_MS);
    const matches = ctx.db`
      (${input.case_id ?? null}::uuid is null or case_id = ${input.case_id ?? null}::uuid)
        and (${input.status ?? null}::text is null or status = ${input.status ?? null})
        and (${cutoff}::timestamptz is null or retention_expires_at <= ${cutoff})`;
    const rows = await ctx.db`
      select * from case_evidence_preservations
      where ${matches}
      order by (status = 'requested') desc, retention_expires_at asc, id asc
      limit ${input.limit}`;
    const [expiring] = await ctx.db<{ count: number }[]>`
      select count(*)::int as count from case_evidence_preservations
      where ${matches} and status = 'requested' and retention_expires_at <= ${soon}`;
    const items = rows.map((row) => {
      const parsed = caseEvidencePreservationFromRow(row);
      const hours =
        Math.round(((parsed.retention_expires_at.getTime() - now.getTime()) / HOUR_MS) * 10) / 10;
      const expiringSoon = parsed.status === 'requested' && parsed.retention_expires_at <= soon;
      return {
        ...parsed,
        hours_until_expiry: hours,
        expiring_soon: expiringSoon,
      };
    });
    return {
      as_of: now,
      expiring_soon_count: expiring?.count ?? 0,
      items,
    };
  },
});

export const casesAssetHoldPlace = defineCapability({
  name: 'cases.asset_hold_place',
  title: 'Place a forensic maintenance hold on a cloud resource',
  description:
    'Places an active forensic hold (no_reboot, no_delete, no_modify, or snapshot_required) on ' +
    'a cloud resource linked to an open incident case. Active holds surface automatically in ' +
    'fleet patch status and withhold held groups in maintenance-window simulations. Expired ' +
    'unreleased holds are automatically closed when placing a replacement hold. Signed-in ' +
    'accounts only; never over MCP.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    case_id: z.guid(),
    cloud_resource_id: z.guid().optional(),
    resource_uid: trimmedText(1, 400).optional(),
    resource_group: trimmedText(1, 200).nullable().optional(),
    hold_kind: z.enum(ASSET_HOLD_KINDS).default('no_reboot'),
    reason: trimmedText(3, 1000),
    expires_at: isoTimeSchema.nullable().optional(),
  }),
  output: caseAssetHoldSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    await lockCase(ctx.db, input.case_id);
    if (input.cloud_resource_id === undefined && input.resource_uid === undefined) {
      throw new PanoptesError('invalid_input', 'provide cloud_resource_id or resource_uid');
    }

    let cloudResourceId: string | null = input.cloud_resource_id ?? null;
    let resourceUid = input.resource_uid?.trim() ?? '';
    let resourceGroup = input.resource_group?.trim() ?? null;

    if (cloudResourceId !== null) {
      const [res] = await ctx.db<
        { id: string; resource_uid: string; resource_group: string | null }[]
      >`
        select cr.id, cr.resource_uid, m.resource_group
        from cloud_resources cr
        left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
        where cr.id = ${cloudResourceId}::uuid`;
      if (!res) throw new PanoptesError('not_found', 'cloud resource not found');
      if (resourceUid !== '' && resourceUid !== res.resource_uid) {
        throw new PanoptesError('invalid_input', 'resource_uid does not match cloud_resource_id');
      }
      resourceUid = res.resource_uid;
      resourceGroup ??= res.resource_group;
    } else {
      // Only auto-bind cloud_resource_id when one unambiguous live resource matches resource_uid.
      const matches = await ctx.db<{ id: string; resource_group: string | null }[]>`
        select cr.id, m.resource_group
        from cloud_resources cr
        left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
        where cr.resource_uid = ${resourceUid}
          and ${isLive(ctx.db)}
        limit 2`;
      if (matches.length === 1 && matches[0]) {
        cloudResourceId = matches[0].id;
        resourceGroup ??= matches[0].resource_group;
      }
    }

    const expiresAt = input.expires_at
      ? validateBoundedDate(input.expires_at, now, {
          requireFuture: true,
          maxFutureDays: MAX_HOLD_DAYS,
          label: 'expires_at',
        })
      : null;

    const [existing] = await ctx.db<{ id: string; expires_at: Date | null }[]>`
      select id, expires_at from case_asset_holds
      where case_id = ${input.case_id}::uuid
        and resource_uid = ${resourceUid}
        and hold_kind = ${input.hold_kind}
        and released_at is null
      for update`;
    if (existing) {
      if (existing.expires_at === null || existing.expires_at.getTime() > now.getTime()) {
        throw new PanoptesError(
          'conflict',
          'an active hold of this kind already exists on this resource'
        );
      }
      // Close the already-expired row so the partial unique index accepts the replacement hold.
      await ctx.db`
        update case_asset_holds
        set released_by = ${actorId}::uuid,
            released_at = ${existing.expires_at},
            release_reason = 'Superseded after hold expiry'
        where id = ${existing.id}::uuid`;
    }

    const [saved] = await ctx.db`
      insert into case_asset_holds (
        case_id, cloud_resource_id, resource_uid, resource_group, hold_kind,
        reason, placed_by, placed_at, expires_at
      )
      values (
        ${input.case_id}::uuid, ${cloudResourceId}::uuid, ${resourceUid}, ${resourceGroup},
        ${input.hold_kind}, ${input.reason.trim()}, ${actorId}::uuid, ${now}, ${expiresAt}
      )
      returning *`;
    return caseAssetHoldFromRow(saved);
  },
});

export const casesAssetHoldRelease = defineCapability({
  name: 'cases.asset_hold_release',
  title: 'Release a forensic maintenance hold on a cloud resource',
  description:
    'Releases an active forensic hold with a recorded reason so scheduled maintenance or reboots ' +
    'may proceed. Allowed even after the linked case is closed so stale holds never deadlock ' +
    'operations. Signed-in accounts only; never over MCP.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    release_reason: trimmedText(3, 1000),
  }),
  output: caseAssetHoldSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    // Lock parent case before child hold row to match asset_hold_place lock order and avoid deadlocks.
    const [peek] = await ctx.db<{ case_id: string }[]>`
      select case_id from case_asset_holds where id = ${input.id}::uuid`;
    if (!peek) throw new PanoptesError('not_found', 'asset hold not found');
    await lockCase(ctx.db, peek.case_id, { allowClosed: true });
    const [hold] = await ctx.db<{ id: string; released_at: Date | null }[]>`
      select id, released_at from case_asset_holds where id = ${input.id}::uuid for update`;
    if (!hold) throw new PanoptesError('not_found', 'asset hold not found');
    if (hold.released_at !== null) {
      throw new PanoptesError('conflict', 'asset hold is already released');
    }
    const [updated] = await ctx.db`
      update case_asset_holds
      set released_by = ${actorId}::uuid,
          released_at = ${now},
          release_reason = ${input.release_reason.trim()}
      where id = ${input.id}::uuid
      returning *`;
    return caseAssetHoldFromRow(updated);
  },
});

export const casesAssetHoldsList = defineCapability({
  name: 'cases.asset_holds_list',
  title: 'List forensic maintenance holds on cloud resources',
  description:
    'Lists forensic asset holds across cases or for a specific resource. Defaults to active ' +
    'unexpired holds so rollout and maintenance operators can verify hold lists before reboots. ' +
    'active_count covers every active hold the filters match, not only the returned page.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    case_id: z.guid().optional(),
    resource_uid: storedTextSchema(1, 400).optional(),
    hold_kind: z.enum(ASSET_HOLD_KINDS).optional(),
    active_only: z.boolean().default(true),
    limit: z.int().min(1).max(200).default(100),
  }),
  output: z.object({
    as_of: z.date(),
    active_count: z.int().min(0),
    items: z.array(caseAssetHoldSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const active = ctx.db`released_at is null and (expires_at is null or expires_at > ${now})`;
    const matches = ctx.db`
      (${input.case_id ?? null}::uuid is null or case_id = ${input.case_id ?? null}::uuid)
        and (${input.resource_uid ?? null}::text is null or resource_uid = ${input.resource_uid ?? null})
        and (${input.hold_kind ?? null}::text is null or hold_kind = ${input.hold_kind ?? null})`;
    const rows = await ctx.db`
      select * from case_asset_holds
      where ${matches} and (not ${input.active_only}::boolean or (${active}))
      order by placed_at desc, id asc
      limit ${input.limit}`;
    const [held] = await ctx.db<{ count: number }[]>`
      select count(*)::int as count from case_asset_holds where ${matches} and ${active}`;
    return {
      as_of: now,
      active_count: held?.count ?? 0,
      items: rows.map((row) => caseAssetHoldFromRow(row)),
    };
  },
});

export const casesContainmentStepUpsert = defineCapability({
  name: 'cases.containment_step_upsert',
  title: 'Add or update an ordered credential containment step',
  description:
    'Adds or updates a pending dependency-ordered containment step on an open incident case ' +
    '(evidence preservation, root identity/certificate revocation, derived token revocation, key ' +
    'disable, entry-vector closure, secret rotation, verification). Omitting target_ref, ' +
    'credential_expires_at, or depends_on_step_id keeps the stored value and null clears it. ' +
    'Removing or changing a prerequisite that is not completed requires an active administrator. ' +
    'Finalized steps cannot be modified. Signed-in accounts only; never over MCP.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    case_id: z.guid(),
    step_order: z.int().min(1).max(500),
    phase: z.enum(CONTAINMENT_PHASES),
    title: trimmedText(3, 240),
    target_ref: trimmedText(1, 300).nullable().optional(),
    credential_expires_at: isoTimeSchema.nullable().optional(),
    depends_on_step_id: z.guid().nullable().optional(),
  }),
  output: caseContainmentStepSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    await lockCase(ctx.db, input.case_id);

    const credExpires = input.credential_expires_at
      ? validateBoundedDate(input.credential_expires_at, now, {
          requireFuture: false,
          maxFutureDays: MAX_RETENTION_DAYS,
          label: 'credential_expires_at',
        })
      : null;

    const [existingAtOrder] = await ctx.db<
      {
        id: string;
        status: (typeof CONTAINMENT_STEP_STATUSES)[number];
        target_ref: string | null;
        credential_expires_at: Date | null;
        depends_on_step_id: string | null;
        blocked: boolean;
      }[]
    >`
      select id, status, target_ref, credential_expires_at, depends_on_step_id,
             exists (
               select 1 from case_containment_steps prerequisite
               where prerequisite.id = case_containment_steps.depends_on_step_id
                 and prerequisite.status <> 'completed'
             ) as blocked
      from case_containment_steps
      where case_id = ${input.case_id}::uuid and step_order = ${input.step_order}
      for update`;
    if (existingAtOrder && existingAtOrder.status !== 'pending') {
      throw new PanoptesError('conflict', 'cannot modify a finalized containment step');
    }

    // An omitted field keeps its stored value. Only an explicit null clears it.
    const targetRef =
      input.target_ref !== undefined
        ? (input.target_ref?.trim() ?? null)
        : (existingAtOrder?.target_ref ?? null);
    const credentialExpiresAt =
      input.credential_expires_at !== undefined
        ? credExpires
        : (existingAtOrder?.credential_expires_at ?? null);
    const dependsOnStepId =
      input.depends_on_step_id !== undefined
        ? input.depends_on_step_id
        : (existingAtOrder?.depends_on_step_id ?? null);

    if (existingAtOrder?.blocked && dependsOnStepId !== existingAtOrder.depends_on_step_id) {
      const [admin] = await ctx.db<{ id: string }[]>`
        select id from accounts
        where id = ${actorId}::uuid and role = 'admin' and disabled_at is null
        for share`;
      if (!admin) {
        throw new PanoptesError(
          'conflict',
          'prerequisite containment step is not completed; complete it first or have an administrator change it'
        );
      }
    }

    if (input.depends_on_step_id !== undefined && input.depends_on_step_id !== null) {
      if (existingAtOrder && existingAtOrder.id === input.depends_on_step_id) {
        throw new PanoptesError('invalid_input', 'a containment step cannot depend on itself');
      }
      const allSteps = await ctx.db<{ id: string; depends_on_step_id: string | null }[]>`
        select id, depends_on_step_id from case_containment_steps
        where case_id = ${input.case_id}::uuid`;
      const depMap = new Map(allSteps.map((s) => [s.id, s.depends_on_step_id] as const));
      if (!depMap.has(input.depends_on_step_id)) {
        throw new PanoptesError('not_found', 'depends_on_step_id not found in this case');
      }
      if (existingAtOrder) {
        let cursor: string | null = input.depends_on_step_id;
        const visited = new Set<string>();
        while (cursor !== null) {
          if (cursor === existingAtOrder.id) {
            throw new PanoptesError('invalid_input', 'containment step dependency cycle detected');
          }
          if (visited.has(cursor)) break;
          visited.add(cursor);
          cursor = depMap.get(cursor) ?? null;
        }
      }
    }

    const [saved] = await ctx.db`
      insert into case_containment_steps (
        case_id, step_order, phase, title, target_ref, credential_expires_at,
        depends_on_step_id, status, created_by, created_at, updated_at
      )
      values (
        ${input.case_id}::uuid, ${input.step_order}, ${input.phase}, ${input.title.trim()},
        ${targetRef}, ${credentialExpiresAt},
        ${dependsOnStepId}::uuid, 'pending', ${actorId}::uuid, ${now}, ${now}
      )
      on conflict (case_id, step_order) do update set
        phase = excluded.phase,
        title = excluded.title,
        target_ref = excluded.target_ref,
        credential_expires_at = excluded.credential_expires_at,
        depends_on_step_id = excluded.depends_on_step_id,
        updated_at = excluded.updated_at
      returning *`;
    return caseContainmentStepFromRow(saved);
  },
});

export const casesContainmentStepComplete = defineCapability({
  name: 'cases.containment_step_complete',
  title: 'Complete or skip an ordered containment step',
  description:
    'Marks a containment step completed or skipped. Enforces prerequisite dependency ordering ' +
    'so derived token revocation or secret rotation cannot be marked done while its prerequisite ' +
    'is not completed, and skipping any step requires an active administrator and explicit ' +
    'override_reason. Signed-in accounts only; never over MCP.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    status: z.enum(['completed', 'skipped']).default('completed'),
    completion_note: trimmedText(1, 1000).nullable().optional(),
    override_reason: trimmedText(3, 1000).nullable().optional(),
  }),
  output: caseContainmentStepSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    // Lock parent case before child step row to match containment_step_upsert lock order.
    const [peek] = await ctx.db<{ case_id: string }[]>`
      select case_id from case_containment_steps where id = ${input.id}::uuid`;
    if (!peek) throw new PanoptesError('not_found', 'containment step not found');
    await lockCase(ctx.db, peek.case_id);
    const [step] = await ctx.db<
      {
        id: string;
        case_id: string;
        depends_on_step_id: string | null;
        status: (typeof CONTAINMENT_STEP_STATUSES)[number];
      }[]
    >`select id, case_id, depends_on_step_id, status from case_containment_steps where id = ${input.id}::uuid for update`;
    if (!step) throw new PanoptesError('not_found', 'containment step not found');
    if (step.status !== 'pending') {
      throw new PanoptesError('conflict', 'containment step is already finalized');
    }

    let overrideReason: string | null = null;
    let requiresAdminOverride = false;
    let overrideConflictMessage = '';

    if (input.status === 'skipped') {
      requiresAdminOverride = true;
      overrideConflictMessage =
        'skipping a containment step requires an administrator override_reason';
    }
    if (step.depends_on_step_id !== null) {
      const [prereq] = await ctx.db<{ status: string }[]>`
        select status from case_containment_steps where id = ${step.depends_on_step_id}::uuid`;
      if (prereq && prereq.status !== 'completed') {
        requiresAdminOverride = true;
        overrideConflictMessage =
          'prerequisite containment step is not completed; complete it first or supply an administrator override_reason';
      }
    }
    if (requiresAdminOverride) {
      if (!input.override_reason) {
        throw new PanoptesError('conflict', overrideConflictMessage);
      }
      await assertActiveAccount(ctx.db, ctx.actor, true);
      overrideReason = input.override_reason.trim();
    }

    const [updated] = await ctx.db`
      update case_containment_steps
      set status = ${input.status},
          completed_by = ${actorId}::uuid,
          completed_at = ${now},
          completion_note = ${input.completion_note?.trim() ?? null},
          override_reason = ${overrideReason},
          updated_at = ${now}
      where id = ${input.id}::uuid
      returning *`;
    return caseContainmentStepFromRow(updated);
  },
});

export const casesContainmentPlanGet = defineCapability({
  name: 'cases.containment_plan_get',
  title: 'Read ordered credential containment plan for a case',
  description:
    'Returns the ordered containment steps, ready vs blocked step IDs, phase-ordering safety ' +
    'warnings, and count of unrevoked credentials with active expiry dates.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    case_id: z.guid(),
  }),
  output: z.object({
    as_of: z.date(),
    case_id: z.guid(),
    ready_step_ids: z.array(z.guid()),
    blocked_step_ids: z.array(z.guid()),
    phase_order_warnings: z.array(z.string()),
    live_credentials_count: z.int().min(0),
    steps: z.array(caseContainmentStepSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const [existingCase] = await ctx.db<{ id: string }[]>`
      select id from cases where id = ${input.case_id}::uuid`;
    if (!existingCase) throw new PanoptesError('not_found', 'case not found');

    const rows = await ctx.db`
      select * from case_containment_steps
      where case_id = ${input.case_id}::uuid
      order by step_order asc, id asc`;
    const steps = rows.map((row) => caseContainmentStepFromRow(row));
    const evalRes = evaluateContainmentReadiness(steps, now);
    return {
      as_of: now,
      case_id: input.case_id,
      ready_step_ids: [...evalRes.ready_step_ids],
      blocked_step_ids: [...evalRes.blocked_step_ids],
      phase_order_warnings: [...evalRes.phase_order_warnings],
      live_credentials_count: evalRes.live_credentials_count,
      steps,
    };
  },
});

export const forensicsCapabilities = [
  casesPreservationUpsert,
  casesPreservationList,
  casesAssetHoldPlace,
  casesAssetHoldRelease,
  casesAssetHoldsList,
  casesContainmentStepUpsert,
  casesContainmentStepComplete,
  casesContainmentPlanGet,
] as const;

/**
 * Adds a note to every open case with requested evidence that expires within three days, and sends
 * one workflow notice for it. The console shows no list of these items, so the note names them.
 */
export async function remindAboutEvidence(db: TransactionSql, now: Date): Promise<void> {
  const soon = new Date(now.getTime() + EXPIRING_SOON_HOURS * HOUR_MS);
  const due = db`p.status = 'requested' and p.retention_expires_at > ${now}
    and p.retention_expires_at <= ${soon}
    and p.reminded_for is distinct from p.retention_expires_at`;
  // Cases first, as in every operation above, so that a person who edits an item cannot deadlock.
  const cases = await db<{ id: string; severity: string; notes: number }[]>`
    select c.id, c.severity,
      (select count(*)::int from case_notes n where n.case_id = c.id) as notes
    from cases c
    where c.status = 'open'
      and exists (select 1 from case_evidence_preservations p where p.case_id = c.id and ${due})
    order by c.id limit ${REMINDED_CASES}
    for update of c skip locked`;
  for (const { id, severity, notes } of cases) {
    const items = await db<
      { source_kind: keyof typeof SOURCE_LABELS; source_ref: string; retention_expires_at: Date }[]
    >`
      with reminded as (
        update case_evidence_preservations p set reminded_for = p.retention_expires_at
        where p.case_id = ${id}::uuid and ${due}
        returning p.id, p.source_kind, p.source_ref, p.retention_expires_at
      )
      select * from reminded order by retention_expires_at, id`;
    if (items.length === 0) continue;
    if (notes < CASE_NOTES_LIMIT) {
      const listed = items
        .slice(0, REMINDED_ITEMS)
        .map(
          (item) =>
            `- ${item.retention_expires_at.toISOString().slice(0, 16).replace('T', ' ')} UTC: ` +
            `${SOURCE_LABELS[item.source_kind]}, ${item.source_ref.replace(/\s+/g, ' ').trim()}`
        );
      const body = [
        'This evidence was requested, but nobody has recorded a saved copy. Its source deletes it at the time shown.',
        ...listed,
        ...(items.length > listed.length ? [`- And ${items.length - listed.length} more.`] : []),
        'Save a copy and record it with cases.preservation_upsert.',
      ].join('\n');
      await db`
        insert into case_notes (case_id, author_kind, author_id, body, created_at)
        values (${id}::uuid, 'system', null, ${body}, ${now})`;
    }
    await db`
      select inbox_notify('workflow', 'case', ${id}::uuid, gen_random_uuid(), ${severity},
                          ${now}::timestamptz)`;
    await writeAudit(db, {
      actor: { kind: 'system' },
      capability: 'cases.evidence_reminder',
      args: { case_id: id, items: items.length },
      outcome: 'ok',
      errorCode: null,
    });
  }
}
