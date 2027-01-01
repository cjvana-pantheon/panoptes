// Endpoint plaintext credential-file hygiene capabilities:
//   endpointcreds.policy_list, endpointcreds.policy_upsert,
//   endpointcreds.events_ingest, endpointcreds.cases_list,
//   endpointcreds.case_close, endpointcreds.weekly_summary
//
// Strictly metadata-only: never accepts or stores file contents or raw credentials.
import {
  DEFAULT_ENDPOINT_CREDENTIAL_POLICIES,
  ENDPOINT_CREDENTIAL_CASE_STATUSES,
  ENDPOINT_CREDENTIAL_CLASSES,
  ENDPOINT_CREDENTIAL_EVENT_KINDS,
  ENDPOINT_CREDENTIAL_POLICY_MODES,
  ENDPOINT_OS_FAMILIES,
  type EndpointCredentialClass,
  type EndpointCredentialPolicyMode,
  PanoptesError,
  classifyEndpointCredentialPath,
  endpointCredentialCaseFromRow,
  endpointCredentialCaseSchema,
  endpointCredentialPolicyFromRow,
  endpointCredentialPolicySchema,
  endpointPathKey,
  hashNormalizedEndpointPath,
  normalizeEndpointPath,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Actor, defineCapability, storedTextSchema } from './define.js';
import { isoTimeSchema } from './events.js';

const DAY_MS = 24 * 60 * 60 * 1000;
/** The longest path an event may carry. The stored path is cut to 500 characters. */
const MAX_RAW_PATH = 4096;
const EVENT_KIND_ORDER: Record<(typeof ENDPOINT_CREDENTIAL_EVENT_KINDS)[number], number> = {
  created: 0,
  modified: 1,
  deleted: 2,
};

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

const trimmedText = (min: number, max: number) =>
  storedTextSchema(min, max).refine((v) => v.trim().length >= min, {
    message: `must contain at least ${min} non-whitespace character(s)`,
  });

const singleLineText = (min: number, max: number) =>
  trimmedText(min, max).refine((v) => !hasControlChar(v), {
    message: 'must not contain control characters or newlines',
  });

const cleanGuideUrlSchema = storedTextSchema(12, 400).refine(
  (v) => {
    const trimmed = v.trim();
    if (trimmed.length < 12 || trimmed.length > 400) return false;
    if (hasControlChar(trimmed) || /\s/.test(trimmed)) return false;
    try {
      const parsed = new URL(trimmed);
      // The text is stored as sent, and URL also reads HTTPS:// and https:/ as this protocol.
      return trimmed.startsWith('https://') && parsed.username === '' && parsed.password === '';
    } catch {
      return false;
    }
  },
  {
    message:
      'guide_url must be a clean https:// URL without embedded credentials, whitespace, or control characters',
  }
);

class DuplicateEventRollback extends Error {
  constructor() {
    super('duplicate_event');
  }
}

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [acct] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for share`;
  if (actorId === null || acct?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

interface EffectivePolicy {
  readonly credential_class: EndpointCredentialClass;
  readonly mode: EndpointCredentialPolicyMode;
  readonly due_days: number;
  readonly reminder_days: number;
  readonly remediation_summary: string;
  readonly guide_url: string | null;
  readonly overridden: boolean;
  readonly updated_at: Date | null;
}

async function loadEffectivePolicies(
  db: TransactionSql
): Promise<Map<EndpointCredentialClass, EffectivePolicy>> {
  const rows = await db`select * from endpoint_credential_policies`;
  const stored = new Map<
    EndpointCredentialClass,
    ReturnType<typeof endpointCredentialPolicyFromRow>
  >();
  for (const row of rows) {
    const parsed = endpointCredentialPolicyFromRow(row);
    stored.set(parsed.credential_class, parsed);
  }
  const out = new Map<EndpointCredentialClass, EffectivePolicy>();
  for (const cls of ENDPOINT_CREDENTIAL_CLASSES) {
    const saved = stored.get(cls);
    const def = DEFAULT_ENDPOINT_CREDENTIAL_POLICIES[cls];
    out.set(
      cls,
      saved
        ? {
            credential_class: cls,
            mode: saved.mode,
            due_days: saved.due_days,
            reminder_days: saved.reminder_days,
            remediation_summary: saved.remediation_summary.text,
            guide_url: saved.guide_url?.text ?? null,
            overridden: true,
            updated_at: saved.updated_at,
          }
        : {
            ...def,
            overridden: false,
            updated_at: null,
          }
    );
  }
  return out;
}

/** Only enforce_notify sets a due date, counted from a write to the file. */
const dueAfter = (policy: EffectivePolicy, write: Date): Date | null =>
  policy.mode === 'enforce_notify' ? new Date(write.getTime() + policy.due_days * DAY_MS) : null;

type EndpointOsFamily = (typeof ENDPOINT_OS_FAMILIES)[number];

/** The machine and path of an event: the hash linux uses, and the case-folded one of the others. */
interface EventFile {
  readonly machine_key: string;
  readonly exact_hash: string;
  readonly folded_hash: string;
}

/**
 * The rows of the case or event table about the file of an event. `osFamily` is the family of the
 * event, or linux when it names none and the machine has reported linux. The same path always
 * matches. Linux compares only that, also with rows stored before the family was known. The others
 * fold case. A linux path also matches the folded one of macOS or Windows, because an open case
 * holds that hash alone.
 */
const sameFile = (db: TransactionSql, file: EventFile, osFamily: EndpointOsFamily) => db`
  machine_key = ${file.machine_key}
  and path_hash in (${file.exact_hash}, ${file.folded_hash})
  and (
    exact_path_hash = ${file.exact_hash}
    or ${
      osFamily === 'linux'
        ? db`(os_family in ('macos', 'windows') and path_hash = ${file.exact_hash})`
        : db`path_hash = ${file.folded_hash}`
    }
  )`;

const effectivePolicyOutputSchema = z.object({
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
  mode: z.enum(ENDPOINT_CREDENTIAL_POLICY_MODES),
  due_days: z.int().min(1).max(180),
  reminder_days: z.int().min(0).max(90),
  remediation_summary: untrustedTextSchema,
  guide_url: untrustedTextSchema.nullable(),
  overridden: z.boolean(),
  updated_at: z.date().nullable(),
});

export const endpointCredsPolicyList = defineCapability({
  name: 'endpointcreds.policy_list',
  title: 'List endpoint plaintext credential-file policies',
  description:
    'Returns the effective policy for each endpoint credential-file class (such as SSH private ' +
    'keys, downloaded cloud service-account keys, ~/.aws/credentials, kubeconfig, and .env files), ' +
    'merging saved administrator overrides with built-in defaults.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    items: z.array(effectivePolicyOutputSchema),
  }),
  async handler(ctx) {
    const policies = await loadEffectivePolicies(ctx.db);
    return {
      as_of: ctx.now(),
      items: ENDPOINT_CREDENTIAL_CLASSES.map((cls) => {
        const p = policies.get(cls)!;
        return {
          credential_class: p.credential_class,
          mode: p.mode,
          due_days: p.due_days,
          reminder_days: p.reminder_days,
          remediation_summary: untrusted(p.remediation_summary),
          guide_url: p.guide_url === null ? null : untrusted(p.guide_url),
          overridden: p.overridden,
          updated_at: p.updated_at,
        };
      }),
    };
  },
});

export const endpointCredsPolicyUpsert = defineCapability({
  name: 'endpointcreds.policy_upsert',
  title: 'Configure an endpoint credential-file hygiene policy',
  description:
    'Sets report_only, enforce_notify, or disabled mode, due-date days, reminder lead days, ' +
    'remediation summary, and optional HTTPS guide URL for one endpoint credential class. ' +
    'enforce_notify only sets due dates: no notification is sent and reminder_days is stored but ' +
    'not acted on. An open case takes a changed mode at its next created or modified event. A ' +
    'disabled class skips those events, so its open cases keep their mode and due date. Omitted ' +
    'optional fields inherit the saved override or built-in class default; pass guide_url: null ' +
    'to clear a saved link. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
    mode: z.enum(ENDPOINT_CREDENTIAL_POLICY_MODES),
    due_days: z.int().min(1).max(180).optional(),
    reminder_days: z.int().min(0).max(90).optional(),
    remediation_summary: trimmedText(3, 500).optional(),
    guide_url: cleanGuideUrlSchema.nullable().optional(),
  }),
  output: endpointCredentialPolicySchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const def = DEFAULT_ENDPOINT_CREDENTIAL_POLICIES[input.credential_class];
    // The row lock below holds nothing before a class has its first saved policy.
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'panoptes:endpointcreds-policy:' + input.credential_class}::text, 0))`;
    const [existingRow] = await ctx.db`
      select * from endpoint_credential_policies
      where credential_class = ${input.credential_class}
      for update`;
    const existing = existingRow ? endpointCredentialPolicyFromRow(existingRow) : null;

    const dueDays = input.due_days ?? existing?.due_days ?? def.due_days;
    const reminderDays = input.reminder_days ?? existing?.reminder_days ?? def.reminder_days;
    if (reminderDays > dueDays) {
      throw new PanoptesError('invalid_input', 'reminder_days cannot exceed due_days');
    }
    const summary = (
      input.remediation_summary ??
      existing?.remediation_summary.text ??
      def.remediation_summary
    ).trim();
    const guideUrl =
      input.guide_url !== undefined
        ? (input.guide_url?.trim() ?? null)
        : (existing?.guide_url?.text ?? def.guide_url);

    const [saved] = await ctx.db`
      insert into endpoint_credential_policies (
        credential_class, mode, due_days, reminder_days, remediation_summary, guide_url,
        updated_by, updated_at
      )
      values (
        ${input.credential_class}, ${input.mode}, ${dueDays}, ${reminderDays},
        ${summary}, ${guideUrl}, ${adminId}::uuid, ${now}
      )
      on conflict (credential_class) do update set
        mode = excluded.mode,
        due_days = excluded.due_days,
        reminder_days = excluded.reminder_days,
        remediation_summary = excluded.remediation_summary,
        guide_url = excluded.guide_url,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
      returning *`;
    return endpointCredentialPolicyFromRow(saved);
  },
});

const collectorSourceSchema = z.string().regex(/^[a-z0-9][a-z0-9._:-]{1,79}$/);

const ingestEventItemSchema = z.strictObject({
  event_id: singleLineText(1, 160),
  event_kind: z.enum(ENDPOINT_CREDENTIAL_EVENT_KINDS),
  machine_key: singleLineText(1, 160),
  owner_handle: singleLineText(1, 160).nullable().optional(),
  os_family: z.enum(ENDPOINT_OS_FAMILIES).default('unknown'),
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES).optional(),
  // Any text: resolveEndpointPath cleans it, so one odd path cannot reject the whole batch.
  path: z.string().max(MAX_RAW_PATH),
  process_name: singleLineText(1, 160).nullable().optional(),
  observed_at: isoTimeSchema,
});

export const endpointCredsEventsIngest = defineCapability({
  name: 'endpointcreds.events_ingest',
  title: 'Ingest endpoint plaintext credential-file events',
  description:
    'Idempotently ingests metadata-only endpoint file creation, modification, and deletion ' +
    'events (from EDR, MDM, or osquery collectors). Opens or refreshes per-host remediation cases ' +
    'on writes and automatically closes open cases when a matching deletion arrives. A disabled ' +
    'class skips writes only, so a deletion still closes its open case. A deletion without a class ' +
    'takes the one of its open case. unclassified_skipped counts events left without a class and ' +
    'paths that are blank once cleaned. Never accepts file contents or raw secrets; never exposed ' +
    'over MCP.',
  scope: 'run',
  write: true,
  mcp: false,
  auditOk: (output) => (output as { inserted: number }).inserted > 0,
  // A collector that sends file contents by mistake is refused, and must not leave them here.
  auditInput: (raw) => {
    const { source, events } = z
      .object({
        source: collectorSourceSchema.nullable().catch(null),
        events: z.array(z.unknown()).catch([]),
      })
      .catch({ source: null, events: [] })
      .parse(raw);
    return { source, event_count: events.length };
  },
  input: z.strictObject({
    source: collectorSourceSchema,
    events: z.array(ingestEventItemSchema).min(1).max(500),
  }),
  output: z.object({
    inserted: z.int().min(0),
    duplicates_skipped: z.int().min(0),
    unclassified_skipped: z.int().min(0),
    disabled_skipped: z.int().min(0),
    cases_opened: z.int().min(0),
    cases_closed_deleted: z.int().min(0),
    ingested_at: z.date(),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const policies = await loadEffectivePolicies(ctx.db);

    interface PreparedEvent extends EventFile {
      readonly os_family: EndpointOsFamily;
      readonly event_id: string;
      readonly event_kind: (typeof ENDPOINT_CREDENTIAL_EVENT_KINDS)[number];
      readonly owner_handle: string | null;
      /** Null only on a deletion, which then takes the class of its open case. */
      readonly credential_class: EndpointCredentialClass | null;
      readonly normalized_path: string;
      readonly process_name: string | null;
      /** The reported time, which orders the batch, and the time stored, never later than now. */
      readonly reported_at: Date;
      readonly observed_at: Date;
    }

    const prepared: PreparedEvent[] = [];
    let unclassified = 0;
    let disabledSkipped = 0;

    for (const raw of input.events) {
      if (raw.observed_at.getUTCFullYear() < 1970) {
        throw new PanoptesError('invalid_input', 'observed_at must be in or after 1970 UTC');
      }
      const normalizedPath = normalizeEndpointPath(raw.path);
      const cls = raw.credential_class ?? classifyEndpointCredentialPath(raw.path);
      if (normalizedPath.trim() === '' || (cls === null && raw.event_kind !== 'deleted')) {
        unclassified += 1;
        continue;
      }
      if (raw.event_kind !== 'deleted' && cls !== null && policies.get(cls)!.mode === 'disabled') {
        disabledSkipped += 1;
        continue;
      }
      const pathKey = endpointPathKey(raw.path);
      prepared.push({
        event_id: raw.event_id.trim(),
        event_kind: raw.event_kind,
        machine_key: raw.machine_key.trim(),
        owner_handle: raw.owner_handle?.trim() ?? null,
        os_family: raw.os_family,
        credential_class: cls,
        normalized_path: normalizedPath,
        exact_hash: hashNormalizedEndpointPath(pathKey, 'linux'),
        folded_hash: hashNormalizedEndpointPath(pathKey),
        process_name: raw.process_name?.trim() ?? null,
        reported_at: raw.observed_at,
        observed_at: raw.observed_at > now ? now : raw.observed_at,
      });
    }

    // Sort by (machine_key, reported_at, created->modified->deleted), so a deletion is read after
    // the write it follows, and acquire per-machine advisory locks in sorted order.
    prepared.sort(
      (a, b) =>
        a.machine_key.localeCompare(b.machine_key) ||
        a.reported_at.getTime() - b.reported_at.getTime() ||
        EVENT_KIND_ORDER[a.event_kind] - EVENT_KIND_ORDER[b.event_kind]
    );
    const machines = [...new Set(prepared.map((p) => p.machine_key))].sort();
    for (const machine of machines) {
      await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'panoptes:endpointcreds:' + machine}::text, 0))`;
    }

    // Machines with a stored linux event. On these, an event whose collector names no family is one
    // of linux too.
    const linuxMachines = new Set(
      (
        await ctx.db<{ machine_key: string }[]>`
          select m.machine_key from unnest(${machines}::text[]) as m (machine_key)
          where exists (
            select 1 from endpoint_credential_events e
            where e.machine_key = m.machine_key and e.os_family = 'linux'
          )`
      ).map((row) => row.machine_key)
    );

    let inserted = 0;
    let duplicates = 0;
    let casesOpened = 0;
    let casesClosedDeleted = 0;

    for (const ev of prepared) {
      const [already] = await ctx.db<{ id: string }[]>`
        select id from endpoint_credential_events
        where source = ${input.source} and event_id = ${ev.event_id}`;
      if (already) {
        duplicates += 1;
        continue;
      }

      const osFamily =
        ev.os_family === 'unknown' && linuxMachines.has(ev.machine_key) ? 'linux' : ev.os_family;
      const pathHash = osFamily === 'linux' ? ev.exact_hash : ev.folded_hash;

      // Isolate each event's case mutation + append-only event insert inside a savepoint so a
      // concurrent duplicate (source, event_id) on another machine rolls back cleanly without
      // committing a phantom case mutation.
      try {
        const outcome = await ctx.db.savepoint(async (sp) => {
          const [openCase] = await sp<
            {
              id: string;
              os_family: EndpointOsFamily;
              credential_class: EndpointCredentialClass;
              policy_mode: EndpointCredentialPolicyMode;
              last_write_at: Date;
              last_event_at: Date;
              due_at: Date | null;
            }[]
          >`
            select id, os_family, credential_class, policy_mode, last_write_at, last_event_at,
                   due_at
            from endpoint_credential_cases
            where ${sameFile(sp, ev, osFamily)} and status = 'open'
            order by exact_path_hash = ${ev.exact_hash} desc
            limit 1
            for update`;
          const credentialClass = ev.credential_class ?? openCase?.credential_class;
          if (credentialClass === undefined) return null;
          if (osFamily === 'linux' && !linuxMachines.has(ev.machine_key)) {
            // The first linux event. Open cases from before the family was known now hold one file
            // each, told apart by letter case.
            await sp`
              update endpoint_credential_cases
              set os_family = 'linux', path_hash = exact_path_hash, updated_at = ${now}
              where machine_key = ${ev.machine_key} and os_family = 'unknown' and status = 'open'`;
          } else if (openCase?.os_family === 'unknown' && osFamily !== 'unknown') {
            await sp`
              update endpoint_credential_cases
              set os_family = ${osFamily}, updated_at = ${now}
              where id = ${openCase.id}::uuid`;
          }

          let linkedCaseId: string | null = null;
          let opened = 0;
          let closedDeleted = 0;

          if (ev.event_kind === 'deleted') {
            if (openCase && ev.observed_at.getTime() >= openCase.last_write_at.getTime()) {
              const closedRows = await sp<{ id: string }[]>`
                update endpoint_credential_cases
                set status = 'closed_deleted',
                    closed_at = ${ev.observed_at},
                    close_reason = 'Observed credential file deletion on endpoint',
                    last_event_at = greatest(last_event_at, ${ev.observed_at}),
                    updated_at = ${now}
                where id = ${openCase.id}::uuid and status = 'open'
                returning id`;
              if (closedRows.length > 0) {
                linkedCaseId = openCase.id;
                closedDeleted = 1;
              }
            }
          } else {
            // Ignore delayed writes older than any closure or prior deletion event for this file. A
            // write reported in the future is stored as now, like the deletion it may follow in this
            // batch, so an equal time does not make it late.
            const newer = ev.reported_at > now ? sp`>` : sp`>=`;
            const [[newerClosed], [newerDeleteEvent]] = await Promise.all([
              sp<{ closed_at: Date }[]>`
                select closed_at from endpoint_credential_cases
                where ${sameFile(sp, ev, osFamily)}
                  and status <> 'open'
                  and closed_at ${newer} ${ev.observed_at}
                order by closed_at desc
                limit 1`,
              sp<{ observed_at: Date }[]>`
                select observed_at from endpoint_credential_events
                where ${sameFile(sp, ev, osFamily)}
                  and event_kind = 'deleted'
                  and observed_at ${newer} ${ev.observed_at}
                order by observed_at desc
                limit 1`,
            ]);
            if (openCase) {
              const isNewerOrSame = ev.observed_at.getTime() >= openCase.last_event_at.getTime();
              const lastWriteAt =
                ev.observed_at > openCase.last_write_at ? ev.observed_at : openCase.last_write_at;
              // A mode changed since the case last took one reaches it here, with its due date.
              const casePolicy = policies.get(openCase.credential_class)!;
              const refresh =
                casePolicy.mode !== 'disabled' && casePolicy.mode !== openCase.policy_mode;
              await sp`
                update endpoint_credential_cases
                set owner_handle = case when ${isNewerOrSame}::boolean then coalesce(${ev.owner_handle}, owner_handle) else owner_handle end,
                    process_name = case when ${isNewerOrSame}::boolean then coalesce(${ev.process_name}, process_name) else process_name end,
                    policy_mode = ${refresh ? casePolicy.mode : openCase.policy_mode},
                    due_at = ${refresh ? dueAfter(casePolicy, lastWriteAt) : openCase.due_at},
                    last_write_at = ${lastWriteAt},
                    last_event_at = greatest(last_event_at, ${ev.observed_at}),
                    updated_at = ${now}
                where id = ${openCase.id}::uuid and status = 'open'`;
              linkedCaseId = openCase.id;
            } else if (!newerClosed && !newerDeleteEvent) {
              const policy = policies.get(credentialClass)!;
              const [created] = await sp<{ id: string }[]>`
                insert into endpoint_credential_cases (
                  machine_key, owner_handle, os_family, credential_class, normalized_path, path_hash,
                  exact_path_hash, process_name, status, policy_mode, first_seen_at, last_write_at, last_event_at,
                  due_at, created_at, updated_at
                )
                values (
                  ${ev.machine_key}, ${ev.owner_handle}, ${osFamily}, ${credentialClass},
                  ${ev.normalized_path}, ${pathHash}, ${ev.exact_hash}, ${ev.process_name}, 'open', ${policy.mode},
                  ${ev.observed_at}, ${ev.observed_at}, ${ev.observed_at},
                  ${dueAfter(policy, ev.observed_at)}, ${now}, ${now}
                )
                returning id`;
              if (created) {
                linkedCaseId = created.id;
                opened = 1;
              }
            }
          }

          const [storedEvent] = await sp<{ id: string }[]>`
            insert into endpoint_credential_events (
              source, event_id, event_kind, machine_key, owner_handle, os_family,
              credential_class, normalized_path, path_hash, exact_path_hash, process_name, case_id,
              observed_at, ingested_at
            )
            values (
              ${input.source}, ${ev.event_id}, ${ev.event_kind}, ${ev.machine_key},
              ${ev.owner_handle}, ${osFamily}, ${credentialClass},
              ${ev.normalized_path}, ${pathHash}, ${ev.exact_hash}, ${ev.process_name}, ${linkedCaseId}::uuid,
              ${ev.observed_at}, ${now}
            )
            on conflict (source, event_id) do nothing
            returning id`;
          if (!storedEvent) {
            throw new DuplicateEventRollback();
          }
          return { opened, closedDeleted };
        });
        if (outcome === null) {
          unclassified += 1;
          continue;
        }
        inserted += 1;
        if (osFamily === 'linux') linuxMachines.add(ev.machine_key);
        casesOpened += outcome.opened;
        casesClosedDeleted += outcome.closedDeleted;
      } catch (error) {
        if (error instanceof DuplicateEventRollback) {
          duplicates += 1;
          continue;
        }
        throw error;
      }
    }

    return {
      inserted,
      duplicates_skipped: duplicates,
      unclassified_skipped: unclassified,
      disabled_skipped: disabledSkipped,
      cases_opened: casesOpened,
      cases_closed_deleted: casesClosedDeleted,
      ingested_at: now,
    };
  },
});

const caseListItemSchema = endpointCredentialCaseSchema.extend({
  overdue: z.boolean(),
});

export const endpointCredsCasesList = defineCapability({
  name: 'endpointcreds.cases_list',
  title: 'List endpoint plaintext credential-file cases',
  description:
    'Lists endpoint credential-file remediation cases filtered by status, credential class, ' +
    'owner handle, machine key, or overdue state, open cases first and then by earliest due date. ' +
    'overdue_count covers every case the filters match, not only the returned page.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    status: z.enum(ENDPOINT_CREDENTIAL_CASE_STATUSES).optional(),
    credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES).optional(),
    owner_handle: storedTextSchema(1, 160).optional(),
    machine_key: storedTextSchema(1, 160).optional(),
    overdue_only: z.boolean().default(false),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    as_of: z.date(),
    overdue_count: z.int().min(0),
    items: z.array(caseListItemSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const matches = ctx.db`
      (${input.status ?? null}::text is null or status = ${input.status ?? null})
        and (${input.credential_class ?? null}::text is null or credential_class = ${input.credential_class ?? null})
        and (${input.owner_handle ?? null}::text is null or lower(owner_handle) = lower(${input.owner_handle ?? ''}))
        and (${input.machine_key ?? null}::text is null or machine_key = ${input.machine_key ?? null})
        and (not ${input.overdue_only}::boolean or (status = 'open' and due_at is not null and due_at < ${now}))`;
    const rows = await ctx.db`
      select * from endpoint_credential_cases
      where ${matches}
      order by (status = 'open') desc, due_at asc nulls last, last_write_at desc, id asc
      limit ${input.limit}`;
    const [late] = await ctx.db<{ count: number }[]>`
      select count(*)::int as count from endpoint_credential_cases
      where ${matches} and status = 'open' and due_at < ${now}`;
    const items = rows.map((row) => {
      const parsed = endpointCredentialCaseFromRow(row);
      const overdue =
        parsed.status === 'open' &&
        parsed.due_at !== null &&
        parsed.due_at.getTime() < now.getTime();
      return { ...parsed, overdue };
    });
    return {
      as_of: now,
      overdue_count: late?.count ?? 0,
      items,
    };
  },
});

export const endpointCredsCaseClose = defineCapability({
  name: 'endpointcreds.case_close',
  title: 'Manually close an endpoint credential-file case',
  description:
    'Records an administrator manual close (for example when a device was wiped or returned) ' +
    'with a mandatory reason. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    close_reason: trimmedText(3, 1000),
  }),
  output: endpointCredentialCaseSchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    // Acquire the per-machine advisory lock before locking the case row so concurrent
    // events_ingest calls for the same machine serialize cleanly.
    const [peek] = await ctx.db<{ machine_key: string }[]>`
      select machine_key from endpoint_credential_cases where id = ${input.id}::uuid`;
    if (!peek) throw new PanoptesError('not_found', 'endpoint credential case not found');
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'panoptes:endpointcreds:' + peek.machine_key}::text, 0))`;
    const [existing] = await ctx.db<{ id: string; status: string }[]>`
      select id, status from endpoint_credential_cases where id = ${input.id}::uuid for update`;
    if (!existing) throw new PanoptesError('not_found', 'endpoint credential case not found');
    if (existing.status !== 'open') {
      throw new PanoptesError('conflict', 'endpoint credential case is already closed');
    }
    const [updated] = await ctx.db`
      update endpoint_credential_cases
      set status = 'closed_manual',
          closed_at = ${now},
          closed_by = ${adminId}::uuid,
          close_reason = ${input.close_reason.trim()},
          updated_at = ${now}
      where id = ${input.id}::uuid and status = 'open'
      returning *`;
    return endpointCredentialCaseFromRow(updated);
  },
});

const weeklySummaryRowSchema = z.object({
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
  mode: z.enum(ENDPOINT_CREDENTIAL_POLICY_MODES),
  machines_7d: z.int().min(0),
  files_7d: z.int().min(0),
  machines_prev_7d: z.int().min(0),
  files_prev_7d: z.int().min(0),
  machines_delta: z.int(),
  files_delta: z.int(),
  open_cases: z.int().min(0),
  overdue_cases: z.int().min(0),
});

export const endpointCredsWeeklySummary = defineCapability({
  name: 'endpointcreds.weekly_summary',
  title: 'Summarize weekly endpoint credential-file hygiene trends',
  description:
    'Computes an upper-inclusive 7-day (window_start, now] vs prior-7-day ' +
    '(prior_window_start, window_start] rollup of distinct machines and credential files written ' +
    'across all endpoint credential classes alongside open and overdue case counts.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    window_start: z.date(),
    prior_window_start: z.date(),
    items: z.array(weeklySummaryRowSchema),
  }),
  async handler(ctx) {
    const now = ctx.now();
    const windowStart = new Date(now.getTime() - 7 * DAY_MS);
    const priorWindowStart = new Date(now.getTime() - 14 * DAY_MS);
    const policies = await loadEffectivePolicies(ctx.db);

    const [eventRows, caseRows] = await Promise.all([
      ctx.db<
        {
          credential_class: EndpointCredentialClass;
          machines_7d: number;
          files_7d: number;
          machines_prev_7d: number;
          files_prev_7d: number;
        }[]
      >`
        with linux as (
          select distinct machine_key from endpoint_credential_events where os_family = 'linux'
        ), writes as (
          -- One file can have events of several families on a machine that has reported linux.
          select e.credential_class, e.machine_key, e.observed_at,
                 e.machine_key || ':' || case when l.machine_key is null then e.path_hash
                                              else e.exact_path_hash end as file
          from endpoint_credential_events e
          left join linux l on l.machine_key = e.machine_key
          where e.event_kind in ('created', 'modified')
            and e.observed_at > ${priorWindowStart}
            and e.observed_at <= ${now}
        )
        select
          credential_class,
          count(distinct machine_key) filter (where observed_at > ${windowStart})::int
            as machines_7d,
          count(distinct file) filter (where observed_at > ${windowStart})::int as files_7d,
          count(distinct machine_key) filter (where observed_at <= ${windowStart})::int
            as machines_prev_7d,
          count(distinct file) filter (where observed_at <= ${windowStart})::int as files_prev_7d
        from writes
        group by credential_class`,
      ctx.db<
        {
          credential_class: EndpointCredentialClass;
          open_cases: number;
          overdue_cases: number;
        }[]
      >`
        select
          credential_class,
          count(*)::int as open_cases,
          count(*) filter (where due_at is not null and due_at < ${now})::int as overdue_cases
        from endpoint_credential_cases
        where status = 'open'
        group by credential_class`,
    ]);

    const evMap = new Map(eventRows.map((r) => [r.credential_class, r] as const));
    const caseMap = new Map(caseRows.map((r) => [r.credential_class, r] as const));

    return {
      as_of: now,
      window_start: windowStart,
      prior_window_start: priorWindowStart,
      items: ENDPOINT_CREDENTIAL_CLASSES.map((cls) => {
        const policy = policies.get(cls)!;
        const ev = evMap.get(cls);
        const cs = caseMap.get(cls);
        const m7 = ev?.machines_7d ?? 0;
        const f7 = ev?.files_7d ?? 0;
        const mp = ev?.machines_prev_7d ?? 0;
        const fp = ev?.files_prev_7d ?? 0;
        return {
          credential_class: cls,
          mode: policy.mode,
          machines_7d: m7,
          files_7d: f7,
          machines_prev_7d: mp,
          files_prev_7d: fp,
          machines_delta: m7 - mp,
          files_delta: f7 - fp,
          open_cases: cs?.open_cases ?? 0,
          overdue_cases: cs?.overdue_cases ?? 0,
        };
      }),
    };
  },
});

export const endpointCredentialCapabilities = [
  endpointCredsPolicyList,
  endpointCredsPolicyUpsert,
  endpointCredsEventsIngest,
  endpointCredsCasesList,
  endpointCredsCaseClose,
  endpointCredsWeeklySummary,
] as const;
