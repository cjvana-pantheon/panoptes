// Jira ticketing policies: configure, preview and approve them, and read what they track. The
// worker does the writing to Jira (apps/worker/src/ticketing.ts).
//   ticketing.policy_list, ticketing.policy_upsert, ticketing.policy_mode_set,
//   ticketing.plan_preview, ticketing.runs_list, ticketing.run_get,
//   ticketing.links_list, ticketing.items_list, ticketing.link_resolve, ticketing.link_exception_set
import {
  COVERAGE_STATUSES,
  PanoptesError,
  SEVERITIES,
  type StoredTicketingPolicy,
  TICKETING_GROUPING_MODES,
  TICKETING_ITEM_STATES,
  TICKETING_SYNC_LINK_STATES,
  TICKETING_SYNC_MODES,
  jiraFieldMappingSchema,
  plannedRunActions,
  readTicketingPolicy,
  ticketDeskUrl,
  ticketingConfigHash,
  ticketingSyncItemFromRow,
  ticketingSyncItemSchema,
  ticketingSyncLinkFromRow,
  ticketingSyncLinkSchema,
  ticketingSyncPolicyFromRow,
  ticketingSyncPolicySchema,
  ticketingSyncRunActionFromRow,
  ticketingSyncRunActionSchema,
  ticketingSyncRunFromRow,
  ticketingSyncRunSchema,
  untrusted,
  untrustedJson,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
} from './define.js';
import { assertActiveAdmin, trimmedText } from './fleet-shared.js';
import { draftTicketingPlan, jiraSink, ticketingPolicy } from './ticketing-plan.js';

/** How recent the preview behind an approval must be. */
export const PREVIEW_APPROVAL_MAX_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;

const count = z.int().min(0);
const listCursor = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional();
const pointer = (row: Record<string, unknown>) => [
  z.string().parse(row.pointer),
  z.guid().parse(row.id),
];
const pageOf = <T>(item: z.ZodType<T>) =>
  z.object({ as_of: z.date(), items: z.array(item), next_cursor: z.string().nullable() });

export const ticketingPolicyList = defineCapability({
  name: 'ticketing.policy_list',
  title: 'List Jira ticketing policies',
  description:
    'Lists Jira ticketing policies with their mode, gates, grouping, field mapping and last run. ' +
    'A disabled policy does nothing. In preview mode the worker stores what it would do and only ' +
    'reads the Jira field list. In live mode it writes to Jira.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ include_disabled: z.boolean().default(true) }),
  output: z.object({ as_of: z.date(), items: z.array(ticketingSyncPolicySchema) }),
  async handler(ctx, input) {
    const rows = await ctx.db`
      select * from ticketing_sync_policies
      where ${input.include_disabled}::boolean or enabled
      order by name collate "C"`;
    return { as_of: ctx.now(), items: rows.map(ticketingSyncPolicyFromRow) };
  },
});

const transitionNames = z.array(trimmedText(1, 120)).min(1).max(10);

/** Every setting an administrator can change, with no default: one left out keeps its value. */
const policySettings = {
  alert_sink_id: z.guid().nullable().optional(),
  project_key: z
    .string()
    .regex(/^[A-Z][A-Z0-9_]{1,15}$/)
    .optional(),
  issue_type: trimmedText(1, 64).optional(),
  grouping_mode: z.enum(TICKETING_GROUPING_MODES).optional(),
  min_severity: z.enum(SEVERITIES).optional(),
  kev_bypasses_min_severity: z.boolean().optional(),
  require_fix_available: z.boolean().optional(),
  bypass_fix_gate_for_kev: z.boolean().optional(),
  exclude_sandbox: z.boolean().optional(),
  skip_p2_not_exploitable: z.boolean().optional(),
  honor_vex_not_affected: z.boolean().optional(),
  allow_lower_only_writeback: z.boolean().optional(),
  auto_close_resolved: z.boolean().optional(),
  reopen_window_days: z.int().min(0).max(90).optional(),
  close_transitions: transitionNames.optional(),
  reopen_transitions: transitionNames.optional(),
  max_creates_per_run: z.int().min(1).max(200).optional(),
  sync_interval_minutes: z.int().min(15).max(1440).optional(),
  max_description_chars: z.int().min(4000).max(32000).optional(),
  exclude_path_globs: z.array(trimmedText(1, 200)).max(32).optional(),
  field_mapping: jiraFieldMappingSchema.optional(),
  labels: z
    .array(
      z
        .string()
        .regex(/^[A-Za-z0-9._-]{1,64}$/)
        .refine((label) => !/^panoptes-[0-9a-f]{24}$/.test(label), {
          message: 'this form is kept for the label that marks one ticket',
        })
    )
    .max(10)
    .optional(),
  enabled: z.boolean().optional(),
};
type PolicySetting = keyof typeof policySettings;

export const ticketingPolicyUpsert = defineCapability({
  name: 'ticketing.policy_upsert',
  title: 'Create or update a Jira ticketing policy',
  description:
    'Creates a ticketing policy, or changes the one with this name. A setting left out keeps its ' +
    'value. A new policy is disabled and in preview mode. Changing a setting that decides what is ' +
    'written to Jira puts a live policy back in preview, to be approved again. Tickets use the ' +
    'site, account and token of a Jira alert sink, which can itself stay disabled. Signed-in ' +
    'administrators only, never over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({ name: trimmedText(1, 120), ...policySettings }),
  output: ticketingSyncPolicySchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const adminId = await assertActiveAdmin(db, ctx.actor);
    const now = ctx.now();
    const { name, ...given } = input;
    const changes = Object.fromEntries(
      Object.entries(given).filter(([, value]) => value !== undefined)
    ) as Partial<Pick<StoredTicketingPolicy, PolicySetting>>;
    if (changes.alert_sink_id && (await jiraSink(db, changes.alert_sink_id)) === null) {
      throw new PanoptesError('not_found', 'alert_sink_id must name a Jira alert sink');
    }
    await db`
      insert into ticketing_sync_policies (name, project_key, created_by, created_at, updated_at)
      select ${name.trim()}, ${changes.project_key ?? null}, ${adminId}::uuid, ${now}, ${now}
      where ${changes.project_key ?? null}::text is not null
      on conflict (name) do nothing`;
    const [row] = await db`
      select * from ticketing_sync_policies where name = ${name.trim()} for update`;
    if (row === undefined) {
      throw new PanoptesError('invalid_input', 'a new policy needs a project_key');
    }
    const before = readTicketingPolicy(row);
    const after = { ...before, ...changes };
    const sink = await jiraSink(db, after.alert_sink_id);
    if (after.enabled && sink === null) {
      throw new PanoptesError('invalid_input', 'an enabled policy needs a Jira alert sink');
    }
    const approved =
      before.mode === 'live' && before.approved_config_hash === ticketingConfigHash(after, sink);
    const [saved] = await db`
      update ticketing_sync_policies set
        alert_sink_id = ${after.alert_sink_id}, project_key = ${after.project_key},
        issue_type = ${after.issue_type.trim()}, grouping_mode = ${after.grouping_mode},
        min_severity = ${after.min_severity},
        kev_bypasses_min_severity = ${after.kev_bypasses_min_severity},
        require_fix_available = ${after.require_fix_available},
        bypass_fix_gate_for_kev = ${after.bypass_fix_gate_for_kev},
        exclude_sandbox = ${after.exclude_sandbox},
        skip_p2_not_exploitable = ${after.skip_p2_not_exploitable},
        honor_vex_not_affected = ${after.honor_vex_not_affected},
        allow_lower_only_writeback = ${after.allow_lower_only_writeback},
        auto_close_resolved = ${after.auto_close_resolved},
        reopen_window_days = ${after.reopen_window_days},
        close_transitions = ${after.close_transitions},
        reopen_transitions = ${after.reopen_transitions},
        max_creates_per_run = ${after.max_creates_per_run},
        sync_interval_minutes = ${after.sync_interval_minutes},
        max_description_chars = ${after.max_description_chars},
        exclude_path_globs = ${after.exclude_path_globs},
        field_mapping = ${db.json(after.field_mapping)}, labels = ${after.labels},
        enabled = ${after.enabled},
        mode = ${approved ? 'live' : 'preview'},
        approved_config_hash = ${approved ? before.approved_config_hash : null},
        approved_by = ${approved ? before.approved_by : null},
        approved_at = ${approved ? before.approved_at : null},
        next_run_at = null, updated_at = ${now}
      where id = ${before.id}
      returning *`;
    return ticketingSyncPolicyFromRow(saved);
  },
});

/** The newest preview, as long as it can stand behind an approval. */
async function approvablePreview(
  db: TransactionSql,
  policy: StoredTicketingPolicy,
  runId: string,
  hash: string,
  now: Date
): Promise<void> {
  const refuse = (message: string) => new PanoptesError('conflict', message);
  const [run] = await db<{ plan_hash: string | null; config_hash: string }[]>`
    select plan_hash, config_hash from ticketing_sync_runs
    where id = ${runId} and policy_id = ${policy.id} and mode = 'preview'`;
  if (run === undefined) {
    throw new PanoptesError('not_found', 'preview_run_id must name a preview run of this policy');
  }
  if (run.config_hash !== hash) {
    throw refuse('the settings changed after this preview; approve a preview made with them');
  }
  const [latest] = await db<
    { plan_hash: string | null; status: string; field_check: string; finished_at: Date }[]
  >`
    select plan_hash, status, field_check, finished_at from ticketing_sync_runs
    where policy_id = ${policy.id} and mode = 'preview' and config_hash = ${hash}
    order by started_at desc, id desc limit 1`;
  if (latest === undefined || latest.status === 'error') {
    throw refuse('the last preview failed; see ticketing.runs_list');
  }
  if (latest.plan_hash !== run.plan_hash) {
    throw refuse('a newer preview has a different plan; look at that one first');
  }
  if (latest.field_check !== 'ok') {
    throw refuse('Jira does not have every mapped field and option; see field_problems in the run');
  }
  if (latest.finished_at.getTime() < now.getTime() - PREVIEW_APPROVAL_MAX_DAYS * DAY_MS) {
    throw refuse(`the last preview is over ${PREVIEW_APPROVAL_MAX_DAYS} days old`);
  }
}

export const ticketingPolicyModeSet = defineCapability({
  name: 'ticketing.policy_mode_set',
  title: 'Approve a ticketing policy for live mode, or put it back in preview',
  description:
    'Live mode lets the worker create, update, close and reopen Jira tickets. It needs the id of a ' +
    'preview run with the current settings and the current plan, in which Jira had every mapped ' +
    'field and option. One Jira project can have one live policy, and none while another policy ' +
    'still has open tickets there, because two could open two tickets for one finding. Preview ' +
    'mode stops all writes to Jira at once. Signed-in administrators only, never over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    policy_id: z.guid(),
    mode: z.enum(TICKETING_SYNC_MODES),
    preview_run_id: z.guid().optional(),
  }),
  output: ticketingSyncPolicySchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const adminId = await assertActiveAdmin(db, ctx.actor);
    const now = ctx.now();
    // Two approvals for one project must not pass each other.
    await db`select pg_advisory_xact_lock(hashtextextended('ticketing.live', 0))`;
    await db`select 1 from ticketing_sync_policies where id = ${input.policy_id} for update`;
    const policy = await ticketingPolicy(db, input.policy_id);
    let hash: string | null = null;
    if (input.mode === 'live') {
      const sink = await jiraSink(db, policy.alert_sink_id);
      if (sink === null || !policy.enabled) {
        throw new PanoptesError('conflict', 'enable the policy with a Jira alert sink first');
      }
      if (input.preview_run_id === undefined) {
        throw new PanoptesError('invalid_input', 'live mode needs a preview_run_id');
      }
      const [other] = await db<{ name: string }[]>`
        select p.name from ticketing_sync_policies p join alert_sinks s on s.id = p.alert_sink_id
        where p.mode = 'live' and p.id <> ${policy.id} and p.project_key = ${policy.project_key}
          and s.target_config ->> 'site_url' = ${sink.site_url} limit 1`;
      if (other !== undefined) {
        throw new PanoptesError('conflict', 'another live policy already writes to this project');
      }
      const [left] = await db<{ name: string }[]>`
        select p.name from ticketing_sync_links l
        join ticketing_sync_policies p on p.id = l.policy_id
        left join alert_sinks s on s.id = p.alert_sink_id
        where l.policy_id <> ${policy.id} and l.project_key = ${policy.project_key}
          and ${sink.site_url} in (l.site_url, s.target_config ->> 'site_url')
          and l.state in ('creating', 'create_unknown', 'open', 'missing') limit 1`;
      if (left !== undefined) {
        throw new PanoptesError(
          'conflict',
          'another policy still has open tickets in this project, and this one would open them again; change that policy instead'
        );
      }
      hash = ticketingConfigHash(policy, sink);
      await approvablePreview(db, policy, input.preview_run_id, hash, now);
    }
    const [saved] = await db`
      update ticketing_sync_policies set
        mode = ${input.mode}, approved_config_hash = ${hash},
        approved_by = ${hash === null ? null : adminId}::uuid,
        approved_at = ${hash === null ? null : now}, next_run_at = null, updated_at = ${now}
      where id = ${policy.id}
      returning *`;
    return ticketingSyncPolicyFromRow(saved);
  },
});

const previewActionSchema = ticketingSyncRunActionSchema.omit({ run_id: true });

export const ticketingPlanPreview = defineCapability({
  name: 'ticketing.plan_preview',
  title: 'Preview what a ticketing policy would do now',
  description:
    'Plans one policy against the stored inventory and returns the Jira writes a live run would ' +
    'make, without calling Jira or storing anything. actions holds the first ones and ' +
    'actions_total counts them all. skipped_counts says why findings get no ticket. A ' +
    'coverage_status other than complete means some hosts are missing, old or not checked, so an ' +
    'empty plan does not mean nothing is affected. The worker stores the same plan on its ' +
    'schedule (ticketing.runs_list), and on a large inventory that is the one to read.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ policy_id: z.guid(), limit: pageLimitSchema }),
  output: z.object({
    as_of: z.date(),
    policy_id: z.guid(),
    mode: z.enum(TICKETING_SYNC_MODES),
    config_hash: z.string(),
    plan_hash: z.string(),
    coverage_status: z.enum(COVERAGE_STATUSES),
    finding_count: count,
    tracked_count: count,
    skipped_counts: z.record(z.string(), count),
    new_tickets: count,
    actions_total: count,
    actions: z.array(previewActionSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const draft = await draftTicketingPlan(ctx.db, input.policy_id, now, {
      deskUrl: ticketDeskUrl((ctx.env ?? process.env).PANOPTES_PUBLIC_URL),
      ...(ctx.assertActive ? { assertActive: ctx.assertActive } : {}),
    });
    const actions = plannedRunActions(draft.work);
    return {
      as_of: now,
      policy_id: draft.policy.id,
      mode: draft.policy.mode,
      config_hash: draft.config_hash,
      plan_hash: draft.work.plan_hash,
      coverage_status: draft.coverage.status,
      finding_count: draft.finding_count,
      tracked_count: draft.plan.tracked_count,
      skipped_counts: draft.skipped,
      new_tickets: draft.plan.creates.length,
      actions_total: actions.length,
      actions: actions.slice(0, input.limit).map((action, index) => ({
        ...action,
        position: index + 1,
        group_label: untrusted(action.group_label),
        note: action.note === null ? null : untrusted(action.note),
        detail: untrustedJson(action.detail),
      })),
    };
  },
});

export const ticketingRunsList = defineCapability({
  name: 'ticketing.runs_list',
  title: 'List ticketing runs',
  description:
    'Lists what the worker did for ticketing policies, newest first. partial means something was ' +
    'left for a later run or needs a person, and summary says what. unresolved_create_count ' +
    'counts tickets whose create was sent and never confirmed (ticketing.link_resolve). Read the ' +
    'planned or finished writes of a run with ticketing.run_get.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    policy_id: z.guid().optional(),
    limit: pageLimitSchema,
    cursor: listCursor,
  }),
  output: pageOf(ticketingSyncRunSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *, to_char(started_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
      from ticketing_sync_runs
      where true
        ${input.policy_id === undefined ? db`` : db`and policy_id = ${input.policy_id}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (started_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by started_at desc, id desc
      limit ${input.limit + 1}`;
    return { as_of: ctx.now(), ...pageFrom(rows, input.limit, ticketingSyncRunFromRow, pointer) };
  },
});

const positionCursor = cursorSchema(z.tuple([z.string().regex(/^[0-9]{1,9}$/)])).optional();

export const ticketingRunGet = defineCapability({
  name: 'ticketing.run_get',
  title: 'Read the writes one ticketing run planned or made',
  description:
    'Returns one run and its actions in order: each ticket, what changed and the outcome. A ' +
    'preview whose plan is the same as an earlier one returns the actions stored with that one.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ run_id: z.guid(), limit: pageLimitSchema, cursor: positionCursor }),
  output: z.object({
    as_of: z.date(),
    run: ticketingSyncRunSchema,
    items: z.array(ticketingSyncRunActionSchema),
    next_cursor: z.string().nullable(),
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db`select * from ticketing_sync_runs where id = ${input.run_id}`;
    if (row === undefined) throw new PanoptesError('not_found', 'ticketing run not found');
    const run = ticketingSyncRunFromRow(row);
    const rows = await ctx.db`
      select * from ticketing_sync_run_actions
      where run_id = ${run.plan_run_id ?? run.id} and position > ${Number(input.cursor?.[0] ?? 0)}
      order by position limit ${input.limit + 1}`;
    return {
      as_of: ctx.now(),
      run,
      ...pageFrom(rows, input.limit, ticketingSyncRunActionFromRow, (last) => [
        String(last.position),
      ]),
    };
  },
});

export const ticketingLinksList = defineCapability({
  name: 'ticketing.links_list',
  title: 'List the Jira tickets ticketing policies track',
  description:
    'Lists tracked tickets, newest first, with their Jira key, state and the severity Jira last ' +
    'showed. create_unknown means a create was sent and never confirmed, so Jira may already have ' +
    'the ticket. missing means Jira no longer shows it to the sink account. closed_manual means a ' +
    'person closed it, and nothing reopens it. A ticket whose site_url is not sink_site_url is on ' +
    'another Jira site than the sink of its policy points at now, and is left alone.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    policy_id: z.guid().optional(),
    state: z.enum(TICKETING_SYNC_LINK_STATES).optional(),
    limit: pageLimitSchema,
    cursor: listCursor,
  }),
  output: pageOf(ticketingSyncLinkSchema.extend({ sink_site_url: z.string().nullable() })),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer,
        (select s.target_config ->> 'site_url' from ticketing_sync_policies p
         join alert_sinks s on s.id = p.alert_sink_id
         where p.id = ticketing_sync_links.policy_id) as sink_site_url
      from ticketing_sync_links
      where true
        ${input.policy_id === undefined ? db`` : db`and policy_id = ${input.policy_id}`}
        ${input.state === undefined ? db`` : db`and state = ${input.state}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (created_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;
    const read = (row: Record<string, unknown>) => ({
      ...ticketingSyncLinkFromRow(row),
      sink_site_url: typeof row.sink_site_url === 'string' ? row.sink_site_url : null,
    });
    return { as_of: ctx.now(), ...pageFrom(rows, input.limit, read, pointer) };
  },
});

export const ticketingItemsList = defineCapability({
  name: 'ticketing.items_list',
  title: 'List the findings on tracked Jira tickets',
  description:
    'Lists the findings tied to tickets, newest first, with the state and reason that decide ' +
    'whether a ticket may close. Only resolved and resource_retired count as done. ' +
    'withdrawn_claim is not a fix: the same version is still installed. A finding with ' +
    'superseded_at set came back after its ticket was closed and is on a newer one.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    policy_id: z.guid().optional(),
    link_id: z.guid().optional(),
    state: z.enum(TICKETING_ITEM_STATES).optional(),
    limit: pageLimitSchema,
    cursor: listCursor,
  }),
  output: pageOf(ticketingSyncItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
      from ticketing_sync_items
      where true
        ${input.policy_id === undefined ? db`` : db`and policy_id = ${input.policy_id}`}
        ${input.link_id === undefined ? db`` : db`and link_id = ${input.link_id}`}
        ${input.state === undefined ? db`` : db`and state = ${input.state}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (created_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;
    return { as_of: ctx.now(), ...pageFrom(rows, input.limit, ticketingSyncItemFromRow, pointer) };
  },
});

export const ticketingLinkResolve = defineCapability({
  name: 'ticketing.link_resolve',
  title: 'Settle a ticket whose create was never confirmed, or that went missing',
  description:
    'For a ticket in state create_unknown or missing, or on another Jira site than the sink points ' +
    'at now. Give issue_key when Jira has the ticket: the ' +
    "next live run checks that it carries this ticket's marker label and tracks it from then on. " +
    'Give null when Jira has no such ticket, and the next live run creates it if its findings are ' +
    'still affected. Look for the marker label in Jira first, because a wrong null makes a ' +
    'duplicate. Signed-in administrators only, never over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    link_id: z.guid(),
    issue_key: z
      .string()
      .regex(/^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,10}$/)
      .nullable(),
  }),
  output: ticketingSyncLinkSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    await assertActiveAdmin(db, ctx.actor);
    const now = ctx.now();
    // The worker writes links while it holds the policy, so the policy row comes first here too.
    const [policy] = await db<{ busy: boolean; alert_sink_id: string | null }[]>`
      select coalesce(p.lease_expires_at > ${now}, false) as busy, p.alert_sink_id
      from ticketing_sync_policies p
      where p.id = (select policy_id from ticketing_sync_links where id = ${input.link_id})
      for update`;
    if (policy === undefined) throw new PanoptesError('not_found', 'ticket link not found');
    if (policy.busy) {
      throw new PanoptesError('conflict', 'a run of this policy is under way; try again after it');
    }
    const [link] = await db<{ state: string; site_url: string }[]>`
      select state, site_url from ticketing_sync_links where id = ${input.link_id} for update`;
    const site = (await jiraSink(db, policy.alert_sink_id))?.site_url ?? link?.site_url;
    if (
      !link ||
      site === undefined ||
      (site === link.site_url && !['creating', 'create_unknown', 'missing'].includes(link.state))
    ) {
      throw new PanoptesError('conflict', 'this ticket is not waiting for an answer');
    }
    if (input.issue_key !== null) {
      const [taken] = await db`
        select 1 from ticketing_sync_links
        where site_url = ${site} and external_issue_key = ${input.issue_key}
          and id <> ${input.link_id}`;
      if (taken) throw new PanoptesError('conflict', 'another tracked ticket has this key');
    }
    const [saved] = await db`
      update ticketing_sync_links set
        state = ${input.issue_key === null ? 'create_failed' : 'create_unknown'},
        site_url = ${site}, external_issue_key = ${input.issue_key}, external_issue_id = null,
        closed_at = null, content_hash = null, attachment_hash = null,
        pending_action = null, pending_after = null, last_error = null, updated_at = ${now}
      where id = ${input.link_id}
      returning *`;
    if (input.issue_key === null) {
      await db`
        update ticketing_sync_items set listed_at = null, updated_at = ${now}
        where link_id = ${input.link_id} and listed_at is not null`;
    }
    return ticketingSyncLinkFromRow(saved);
  },
});

export const ticketingLinkExceptionSet = defineCapability({
  name: 'ticketing.link_exception_set',
  title: 'Put a Jira ticket under a risk exception, or end it',
  description:
    'While a ticket is under an exception its severity is left alone and new findings go to ' +
    'another ticket. It still closes once every finding on it is fixed. until ends the exception ' +
    'by itself, and null keeps it until it is ended here. Signed-in administrators only, never ' +
    'over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z
    .strictObject({
      link_id: z.guid(),
      excepted: z.boolean(),
      until: z.iso.datetime({ offset: true }).nullable().default(null),
      note: trimmedText(1, 1000).nullable().default(null),
    })
    .refine((input) => input.excepted || (input.until === null && input.note === null), {
      message: 'until and note belong to an exception',
    }),
  output: ticketingSyncLinkSchema,
  async handler(ctx, input) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const until = input.until === null ? null : new Date(input.until);
    if (until !== null && until <= now) {
      throw new PanoptesError('invalid_input', 'until must be in the future');
    }
    const [saved] = await ctx.db`
      update ticketing_sync_links set
        excepted_at = ${input.excepted ? now : null}, exception_until = ${until},
        exception_note = ${input.note}, updated_at = ${now}
      where id = ${input.link_id}
      returning *`;
    if (saved === undefined) throw new PanoptesError('not_found', 'ticket link not found');
    return ticketingSyncLinkFromRow(saved);
  },
});

export const ticketingSyncCapabilities = [
  ticketingPolicyList,
  ticketingPolicyUpsert,
  ticketingPolicyModeSet,
  ticketingPlanPreview,
  ticketingRunsList,
  ticketingRunGet,
  ticketingLinksList,
  ticketingItemsList,
  ticketingLinkResolve,
  ticketingLinkExceptionSet,
] as const;
