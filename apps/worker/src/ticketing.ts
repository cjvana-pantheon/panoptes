// Runs the Jira ticketing policies that are due. A policy in preview reads the inventory and Jira's
// field list and stores what it would do. A live one does it (ticketing-live.ts), as long as its
// settings and its sink's site are still the ones an administrator approved.
import { randomUUID } from 'node:crypto';
import {
  PanoptesError,
  type RunAction,
  type StoredTicketingPolicy,
  type TicketingSyncMode,
  type TicketingSyncRunStatus,
  alertSinkSecretRow,
  plainLine,
  plannedRunActions,
  readTicketingPolicy,
  ticketDeskUrl,
  ticketingConfigHash,
} from '@panoptes/core';
import {
  type JiraSinkTarget,
  type TicketingDraft,
  draftTicketingPlan,
  jiraSink,
} from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { alertSinkSecretAad, openOpaqueSecret, readModelKeyEncryptionKey } from '@panoptes/models';
import { safeErrorTag } from './error-tag.js';
import { JiraClient, type JiraClientOptions, JiraSyncStopped } from './notifications/jira-sync.js';
import { parseSinkHostAllowlist } from './notifications/ssrf.js';
import { LiveRun, RunEnded, RunReport, TICKETING_LEASE_MS, checkFields } from './ticketing-live.js';

const MINUTE = 60_000;
/** Policies one cycle runs. The rest are still due a minute later. */
const MAX_RUNS_PER_CYCLE = 10;
const ACTION_BATCH = 100;

type Env = Readonly<Record<string, string | undefined>>;
export interface TicketingOptions {
  readonly env?: Env;
  readonly transport?: Pick<JiraClientOptions, 'fetcher' | 'resolve' | 'sleep' | 'timeoutMs'>;
}

interface Claim {
  readonly policy: StoredTicketingPolicy;
  readonly leaseId: string;
  readonly sink: JiraSinkTarget | null;
  /** Why a live policy was put back in preview just now. */
  readonly demoted: string | null;
}

const LIVE_CHANGED =
  'Put back in preview: its settings, or the Jira site of its sink, are not the ones that were approved.';

async function claimDue(db: Sql, now: Date): Promise<Claim | null> {
  return db.begin(async (tx): Promise<Claim | null> => {
    const until = new Date(now.getTime() + TICKETING_LEASE_MS);
    const leaseId = randomUUID();
    // next_run_at moves with the lease. A settings change during the run sets it back to null, and
    // the run then leaves it, so the new settings are used at once.
    const [row] = await tx`
      with due as (
        select id from ticketing_sync_policies
        where enabled and (next_run_at is null or next_run_at <= ${now})
          and (lease_expires_at is null or lease_expires_at <= ${now})
        order by next_run_at nulls first, id limit 1 for update skip locked
      )
      update ticketing_sync_policies p
      set lease_id = ${leaseId}, lease_expires_at = ${until}, next_run_at = ${until}
      from due where p.id = due.id returning p.*`;
    if (row === undefined) return null;
    const policy = readTicketingPolicy(row);
    const sink = await jiraSink(tx, policy.alert_sink_id);
    if (
      policy.mode === 'preview' ||
      policy.approved_config_hash === ticketingConfigHash(policy, sink)
    ) {
      return { policy, leaseId, sink, demoted: null };
    }
    const [back] = await tx`
      update ticketing_sync_policies set mode = 'preview', approved_config_hash = null,
        approved_by = null, approved_at = null, updated_at = ${now}
      where id = ${policy.id} returning *`;
    return { policy: readTicketingPolicy(back), leaseId, sink, demoted: LIVE_CHANGED };
  });
}

async function sinkSecret(
  db: Sql,
  sinkId: string,
  fingerprint: string | null,
  env: Env
): Promise<string | null> {
  // A new credential may belong to a different site than the one this run claimed.
  const [row] = await db`
    select * from alert_sink_secrets
    where sink_id = ${sinkId} and secret_fingerprint = ${fingerprint}`;
  const masterKey = row === undefined ? null : await readModelKeyEncryptionKey(env);
  if (masterKey === null) return null;
  try {
    const sealed = alertSinkSecretRow.parse(row);
    return openOpaqueSecret(
      alertSinkSecretAad(sinkId),
      {
        keyVersion: sealed.key_version,
        iv: Buffer.from(sealed.iv),
        ciphertext: Buffer.from(sealed.ciphertext),
        authTag: Buffer.from(sealed.auth_tag),
      },
      masterKey
    );
  } catch {
    return null;
  } finally {
    masterKey.fill(0);
  }
}

function allowedHosts(env: Env): readonly string[] | null {
  try {
    return parseSinkHostAllowlist(env.PANOPTES_SINK_WEBHOOK_HOSTS);
  } catch {
    return null;
  }
}

const some = (count: number, one: string, many: string): string =>
  `${count} ${count === 1 ? one : many}`;

interface Outcome {
  readonly mode: TicketingSyncMode;
  readonly report: RunReport;
  readonly actions: readonly RunAction[];
  /** Why the run ended early, or null when it got to the end. */
  readonly ended: string | null;
  readonly retryMs: number | null;
  readonly notes: readonly string[];
}

/** The tickets with one of these actions. Only a planned create has no key, and each is one ticket. */
const ticketsWith = (
  actions: readonly RunAction[],
  wanted: RunAction['outcome'],
  names: readonly RunAction['action'][]
): Set<string> =>
  new Set(
    actions.flatMap(({ action, outcome, issue_key: key }, index) =>
      outcome === wanted && names.includes(action) ? [key ?? `new ${index}`] : []
    )
  );
const having = (actions: readonly RunAction[], ...outcomes: RunAction['outcome'][]): number =>
  actions.filter(({ outcome }) => outcomes.includes(outcome)).length;

function counted({ mode, report, actions, ended }: Outcome) {
  // In a preview, what a live run would do.
  const outcome = mode === 'live' ? 'done' : 'planned';
  const on = (...names: RunAction['action'][]) => ticketsWith(actions, outcome, names);
  const created = on('create');
  const updated = [
    ...on('set_severity', 'set_kev', 'update_description', 'comment', 'attach'),
  ].filter((ticket) => !created.has(ticket)).length;
  const counts = {
    created_count: created.size,
    updated_count: updated,
    closed_count: on('close').size,
    reopened_count: on('reopen').size,
    deferred_count: having(actions, 'deferred'),
    error_count: having(actions, 'failed', 'unknown'),
  };
  const incomplete =
    having(actions, 'blocked', 'failed', 'unknown') +
      (mode === 'live' ? counts.deferred_count : 0) +
      report.problem_count +
      report.field_problems.length >
      0 || report.field_check !== 'ok';
  const status: TicketingSyncRunStatus = ended !== null ? 'error' : incomplete ? 'partial' : 'ok';
  return { ...counts, status };
}

function summarize(outcome: Outcome, counts: ReturnType<typeof counted>): string {
  const { mode, report, actions, ended, notes } = outcome;
  const tickets = (count: number) => some(count, 'ticket', 'tickets');
  const parts = [...notes];
  if (ended !== null) parts.push(`Ended early: ${ended}`);
  if (mode === 'preview' && report.draft !== null) {
    parts.push(
      `Preview only, nothing was written to Jira. A live run would create ${tickets(counts.created_count)}, change ${tickets(counts.updated_count)}, close ${counts.closed_count} and open ${counts.reopened_count} again.`
    );
    if (counts.deferred_count > 0) {
      parts.push(
        `${some(counts.deferred_count, 'more ticket waits', 'more tickets wait')} for later runs.`
      );
    }
  } else if (mode === 'live') {
    parts.push(
      `Created ${tickets(counts.created_count)}, changed ${counts.updated_count}, closed ${counts.closed_count} and opened ${counts.reopened_count} again.`
    );
    if (counts.deferred_count > 0) {
      parts.push(`${some(counts.deferred_count, 'write is', 'writes are')} left for a later run.`);
    }
  }
  const blocked = having(actions, 'blocked', 'failed', 'unknown');
  if (blocked > 0) {
    parts.push(
      `${some(blocked, 'action needs', 'actions need')} a look: see their notes in this run.`
    );
  }
  if (report.problem_count > 0) {
    parts.push(
      `${some(report.problem_count, 'ticket has', 'tickets have')} a problem: see last_error in ticketing.links_list.`
    );
  }
  if (report.field_problems.length > 0) {
    parts.push('Jira does not match the field mapping: see field_problems.');
  }
  if (report.draft !== null && report.draft.coverage.status !== 'complete') {
    parts.push(
      'The inventory is incomplete, so findings can be missing. Nothing is closed because of that.'
    );
  }
  return plainLine(parts.join(' ')).slice(0, 2_000).toWellFormed();
}

async function finish(
  db: Sql,
  claim: Claim,
  outcome: Outcome,
  startedAt: Date,
  finishedAt: Date
): Promise<void> {
  const { policy, leaseId, sink, demoted } = claim;
  const { mode, report, actions, retryMs } = outcome;
  const { draft } = report;
  const { status, ...counts } = counted(outcome);
  const next = new Date(finishedAt.getTime() + (retryMs ?? policy.sync_interval_minutes * MINUTE));
  await db.begin(async (tx) => {
    const planHash = draft?.work.plan_hash ?? null;
    // A preview with the plan of the last one points at it instead of storing it again.
    const [same] =
      mode === 'preview' && planHash !== null
        ? await tx<{ id: string }[]>`
            select id from (
              select id, plan_hash from ticketing_sync_runs
              where policy_id = ${policy.id} and mode = 'preview' and plan_hash is not null
                and plan_run_id is null
              order by started_at desc, id desc limit 1
            ) last where plan_hash = ${planHash}`
        : [];
    const [unresolved] = await tx<{ count: number }[]>`
      select count(*)::int as count from ticketing_sync_links
      where policy_id = ${policy.id} and state in ('creating', 'create_unknown')`;
    const [run] = await tx<{ id: string }[]>`
      insert into ticketing_sync_runs ${tx({
        policy_id: policy.id,
        mode,
        status,
        config_hash: draft?.config_hash ?? ticketingConfigHash(policy, sink),
        finding_count: draft?.finding_count ?? 0,
        tracked_count: draft?.plan.tracked_count ?? 0,
        ...counts,
        unresolved_create_count: unresolved?.count ?? 0,
        skipped_counts: tx.json({ ...draft?.skipped }),
        field_check: report.field_check,
        field_problems: report.field_problems
          .slice(0, 50)
          .map((text) => plainLine(text).slice(0, 500)),
        coverage_status: draft?.coverage.status ?? null,
        plan_hash: planHash,
        plan_run_id: same?.id ?? null,
        summary: summarize(outcome, { status, ...counts }),
        started_at: startedAt,
        finished_at: finishedAt,
      })} returning id`;
    const lines = same === undefined ? actions : [];
    for (let start = 0; start < lines.length; start += ACTION_BATCH) {
      await tx`
        insert into ticketing_sync_run_actions ${tx(
          lines.slice(start, start + ACTION_BATCH).map((line, index) => ({
            run_id: run!.id,
            position: start + index + 1,
            ...line,
            detail: tx.json(line.detail),
          }))
        )}`;
    }
    await tx`
      update ticketing_sync_policies set
        lease_id = null, lease_expires_at = null, last_run_at = ${finishedAt},
        last_run_status = ${status},
        next_run_at = case when next_run_at is null then null else ${next}::timestamptz end
      where id = ${policy.id} and lease_id = ${leaseId}`;
    if (
      having(actions, 'done') > 0 ||
      demoted !== null ||
      (status === 'error' && policy.last_run_status !== 'error')
    ) {
      await tx`
        insert into audit_log (at, actor_kind, capability, outcome, target_kind, target_id, args)
        values (${finishedAt}, 'system', 'ticketing.sync', ${status === 'error' ? 'error' : 'ok'},
                'ticketing_sync_policy', ${policy.id},
                ${tx.json({ run_id: run!.id, mode, status, demoted: demoted !== null, ...counts })})`;
    }
  });
}

async function runClaim(
  db: Sql,
  claim: Claim,
  clock: () => Date,
  signal: AbortSignal | undefined,
  options: TicketingOptions
): Promise<Error | undefined> {
  const { policy, leaseId, sink, demoted } = claim;
  const env = options.env ?? process.env;
  const startedAt = clock();
  const report = new RunReport();
  const live = policy.mode === 'live';
  const hash = ticketingConfigHash(policy, sink);
  const stopped = () => {
    if (signal?.aborted) throw new JiraSyncStopped('The worker is stopping.');
  };
  const draft = async (): Promise<TicketingDraft> => {
    const drafted = await db.begin('isolation level repeatable read read only', (tx) =>
      draftTicketingPlan(tx, policy.id, clock(), {
        deskUrl: ticketDeskUrl(env.PANOPTES_PUBLIC_URL),
        assertActive: stopped,
      })
    );
    if (drafted.config_hash !== hash) {
      throw new JiraSyncStopped('The settings changed during the run.');
    }
    return drafted;
  };
  /** A sink edit can leave the policy row unchanged. Check both before each write or retry. */
  const beforeWrite = async () => {
    await db.begin(async (tx) => {
      const held = await tx`
        update ticketing_sync_policies
        set lease_expires_at = ${new Date(clock().getTime() + TICKETING_LEASE_MS)}
        where id = ${policy.id} and lease_id = ${leaseId} and enabled and mode = 'live'
          and approved_config_hash = ${hash} and alert_sink_id = ${policy.alert_sink_id}
        returning id`;
      if (held.length === 0) {
        throw new JiraSyncStopped(
          'The policy was turned off, changed or taken over during the run.'
        );
      }
      const current = await jiraSink(tx, policy.alert_sink_id);
      if (
        current === null ||
        current.secret_fingerprint !== sink?.secret_fingerprint ||
        ticketingConfigHash(policy, current) !== hash
      ) {
        throw new JiraSyncStopped('The Jira connection changed during the run.');
      }
    });
  };

  const notes = demoted === null ? [] : [demoted];
  let ended: string | null = null;
  let retryMs: number | null = null;
  let unexpected: Error | undefined;
  try {
    const secret =
      sink === null || policy.alert_sink_id === null
        ? null
        : await sinkSecret(db, policy.alert_sink_id, sink.secret_fingerprint, env);
    const hosts = allowedHosts(env);
    const unusable =
      sink === null
        ? 'The policy has no Jira alert sink, or its sink was deleted.'
        : secret === null
          ? 'The token of the Jira alert sink is not set or can not be read.'
          : hosts === null
            ? 'PANOPTES_SINK_WEBHOOK_HOSTS is not a list of host names.'
            : null;
    const jira =
      sink === null || secret === null || hosts === null
        ? null
        : new JiraClient(
            { siteUrl: sink.site_url, secret, email: sink.email },
            {
              ...options.transport,
              webhookAllowedHosts: hosts,
              now: clock,
              beforeWrite,
              ...(signal ? { signal } : {}),
            }
          );
    if (live) {
      if (sink === null || jira === null) throw new RunEnded(unusable!, null);
      await new LiveRun(
        { db, policy, leaseId, siteUrl: sink.site_url, jira, clock, draft },
        report
      ).run();
    } else {
      report.draft = await draft();
      const fields = jira === null ? null : await checkFields(jira, policy);
      if (fields?.ok) {
        report.field_problems = fields.value.problems;
        report.field_check = fields.value.problems.length === 0 ? 'ok' : 'failed';
      } else {
        if (fields?.kind === 'rate_limited' && fields.retryAfterMs !== null) {
          retryMs = Math.max(policy.sync_interval_minutes * MINUTE, fields.retryAfterMs);
        }
        notes.push(
          `The Jira fields were not checked, which live mode needs: ${fields?.message ?? unusable!}`
        );
      }
    }
  } catch (error) {
    if (error instanceof RunEnded) {
      ended = error.message;
      retryMs = error.retryMs;
    } else if (error instanceof JiraSyncStopped) {
      ended = error.message;
      retryMs = MINUTE;
    } else if (error instanceof PanoptesError) {
      ended = error.message;
    } else {
      ended = `An unexpected error (${safeErrorTag(error)}).`;
      unexpected = error instanceof Error ? error : new Error('Ticketing run failed');
    }
  }
  const actions = live
    ? report.actions
    : report.draft === null
      ? []
      : plannedRunActions(report.draft.work);
  await finish(
    db,
    claim,
    { mode: policy.mode, report, actions, ended, retryMs, notes },
    startedAt,
    clock()
  );
  return unexpected;
}

/** Off until an administrator enables a policy, and writes to Jira only once one is live. */
export async function runTicketingCycle(
  db: Sql,
  now: Date,
  signal?: AbortSignal,
  options: TicketingOptions = {}
): Promise<void> {
  const began = performance.now();
  const clock = () => new Date(now.getTime() + Math.floor(performance.now() - began));
  let unexpected: Error | undefined;
  for (let runs = 0; runs < MAX_RUNS_PER_CYCLE && !signal?.aborted; runs += 1) {
    const claim = await claimDue(db, clock());
    if (claim === null) break;
    const error = await runClaim(db, claim, clock, signal, options);
    unexpected ??= error;
  }
  if (unexpected !== undefined) throw unexpected;
}

export const ticketingCycle = (db: Sql, now: Date, signal?: AbortSignal): Promise<void> =>
  runTicketingCycle(db, now, signal);
