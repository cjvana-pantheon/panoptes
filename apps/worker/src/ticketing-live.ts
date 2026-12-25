// One live run of a ticketing policy. It settles creates that were never confirmed, reads the tracked
// tickets, plans against the stored inventory, then writes one ticket at a time. Every step is stored
// before its request or right after it, so a run that stops anywhere leaves rows the next one can go
// on from.
import {
  type CreateWork,
  type JiraFieldMapping,
  type JiraOption,
  type PlannedAction,
  type PlannedCreate,
  type PlannedUpdate,
  type RunAction,
  type Severity,
  type StoredTicketingLink,
  type StoredTicketingPolicy,
  type TicketActionOutcome,
  type StoredTicketingItem,
  type TicketItem,
  type TicketText,
  type TicketingFieldCheck,
  type TicketingPlan,
  attachmentName,
  canonicalHash,
  checkJiraFields,
  createItems,
  describesFinding,
  isCutShort,
  isDone,
  isLowerSeverity,
  liveSeverity,
  plainLine,
  readJiraOption,
  readTicketingItem,
  readTicketingLink,
  renderAddedComment,
  renderNote,
  utcDate,
} from '@panoptes/core';
import { type TicketingDraft, isExcepted } from '@panoptes/capabilities';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  JIRA_BULK_ISSUES,
  type JiraChange,
  type JiraClient,
  type JiraFailure,
  type JiraIssue,
  type JiraResult,
  JiraSyncStopped,
  type JiraTransition,
} from './notifications/jira-sync.js';

const MINUTE = 60_000;
const OUTAGE_RETRY = 15 * MINUTE;
const RATE_LIMIT_RETRY = 5 * MINUTE;
/** Requests that got no answer, each after its own retries, before the run ends. */
const MAX_UNANSWERED = 3;
/** Creates Jira refused in one run before the rest are left for later. */
const MAX_REFUSED_CREATES = 3;
const STORE_BATCH = 1_000;
/** How far Jira's clock may be ahead of this one. */
const CLOCK_SLACK = 5 * MINUTE;
export const TICKETING_LEASE_MS = 20 * MINUTE;

/** Ends a run early. What was done stays done. `retryMs` is null to keep the policy's interval. */
export class RunEnded extends Error {
  constructor(
    message: string,
    readonly retryMs: number | null
  ) {
    super(message);
    this.name = 'RunEnded';
  }
}

const endedBy = (failure: JiraFailure): RunEnded =>
  new RunEnded(
    failure.message,
    failure.kind === 'rate_limited'
      ? Math.max(MINUTE, failure.retryAfterMs ?? RATE_LIMIT_RETRY)
      : failure.kind === 'lost' || failure.kind === 'unsent'
        ? OUTAGE_RETRY
        : null
  );

type Target = Pick<RunAction, 'group_label' | 'part_index' | 'issue_key'>;

/** What a run found out and did. It is filled as the run goes, so one that ends early still has it. */
export class RunReport {
  readonly actions: RunAction[] = [];
  draft: TicketingDraft | null = null;
  field_check: TicketingFieldCheck = 'not_checked';
  field_problems: readonly string[] = [];
  /** Tickets whose row says what is wrong with them. */
  problem_count = 0;
  private readonly handled = new Set<PlannedAction>();

  add(
    planned: PlannedAction,
    outcome: TicketActionOutcome,
    target: Target,
    note: string | null = planned.note
  ): void {
    this.handled.add(planned);
    // A live ticket shows its own description. Only a preview has to keep one.
    const detail = Object.fromEntries(
      Object.entries(planned.detail).filter(([name]) => name !== 'description')
    );
    this.actions.push({
      action: planned.action,
      outcome,
      ...target,
      note: note === null ? null : plainLine(note).slice(0, 1_000).toWellFormed(),
      detail,
    });
  }

  /** The planned write turned out not to be needed. */
  drop(planned: PlannedAction): void {
    this.handled.add(planned);
  }

  /** Reports every planned write that was not reached, and the ones past the cap. */
  leaveRest(): void {
    if (this.draft === null) return;
    const { updates, creates, later } = this.draft.work;
    const note = 'The run ended before it got here.';
    for (const { work, actions } of updates) {
      for (const action of actions) {
        if (!this.handled.has(action)) this.add(action, 'deferred', targetOf(work.link), note);
      }
    }
    for (const { work, action } of creates) {
      if (!this.handled.has(action)) this.add(action, 'deferred', newTarget(work), note);
    }
    for (const { work, action } of later) this.add(action, 'deferred', newTarget(work));
  }
}

/** Compares the policy's mapping with the fields Jira has. A failure to ask is not a problem found. */
export async function checkFields(
  jira: JiraClient,
  policy: Pick<StoredTicketingPolicy, 'project_key' | 'issue_type' | 'field_mapping'>
): Promise<JiraResult<{ readonly problems: readonly string[]; readonly issueTypeId: string }>> {
  const found = await jira.createFields(policy.project_key, policy.issue_type);
  const none = (problem: string) =>
    ({ ok: true, value: { problems: [problem], issueTypeId: '' } }) as const;
  if (!found.ok) {
    return found.kind === 'not_found'
      ? none(`Jira shows the sink account no project ${policy.project_key} to create tickets in.`)
      : found;
  }
  if (found.value === null) {
    return none(`The project has no issue type named ${policy.issue_type}.`);
  }
  return {
    ok: true,
    value: {
      problems: checkJiraFields(policy.field_mapping, found.value.fields),
      issueTypeId: found.value.id,
    },
  };
}

/**
 * The first transition the policy names, by its own name or by the status it leads to. It has to end
 * in the right category, so a status that only sounds closed is never taken for one.
 */
export function chooseTransition(
  offered: readonly JiraTransition[],
  names: readonly string[],
  done: boolean
): JiraTransition | undefined {
  const plain = (text: string) => text.trim().toLowerCase();
  for (const name of names.map(plain)) {
    const found = offered.find(
      (entry) => entry.done === done && (plain(entry.name) === name || plain(entry.to) === name)
    );
    if (found) return found;
  }
  return undefined;
}

const targetOf = (
  link: Pick<StoredTicketingLink, 'group_label' | 'part_index' | 'external_issue_key'>
): Target => ({
  group_label: link.group_label,
  part_index: link.part_index,
  issue_key: link.external_issue_key,
});
const newTarget = (work: CreateWork, key: string | null = null): Target => ({
  group_label: work.label,
  part_index: work.part_index,
  issue_key: key,
});
const refOf = (link: StoredTicketingLink): string =>
  link.external_issue_id ?? link.external_issue_key!;

/** The text of a comment, whatever else its document holds. */
function documentText(node: unknown): string {
  if (Array.isArray(node)) return node.map(documentText).join('');
  if (typeof node !== 'object' || node === null) return '';
  const { text, content } = node as { text?: unknown; content?: unknown };
  return `${typeof text === 'string' ? text : ''}${documentText(content)}`;
}

/** The lines of a description. */
function documentLines(node: unknown): string[] {
  const content = typeof node === 'object' && node !== null && 'content' in node && node.content;
  return Array.isArray(content) ? content.map(documentText) : [];
}

const statusChanges = (history: readonly JiraChange[]) =>
  history.filter(({ field }) => field === 'status');

type LinkColumns = Partial<
  Omit<StoredTicketingLink, 'id' | 'policy_id' | 'created_at' | 'updated_at'>
>;
const NOT_PENDING = { pending_action: null, pending_after: null } as const;

/** The parts of a tracked finding a run can change. */
const itemColumns = (item: TicketItem) => ({
  claimed_as: item.claimed_as,
  resource_name: item.resource_name,
  owner_team: item.owner_team,
  software_ids: item.software_ids,
  installed_versions: item.installed_versions,
  fixed_versions: item.fixed_versions,
  fixed_os_builds: item.fixed_os_builds,
  effective_severity: item.effective_severity,
  kev_state: item.kev_state,
  affected_at: item.affected_at,
  state: item.state,
  state_reason: item.state_reason,
});

export interface LiveContext {
  readonly db: Sql;
  readonly policy: StoredTicketingPolicy;
  readonly leaseId: string;
  readonly siteUrl: string;
  readonly jira: JiraClient;
  readonly clock: () => Date;
  readonly draft: () => Promise<TicketingDraft>;
}

export class LiveRun {
  /** The account the sink signs in as. */
  private me = '';
  private issueTypeId = '';
  private unanswered = 0;
  private readonly mapping: JiraFieldMapping;
  private readonly fieldIds: readonly string[];
  /** What is wrong with a ticket, by link id. */
  private readonly problems = new Map<string, string[]>();

  constructor(
    private readonly ctx: LiveContext,
    readonly report: RunReport
  ) {
    this.mapping = ctx.policy.field_mapping;
    this.fieldIds = [this.mapping.severity_field_id, this.mapping.kev_field_id].filter(
      (id) => id !== undefined
    );
  }

  async run(): Promise<void> {
    const { report } = this;
    try {
      const me = await this.ctx.jira.myself();
      if (!me.ok) throw endedBy(me);
      this.me = me.value;
      const fields = await checkFields(this.ctx.jira, this.ctx.policy);
      if (!fields.ok) throw endedBy(fields);
      this.issueTypeId = fields.value.issueTypeId;
      report.field_problems = fields.value.problems;
      report.field_check = fields.value.problems.length === 0 ? 'ok' : 'failed';
      await this.settleCreates();
      await this.followSite();
      await this.observe();
      report.draft = await this.ctx.draft();
      const { plan, work } = report.draft;
      await this.saveFindings(plan);
      for (const update of work.updates) await this.update(update);
      await this.createAll(work.creates);
      await this.saveProblems(true);
    } catch (error) {
      if (error instanceof RunEnded) await this.saveProblems(false);
      throw error;
    } finally {
      report.problem_count = this.problems.size;
      report.leaveRest();
    }
  }

  /**
   * Whether this policy made a change. An account it signed in as before counts until its last use.
   * Anyone else is a person, or another tool.
   */
  private mine({ by, at }: Pick<JiraChange, 'by' | 'at'>): boolean {
    if (by === null || by === this.me) return by !== null;
    const { jira_accounts: earlier } = this.ctx.policy;
    return Object.hasOwn(earlier, by) && at.getTime() <= earlier[by]!.getTime() + CLOCK_SLACK;
  }

  /** The same for something Jira gives no time for. */
  private wrote(by: string | null): boolean {
    return by !== null && (by === this.me || Object.hasOwn(this.ctx.policy.jira_accounts, by));
  }

  // Storage. Every change needs the lease, and renews it.

  private async guarded<T>(work: (tx: TransactionSql) => Promise<T>): Promise<T> {
    const { db, policy, leaseId, clock } = this.ctx;
    const done = await db.begin(async (tx) => {
      const now = clock();
      const held = await tx`
        update ticketing_sync_policies
        set lease_expires_at = ${new Date(now.getTime() + TICKETING_LEASE_MS)},
            jira_accounts = jira_accounts || jsonb_build_object(${this.me}::text, ${now}::timestamptz)
        where id = ${policy.id} and lease_id = ${leaseId} returning id`;
      if (held.length === 0) throw new JiraSyncStopped('Another worker took over this policy.');
      return work(tx);
    });
    return done;
  }

  private async links(where: ReturnType<Sql>): Promise<StoredTicketingLink[]> {
    const rows = await this.ctx.db`
      select l.* from ticketing_sync_links l
      where l.policy_id = ${this.ctx.policy.id} and ${where} order by l.created_at, l.id`;
    return rows.map(readTicketingLink);
  }

  private async setLink(tx: TransactionSql, id: string, columns: LinkColumns): Promise<void> {
    await tx`
      update ticketing_sync_links set ${tx({ ...columns, updated_at: this.ctx.clock() })}
      where id = ${id}`;
  }

  private async saveLink(id: string, columns: LinkColumns): Promise<void> {
    await this.guarded((tx) => this.setLink(tx, id, columns));
  }

  private async saveChanges(
    tx: TransactionSql,
    changes: TicketingPlan['tickets'][number]['tracked']
  ): Promise<void> {
    const now = this.ctx.clock();
    const rows = changes.flatMap(({ before, after }) => {
      const next = itemColumns(after);
      return JSON.stringify(itemColumns(before)) === JSON.stringify(next)
        ? []
        : [{ id: before.id, ...next }];
    });
    for (let start = 0; start < rows.length; start += STORE_BATCH) {
      await tx`
        update ticketing_sync_items i set
          claimed_as = n.claimed_as, resource_name = n.resource_name, owner_team = n.owner_team,
          software_ids = n.software_ids, installed_versions = n.installed_versions,
          fixed_versions = n.fixed_versions, fixed_os_builds = n.fixed_os_builds,
          effective_severity = n.effective_severity, kev_state = n.kev_state,
          affected_at = n.affected_at, state = n.state, state_reason = n.state_reason,
          state_changed_at = case when i.state = n.state then i.state_changed_at else ${now} end,
          listed_at = case
            when i.state in ('resolved', 'resource_retired')
              and n.state not in ('resolved', 'resource_retired')
              and exists (select 1 from ticketing_sync_links l
                          where l.id = i.link_id and l.state = 'closed_manual')
            then null else i.listed_at end,
          updated_at = ${now}
        from jsonb_to_recordset(
          ${JSON.stringify(rows.slice(start, start + STORE_BATCH))}::text::jsonb
        ) as n(
          id uuid, claimed_as text[], resource_name text, owner_team text, software_ids uuid[],
          installed_versions text[], fixed_versions text[], fixed_os_builds text[],
          effective_severity text, kev_state text, affected_at timestamptz, state text,
          state_reason text)
        where i.id = n.id`;
    }
  }

  private async supersede(tx: TransactionSql, ids: readonly string[]): Promise<void> {
    if (ids.length === 0) return;
    const now = this.ctx.clock();
    await tx`
      update ticketing_sync_items set superseded_at = ${now}, updated_at = ${now}
      where id = any(${[...ids]}::uuid[]) and superseded_at is null`;
  }

  private async saveNew(
    tx: TransactionSql,
    linkId: string,
    added: CreateWork['added']
  ): Promise<void> {
    const now = this.ctx.clock();
    await this.supersede(
      tx,
      added.flatMap(({ replaces }) => replaces ?? [])
    );
    for (let start = 0; start < added.length; start += STORE_BATCH) {
      const rows = added.slice(start, start + STORE_BATCH).map(({ item }) => item);
      await tx`
        insert into ticketing_sync_items
          (policy_id, link_id, vuln_id, claimed_as, cloud_resource_id, resource_uid,
           resource_name, owner_team, software_ids, package_name, installed_versions,
           fixed_versions, fixed_os_builds, source_layer, location_path, original_severity,
           effective_severity, kev_state, first_detected, affected_at, state, state_reason,
           state_changed_at, created_at, updated_at)
        select ${this.ctx.policy.id}, ${linkId}, n.vuln_id, n.claimed_as, n.cloud_resource_id,
               n.resource_uid, n.resource_name, n.owner_team, n.software_ids, n.package_name,
               n.installed_versions, n.fixed_versions, n.fixed_os_builds, n.source_layer,
               n.location_path, n.original_severity, n.effective_severity, n.kev_state,
               n.first_detected, n.affected_at, n.state, n.state_reason, ${now}, ${now}, ${now}
        from jsonb_to_recordset(${JSON.stringify(rows)}::text::jsonb) as n(
          vuln_id text, claimed_as text[], cloud_resource_id uuid, resource_uid text,
          resource_name text, owner_team text, software_ids uuid[], package_name text,
          installed_versions text[], fixed_versions text[], fixed_os_builds text[],
          source_layer text, location_path text, original_severity text, effective_severity text,
          kev_state text, first_detected date, affected_at timestamptz, state text,
          state_reason text)`;
    }
  }

  private async setListed(tx: TransactionSql, linkId: string, listed = true): Promise<void> {
    await tx`
      update ticketing_sync_items set listed_at = ${listed ? this.ctx.clock() : null}
      where link_id = ${linkId} and superseded_at is null
        and (listed_at is null) = ${listed}::boolean`;
  }

  /**
   * Stores what the plan learned about every finding, and the new ones that join a ticket. A ticket to
   * open again waits until it is open: if a person closed it in the meantime, its findings must still
   * count as fixed and come back.
   */
  private async saveFindings(plan: TicketingPlan): Promise<void> {
    const tickets = plan.tickets.filter(({ action }) => action !== 'reopen');
    await this.guarded(async (tx) => {
      await this.supersede(tx, plan.superseded);
      await this.saveChanges(
        tx,
        tickets.flatMap(({ tracked }) => tracked)
      );
      for (const { link, added } of tickets) await this.saveNew(tx, link.id, added);
    });
  }

  private problem(linkId: string, text: string): void {
    this.problems.set(linkId, [...(this.problems.get(linkId) ?? []), text]);
  }

  /** `complete` also clears the ones that are gone. A run that ended early did not look at them all. */
  private async saveProblems(complete: boolean): Promise<void> {
    for (const link of await this.links(this.ctx.db`true`)) {
      const found = this.problems.get(link.id);
      const text =
        found === undefined ? null : plainLine(found.join(' ')).slice(0, 1_000).toWellFormed();
      const stale = complete && link.state !== 'create_failed';
      if (link.last_error !== text && (text !== null || stale)) {
        await this.saveLink(link.id, { last_error: text });
      }
    }
  }

  // Reading Jira.

  /**
   * Takes note of a failed request, and ends the run when more of them would fail too. A 403 does not
   * say that: one ticket can be restricted, or a project can have attachments turned off.
   */
  private failed(failure: JiraFailure): string {
    if (failure.status === 401 || failure.kind === 'rate_limited') throw endedBy(failure);
    if (failure.kind === 'lost' || failure.kind === 'unsent') {
      this.unanswered += 1;
      if (this.unanswered >= MAX_UNANSWERED) throw endedBy(failure);
    }
    return failure.message;
  }

  /** Reports a write that did not go through, then does the same. */
  private refused(link: StoredTicketingLink, planned: PlannedAction, failure: JiraFailure): void {
    this.report.add(
      planned,
      failure.kind === 'lost' ? 'unknown' : 'failed',
      targetOf(link),
      failure.message
    );
    this.problem(link.id, failure.message);
    this.failed(failure);
  }

  private blocked(link: StoredTicketingLink, planned: PlannedAction, reason: string): void {
    this.report.add(planned, 'blocked', targetOf(link), reason);
    this.problem(link.id, reason);
  }

  /** What Jira shows in the mapped fields, as the ticket's row keeps it. */
  private shown(issue: JiraIssue): Pick<LinkColumns, 'synced_severity' | 'kev_flagged'> {
    const { severity_field_id: severity, kev_field_id: kev, kev_options: answers } = this.mapping;
    const level = severity ? liveSeverity(this.mapping, issue.fields[severity]) : 'empty';
    const flag = kev && answers ? readJiraOption(answers, issue.fields[kev]) : null;
    return {
      synced_severity: typeof level === 'string' && level !== 'empty' ? level : null,
      kev_flagged: flag?.kind === 'mapped' && flag.names.includes('yes'),
    };
  }

  /**
   * The ticket's state in Jira. When a move was sent and its result was not stored, the ticket's
   * history says whether it went through and whether a person moved it afterwards. A ticket with no
   * `last_synced_at` also needs it: a desk restored from an older backup doesn't know its own moves,
   * and another site can have an older copy of the ticket. Otherwise a move that is not stored is a
   * person's, who can share the sink's account.
   */
  private async stateOf(
    link: Pick<
      StoredTicketingLink,
      'state' | 'closed_at' | 'pending_action' | 'pending_after' | 'last_synced_at'
    >,
    issue: JiraIssue
  ): Promise<JiraResult<Pick<StoredTicketingLink, 'state' | 'closed_at'>>> {
    const { pending_after: after } = link;
    const open = { state: 'open', closed_at: null } as const;
    const manual = {
      state: 'closed_manual',
      closed_at: link.state === 'closed_manual' ? link.closed_at : this.ctx.clock(),
    } as const;
    const kept = { state: link.state, closed_at: link.closed_at };
    const closed = link.state === 'closed_by_automation';
    const known = link.last_synced_at !== null || link.state === 'closed_manual';
    if (after === null && (known || (!closed && !issue.done))) {
      return { ok: true, value: closed ? kept : issue.done ? manual : open };
    }
    const history = await this.ctx.jira.history(issue.id);
    if (!history.ok) return history;
    if (after === null) {
      const moves = statusChanges(history.value).map((move) => ({ ...move, own: this.mine(move) }));
      const move = moves.at(-1);
      if (move?.own === true) {
        return {
          ok: true,
          value: issue.done ? { state: 'closed_by_automation', closed_at: move.at } : open,
        };
      }
      if (closed && link.closed_at !== null) {
        const known = link.closed_at.getTime();
        const ours = moves.filter(({ own, at }) => own && at.getTime() >= known - CLOCK_SLACK);
        const later = ours.filter(({ at }) => at.getTime() > known + CLOCK_SLACK);
        // Its own moves take turns: opened again, closed again. After a close, what a person does to
        // the ticket changes nothing here. A copy of the ticket has no such close in its history.
        if (ours.length > 0 && later.length % 2 === 0) {
          return { ok: true, value: { ...kept, closed_at: later.at(-1)?.at ?? link.closed_at } };
        }
      }
      if (!issue.done) return { ok: true, value: open };
      if (move === undefined) return { ok: true, value: closed ? kept : manual };
      return { ok: true, value: { state: 'closed_manual', closed_at: move.at } };
    }
    const since = statusChanges(history.value).filter(({ at }) => at > after);
    const ours = since.findLast((change) => this.mine(change));
    const last = since.at(-1);
    if (link.pending_action === 'reopen') {
      return {
        ok: true,
        value: !issue.done ? open : last === undefined ? kept : manual,
      };
    }
    if (ours === undefined || (issue.done && last !== ours)) {
      return { ok: true, value: issue.done ? manual : open };
    }
    // If a person opened it again after that, it counts as closed here, so it is not closed again.
    return { ok: true, value: { state: 'closed_by_automation', closed_at: ours.at } };
  }

  // Creates that were never confirmed.

  /** Looks for their tickets. It never creates one again. */
  private async settleCreates(): Promise<void> {
    const { db, policy, jira, clock } = this.ctx;
    await this.guarded(
      (tx) => tx`
        update ticketing_sync_links set state = 'create_unknown', updated_at = ${clock()}
        where policy_id = ${policy.id} and state = 'creating'`
    );
    const waiting = await this.links(db`l.state = 'create_unknown'`);
    for (const link of waiting) {
      const key = link.external_issue_key;
      const found = key === null ? await this.byMarker(link.marker) : null;
      if (found !== null && !found.ok) {
        this.problem(link.id, this.failed(found));
        continue;
      }
      if (found?.value === null) continue;
      if (typeof found?.value === 'string') {
        this.problem(link.id, found.value);
        continue;
      }
      const issue = await jira.issue(found?.value.id ?? key!, this.fieldIds);
      if (issue.ok && issue.value.labels.includes(link.marker)) {
        await this.adopt(link, issue.value);
      } else if (issue.ok || issue.kind === 'not_found') {
        this.problem(
          link.id,
          `${key ?? 'The ticket'} ${issue.ok ? `does not have the label ${link.marker}` : 'is not visible to the sink account'}. Correct it, or give another key with ticketing.link_resolve.`
        );
      } else {
        this.problem(link.id, this.failed(issue));
      }
    }
  }

  /**
   * The ticket behind a marker, null when Jira shows none, or what is wrong. Cloning a ticket copies
   * its labels, so the one this account created counts.
   */
  private async byMarker(marker: string): Promise<JiraResult<JiraIssue | string | null>> {
    const found = await this.ctx.jira.byMarker(marker);
    if (!found.ok) return found;
    const own = found.value.filter(({ creator }) => this.wrote(creator));
    const [first, ...others] = own.length > 0 ? own : found.value;
    if (first === undefined) return { ok: true, value: null };
    return {
      ok: true,
      value:
        others.length === 0
          ? first
          : `More than one ticket has the label ${marker}: ${[first, ...others]
              .slice(0, 5)
              .map(({ key }) => key)
              .join(', ')}. Take it off all but one.`,
    };
  }

  /** Ties a ticket Jira already has to its row. False when another row has it. */
  private async adopt(
    link: Pick<StoredTicketingLink, 'id' | 'group_label' | 'part_index'>,
    issue: JiraIssue
  ): Promise<void> {
    const { db, jira, siteUrl, clock } = this.ctx;
    const [taken] = await db`
      select 1 from ticketing_sync_links
      where site_url = ${siteUrl} and external_issue_key = ${issue.key} and id <> ${link.id}`;
    if (taken) {
      this.problem(
        link.id,
        `${issue.key} has this ticket's marker label, but is tracked as another one.`
      );
      return;
    }
    let state: LinkColumns = { state: 'open', closed_at: null };
    let told: ((item: StoredTicketingItem) => boolean) | null = null;
    if (issue.done) {
      const history = await jira.history(issue.id);
      if (!history.ok) {
        this.problem(link.id, this.failed(history));
        return;
      }
      const last = statusChanges(history.value).at(-1);
      const closedAt = last?.at ?? clock();
      state = {
        state: last !== undefined && this.mine(last) ? 'closed_by_automation' : 'closed_manual',
        closed_at: closedAt,
      };
      const lines = documentLines(issue.description);
      told =
        isCutShort(lines) || this.touched(issue, history.value, 'description')
          ? (item) => utcDate(item.first_detected) <= utcDate(closedAt)
          : (item) => describesFinding(lines, item);
    }
    await this.guarded(async (tx) => {
      await this.setLink(tx, link.id, {
        ...state,
        ...NOT_PENDING,
        site_url: siteUrl,
        external_issue_key: issue.key,
        external_issue_id: issue.id,
        last_synced_at: clock(),
        ...this.shown(issue),
      });
      if (told !== null) await this.setTold(tx, link.id, told);
    });
    this.report.add(
      { action: 'adopt', note: null, detail: {} },
      'done',
      { group_label: link.group_label, part_index: link.part_index, issue_key: issue.key },
      'Jira already had a ticket with this marker label.'
    );
  }

  /**
   * Marks the findings that whoever closed the ticket was told about: the ones its description lists,
   * or all that were detected by then when a person changed it or it had no room for every one.
   */
  private async setTold(
    tx: TransactionSql,
    linkId: string,
    told: (item: StoredTicketingItem) => boolean
  ): Promise<void> {
    const rows = await tx`
      select * from ticketing_sync_items
      where link_id = ${linkId} and superseded_at is null and listed_at is null`;
    const ids = rows
      .map(readTicketingItem)
      .filter(told)
      .map(({ id }) => id);
    await tx`
      update ticketing_sync_items set listed_at = ${this.ctx.clock()}
      where id = any(${ids}::uuid[])`;
  }

  // Tracked tickets.

  /**
   * Takes the tickets of another site along when this one has the same key with the same marker label,
   * as a renamed site does.
   */
  private async followSite(): Promise<void> {
    const { db, siteUrl, jira } = this.ctx;
    const away = await this.links(db`
      l.site_url <> ${siteUrl} and l.external_issue_key is not null and l.state <> 'create_unknown'
      and not exists (
        select 1 from ticketing_sync_links o
        where o.site_url = ${siteUrl} and o.external_issue_key = l.external_issue_key)`);
    for (let start = 0; start < away.length; start += JIRA_BULK_ISSUES) {
      const batch = away.slice(start, start + JIRA_BULK_ISSUES);
      const read = await jira.issues(
        batch.map((link) => link.external_issue_key!),
        []
      );
      if (!read.ok) throw endedBy(read);
      for (const link of batch) {
        const issue = read.value.find(
          ({ key, labels }) => key === link.external_issue_key && labels.includes(link.marker)
        );
        if (issue !== undefined) {
          await this.saveLink(link.id, {
            site_url: siteUrl,
            external_issue_id: issue.id,
            last_synced_at: null,
          });
        }
      }
    }
  }

  /**
   * Reads every ticket that a person could have changed in a way that matters. One this policy closed
   * is only read when `stateOf` needs its history.
   */
  private async observe(): Promise<void> {
    const { db, siteUrl, jira, policy, clock } = this.ctx;
    const links = await this.links(db`
      l.site_url = ${siteUrl} and l.external_issue_key is not null and l.state <> 'create_unknown'
      and (l.state in ('open', 'missing') or l.pending_action is not null
        or (l.state = 'closed_by_automation' and l.last_synced_at is null)
        or (l.state = 'closed_manual' and exists (
          select 1 from ticketing_sync_items i
          where i.link_id = l.id and i.superseded_at is null
            and i.state not in ('resolved', 'resource_retired'))))`);
    for (let start = 0; start < links.length; start += JIRA_BULK_ISSUES) {
      const batch = links.slice(start, start + JIRA_BULK_ISSUES);
      const seen: string[] = [];
      const read = await jira.issues(batch.map(refOf), this.fieldIds);
      if (!read.ok) throw endedBy(read);
      const issues = new Map(
        read.value.flatMap((issue) => [
          [issue.id, issue],
          [issue.key, issue],
        ])
      );
      for (const link of batch) {
        let issue = issues.get(refOf(link));
        if (issue === undefined && link.state !== 'missing') {
          const alone = await jira.issue(refOf(link), this.fieldIds);
          if (alone.ok) issue = alone.value;
          else if (alone.kind !== 'not_found') this.problem(link.id, this.failed(alone));
          // Nothing waits on a ticket that was done, so nobody has to answer for a deleted one.
          else if (link.state === 'closed_by_automation' && link.pending_action === null) {
            seen.push(link.id);
          } else await this.saveMissing(link);
        }
        if (issue === undefined) continue;
        const state = await this.stateOf(link, issue);
        if (!state.ok) {
          this.problem(link.id, this.failed(state));
          continue;
        }
        seen.push(link.id);
        await this.saveSeen(link, issue, state.value);
        const { severity_field_id: severity } = this.mapping;
        const level = severity ? liveSeverity(this.mapping, issue.fields[severity]) : 'empty';
        if (typeof level !== 'string' && policy.allow_lower_only_writeback && !issue.done) {
          this.problem(link.id, unmappedSeverity(level.unmapped));
        }
      }
      // Saved per batch, so a run that a rate limit ends does not start over with the first history.
      if (seen.length > 0) {
        await this.guarded(
          (tx) => tx`
            update ticketing_sync_links set last_synced_at = ${clock()}
            where id = any(${seen}::uuid[])`
        );
      }
    }
  }

  private async saveSeen(
    link: StoredTicketingLink,
    issue: JiraIssue,
    state: LinkColumns
  ): Promise<void> {
    const next: LinkColumns = {
      ...state,
      ...NOT_PENDING,
      external_issue_key: issue.key,
      external_issue_id: issue.id,
      ...(issue.done ? {} : this.shown(issue)),
    };
    const known = Object.fromEntries(
      Object.keys(next).map((name) => [name, link[name as keyof StoredTicketingLink]])
    );
    // Dates have no keys of their own, so both sides are compared as JSON.
    const same = (value: object) => canonicalHash(JSON.parse(JSON.stringify(value)));
    if (same(next) !== same(known)) await this.saveLink(link.id, next);
  }

  private async saveMissing(link: StoredTicketingLink): Promise<void> {
    await this.saveLink(link.id, { state: 'missing', closed_at: null, ...NOT_PENDING });
  }

  private async update(update: PlannedUpdate): Promise<void> {
    const { report } = this;
    const [link] = await this.links(this.ctx.db`l.id = ${update.work.link.id}`);
    const planned = new Map(update.actions.map((action) => [action.action, action]));
    const attention = planned.get('attention');
    if (attention && update.work.raised === null) {
      report.add(
        attention,
        'blocked',
        targetOf(update.work.link),
        this.problems.get(update.work.link.id)?.join(' ') ?? attention.note
      );
      planned.delete('attention');
    }
    if (planned.size === 0 || link === undefined) return;
    const read = await this.ctx.jira.issue(refOf(link), this.fieldIds);
    if (!read.ok) {
      if (read.kind === 'not_found') await this.saveMissing(link);
      const [first, ...rest] = planned.values();
      for (const action of rest) report.add(action, 'failed', targetOf(link), read.message);
      this.refused(link, first!, read);
      return;
    }
    const issue = read.value;
    let history: JiraResult<readonly JiraChange[]> | undefined;
    const changes = async () => (history ??= await this.ctx.jira.history(issue.id));
    const reopen = planned.get('reopen');
    if (reopen) {
      if (!(await this.reopen(update, link, issue, reopen, changes))) {
        // The rest is for an open ticket.
        planned.delete('reopen');
        for (const action of planned.values()) report.drop(action);
        return;
      }
    } else if (issue.done) {
      // A person closed it after this run read it.
      for (const action of planned.values()) report.drop(action);
      await this.saveSeen(link, issue, { state: 'closed_manual', closed_at: this.ctx.clock() });
      return;
    }
    if (attention && update.work.raised !== null) {
      await this.tellRaised(link, issue, update.work.raised, attention, changes);
    }
    const lower = planned.get('set_severity');
    if (lower) await this.lowerSeverity(update, link, issue, lower, changes);
    history = undefined;
    const raise = planned.get('set_kev');
    if (raise) await this.raiseKev(link, issue, raise, changes);
    // A person can have edited the description while the fields were written.
    history = undefined;
    const describe = planned.get('update_description');
    if (describe) await this.describe(update, link, issue, describe, changes);
    const attach = planned.get('attach');
    if (attach) await this.attach(link.id, targetOf(link), issue, update.text!, attach);
    const close = planned.get('close');
    if (close) await this.move(link, issue, 'close', close, changes);
  }

  private async reopen(
    { work }: PlannedUpdate,
    link: StoredTicketingLink,
    issue: JiraIssue,
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<boolean> {
    if (issue.done) {
      const history = await changes();
      if (!history.ok) {
        this.refused(link, planned, history);
        return false;
      }
      const last = statusChanges(history.value).at(-1);
      if (last === undefined || !this.mine(last)) {
        await this.saveLink(link.id, { state: 'closed_manual' });
        this.blocked(
          link,
          planned,
          'A person moved it after this policy closed it, so the next run opens a new ticket.'
        );
        return false;
      }
      if (!(await this.move(link, issue, 'reopen', planned, changes))) return false;
    } else {
      // A person opened it already.
      this.report.drop(planned);
      await this.saveLink(link.id, { state: 'open', closed_at: null });
    }
    await this.guarded(async (tx) => {
      await this.saveChanges(tx, work.tracked);
      await this.saveNew(tx, link.id, work.added);
    });
    return true;
  }

  /** Moves a ticket to or from a done status, and says why in a comment. */
  private async move(
    link: StoredTicketingLink,
    issue: JiraIssue,
    kind: 'close' | 'reopen',
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<boolean> {
    const { jira, policy, clock } = this.ctx;
    const close = kind === 'close';
    const history = await changes();
    const offered = history.ok ? await jira.transitions(issue.id) : history;
    if (!history.ok || !offered.ok) {
      this.refused(link, planned, offered as JiraFailure);
      return false;
    }
    const chosen = chooseTransition(
      offered.value,
      close ? policy.close_transitions : policy.reopen_transitions,
      close
    );
    if (chosen === undefined) {
      const list = offered.value.slice(0, 10).map(({ name, to }) => `${name} (to ${to})`);
      this.blocked(
        link,
        planned,
        `Jira offers no transition from ${kind}_transitions that ${close ? 'ends in a done status' : 'leaves the done statuses'}. It offers: ${list.join(', ') || 'none'}.`
      );
      return false;
    }
    await this.saveLink(link.id, {
      pending_action: kind,
      pending_after: statusChanges(history.value).at(-1)?.at ?? new Date(0),
    });
    const sent = await jira.transition(issue.id, chosen.id);
    if (!sent.ok) {
      const now = sent.kind === 'lost' ? await jira.issue(issue.id, []) : null;
      if (now?.ok !== true || now.value.done !== close) {
        // A lost answer stays pending, and the next run reads the history.
        if (sent.kind !== 'lost') await this.saveLink(link.id, NOT_PENDING);
        this.refused(link, planned, sent);
        return false;
      }
    }
    await this.saveLink(link.id, {
      state: close ? 'closed_by_automation' : 'open',
      closed_at: close ? clock() : null,
      ...NOT_PENDING,
    });
    this.report.add(planned, 'done', targetOf(link));
    const said = await jira.comment(
      issue.id,
      renderNote(
        close
          ? 'Panoptes closed this ticket: every finding on it is fixed, or its resource is gone.'
          : 'Panoptes opened this ticket again: a finding on it is affected again.'
      )
    );
    if (!said.ok) this.refused(link, { action: 'comment', note: null, detail: {} }, said);
    return true;
  }

  // Fields. Only a value a person never touched is written.

  /** Asks for a person when Jira shows a lower severity than the inventory, unless one chose it. */
  private async tellRaised(
    link: StoredTicketingLink,
    issue: JiraIssue,
    raised: Severity,
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<void> {
    const field = this.mapping.severity_field_id!;
    const live = liveSeverity(this.mapping, issue.fields[field]);
    if (typeof live !== 'string' || live === 'empty' || !isLowerSeverity(live, raised)) {
      this.report.drop(planned);
      return;
    }
    const history = await changes();
    if (!history.ok) this.refused(link, planned, history);
    else if (this.touched(issue, history.value, field)) {
      await this.leaveToPerson(link, field);
      this.report.drop(planned);
    } else this.blocked(link, planned, planned.note!);
  }

  private async leaveToPerson(link: StoredTicketingLink, field: string): Promise<void> {
    await this.guarded(
      (tx) => tx`
        update ticketing_sync_links set
          manual_override_fields = array(
            select distinct unnest(array_append(manual_override_fields, ${field}::text)) order by 1),
          updated_at = ${this.ctx.clock()}
        where id = ${link.id}`
    );
  }

  private async lowerSeverity(
    { work }: PlannedUpdate,
    link: StoredTicketingLink,
    issue: JiraIssue,
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<void> {
    const { severity_field_id: field, severity_options: options } = this.mapping;
    const { severity: wanted } = work;
    if (!field || !options || wanted === null) return;
    const live = liveSeverity(this.mapping, issue.fields[field]);
    if (typeof live !== 'string' || live === 'empty') {
      await this.saveLink(link.id, { synced_severity: null });
      this.blocked(
        link,
        planned,
        unmappedSeverity(typeof live === 'string' ? null : live.unmapped)
      );
      return;
    }
    if (isExcepted(link, this.ctx.clock()) || !isLowerSeverity(wanted, live)) {
      this.report.drop(planned);
      return;
    }
    await this.setField(link, issue, planned, field, options[wanted], changes, (raw) => {
      const now = readJiraOption(options, raw);
      return now.kind === 'mapped' && now.names.includes(wanted);
    });
  }

  private async raiseKev(
    link: StoredTicketingLink,
    issue: JiraIssue,
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<void> {
    const { kev_field_id: field, kev_options: options } = this.mapping;
    if (!field || !options) return;
    const live = readJiraOption(options, issue.fields[field]);
    if (live.kind === 'unmapped') {
      this.blocked(
        link,
        planned,
        `The known-exploited field in Jira is ${live.label}, which is not mapped, so it is left alone.`
      );
      return;
    }
    await this.setField(link, issue, planned, field, options.yes, changes, (raw) => {
      const now = readJiraOption(options, raw);
      return now.kind === 'mapped' && now.names.includes('yes');
    });
  }

  private async setField(
    link: StoredTicketingLink,
    issue: JiraIssue,
    planned: PlannedAction,
    field: string,
    option: JiraOption,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>,
    holds: (raw: unknown) => boolean
  ): Promise<void> {
    if (this.report.field_problems.length > 0) {
      this.blocked(link, planned, this.fieldProblem());
      return;
    }
    const history = await changes();
    if (!history.ok) {
      this.refused(link, planned, history);
      return;
    }
    if (this.touched(issue, history.value, field)) {
      await this.leaveToPerson(link, field);
      this.report.add(
        planned,
        'blocked',
        targetOf(link),
        `Someone else set ${field}, so it is theirs from now on.`
      );
      return;
    }
    const sent = await this.ctx.jira.setFields(issue.id, { [field]: option });
    const after = sent.ok ? await this.ctx.jira.issue(issue.id, this.fieldIds) : sent;
    if (!after.ok) {
      this.refused(link, planned, after);
      return;
    }
    await this.saveLink(link.id, this.shown(after.value));
    if (holds(after.value.fields[field])) this.report.add(planned, 'done', targetOf(link));
    else this.blocked(link, planned, `Jira took the change to ${field} and did not keep it.`);
  }

  /** Whether anyone but this account set a field, which also counts for whoever created the ticket. */
  private touched(issue: JiraIssue, history: readonly JiraChange[], field: string): boolean {
    return (
      !this.wrote(issue.creator) ||
      history.some((change) => change.field === field && !this.mine(change))
    );
  }

  private fieldProblem(): string {
    return `Jira does not have every field and option this policy maps: ${this.report.field_problems.slice(0, 3).join(' ')}`;
  }

  /** Rewrites the description, or adds a comment when a person wrote or changed it. */
  private async describe(
    { work, text }: PlannedUpdate,
    link: StoredTicketingLink,
    issue: JiraIssue,
    planned: PlannedAction,
    changes: () => Promise<JiraResult<readonly JiraChange[]>>
  ): Promise<void> {
    const { jira } = this.ctx;
    const { description, content_hash: hash } = text!;
    const told = () =>
      this.guarded(async (tx) => {
        await this.setLink(tx, link.id, { content_hash: hash });
        await this.setListed(tx, link.id);
      });
    const history = await changes();
    if (!history.ok) {
      this.refused(link, planned, history);
      return;
    }
    if (!this.touched(issue, history.value, 'description')) {
      const sent = await jira.setFields(issue.id, { description });
      if (!sent.ok) {
        this.refused(link, planned, sent);
        return;
      }
      await told();
      this.report.add(planned, 'done', targetOf(link), null);
      return;
    }
    this.report.drop(planned);
    const added = [
      ...work.tracked.flatMap(({ before, after }) =>
        before.listed || isDone(after.state) ? [] : [after]
      ),
      ...work.added.map(({ item }) => item),
    ];
    if (added.length > 0) {
      const comment: PlannedAction = {
        action: 'comment',
        note: 'A person edited the description, so it was left alone.',
        detail: { findings: added.length },
      };
      const body = renderAddedComment(added);
      const earlier = await jira.comments(issue.id);
      const said = earlier.ok
        ? earlier.value.some(
            (entry) => this.wrote(entry.by) && documentText(entry.body) === documentText(body)
          )
        : false;
      const sent = !earlier.ok || said ? earlier : await jira.comment(issue.id, body);
      if (!sent.ok) {
        this.refused(link, comment, sent);
        return;
      }
      if (!said) this.report.add(comment, 'done', targetOf(link));
    }
    await told();
  }

  private async attach(
    linkId: string,
    target: Target,
    issue: Pick<JiraIssue, 'id' | 'attachments'>,
    text: TicketText,
    planned: PlannedAction
  ): Promise<void> {
    const name = attachmentName(text.attachment_hash);
    if (issue.attachments.includes(name)) this.report.drop(planned);
    else {
      const sent = await this.ctx.jira.attach(issue.id, name, text.csv);
      if (!sent.ok) {
        this.report.add(planned, sent.kind === 'lost' ? 'unknown' : 'failed', target, sent.message);
        this.problem(linkId, sent.message);
        this.failed(sent);
        return;
      }
      this.report.add(planned, 'done', target);
    }
    await this.saveLink(linkId, { attachment_hash: text.attachment_hash });
  }

  // New tickets.

  private async createAll(creates: readonly PlannedCreate[]): Promise<void> {
    let refused = 0;
    let stop: string | null = null;
    for (const create of creates) {
      if (stop !== null) {
        this.report.add(create.action, 'deferred', newTarget(create.work), stop);
        continue;
      }
      const outcome = await this.create(create);
      if (outcome === 'unknown') {
        stop = 'Left for the next run, because Jira did not confirm an earlier create.';
      } else if (outcome === 'refused') {
        refused += 1;
        if (refused >= MAX_REFUSED_CREATES) {
          stop = 'Left for the next run, because Jira refused several creates.';
        }
      }
    }
  }

  /** Stores the ticket's row and findings before anything is sent, as told to a ticket that may exist. */
  private async reserve(
    create: PlannedCreate,
    columns: LinkColumns & Pick<StoredTicketingLink, 'state'>,
    listed: boolean
  ): Promise<string> {
    const { work, marker } = create;
    const { policy, siteUrl, clock } = this.ctx;
    const row = {
      ...columns,
      site_url: siteUrl,
      project_key: policy.project_key,
      original_severity: work.original_severity,
    };
    return this.guarded(async (tx) => {
      let id = work.link?.id;
      if (id === undefined) {
        const now = clock();
        const [saved] = await tx<{ id: string }[]>`
          insert into ticketing_sync_links ${tx({
            ...row,
            policy_id: policy.id,
            group_key: work.group_key,
            group_label: work.label,
            part_index: work.part_index,
            marker,
            created_at: now,
            updated_at: now,
          })} returning id`;
        id = saved!.id;
      } else {
        await this.setLink(tx, id, row);
      }
      await this.saveChanges(tx, work.tracked);
      await this.saveNew(tx, id, work.added);
      await this.setListed(tx, id, listed);
      return id;
    });
  }

  private async create(create: PlannedCreate): Promise<'done' | 'refused' | 'unknown'> {
    const { jira, policy, clock } = this.ctx;
    const { work, marker, labels, fields, text, action } = create;
    const { report } = this;
    if (report.field_problems.length > 0) {
      report.add(action, 'blocked', newTarget(work), this.fieldProblem());
      return 'done';
    }
    // A desk restored from an older backup has no row for a ticket Jira has.
    const found = await this.byMarker(marker);
    if (!found.ok) {
      report.add(action, 'failed', newTarget(work), found.message);
      this.failed(found);
      return 'refused';
    }
    if (found.value !== null) {
      const several = typeof found.value === 'string' ? found.value : null;
      const id = await this.reserve(create, { state: 'create_unknown' }, false);
      if (several !== null) {
        report.add(action, 'blocked', newTarget(work), several);
        this.problem(id, several);
        return 'done';
      }
      report.drop(action);
      const issue = await jira.issue((found.value as JiraIssue).id, this.fieldIds);
      if (issue.ok) {
        await this.adopt({ id, group_label: work.label, part_index: work.part_index }, issue.value);
      } else {
        report.add(action, 'blocked', newTarget(work), issue.message);
        this.problem(id, this.failed(issue));
      }
      return 'done';
    }

    const id = await this.reserve(create, { state: 'creating' }, true);
    const notCreated = (refusal: string | null) =>
      this.guarded(async (tx) => {
        await this.setLink(tx, id, {
          state: 'create_failed',
          last_error: refusal === null ? null : plainLine(refusal).slice(0, 1_000).toWellFormed(),
        });
        await this.setListed(tx, id, false);
      });
    let sent: JiraResult<{ readonly id: string; readonly key: string }>;
    try {
      sent = await jira.create({
        project: { key: policy.project_key },
        issuetype: { id: this.issueTypeId },
        summary: text.summary,
        description: text.description,
        labels,
        ...fields,
      });
    } catch (error) {
      // The client only throws before it sends.
      if (error instanceof JiraSyncStopped) await notCreated(null);
      throw error;
    }
    if (!sent.ok) {
      if (sent.kind === 'lost') {
        await this.saveLink(id, { state: 'create_unknown' });
        report.add(action, 'unknown', newTarget(work), sent.message);
        this.problem(id, sent.message);
        this.failed(sent);
        return 'unknown';
      }
      // A refused ticket is tried last from now on. A rate limit, an outage or a bad token says nothing
      // about this one.
      const unasked = sent.kind === 'rate_limited' || sent.kind === 'unsent' || sent.status === 401;
      await notCreated(unasked ? null : sent.message);
      report.add(action, 'failed', newTarget(work), sent.message);
      this.failed(sent);
      return 'refused';
    }
    const { severity_field_id: severity, kev_field_id: kev } = this.mapping;
    await this.saveLink(id, {
      state: 'open',
      external_issue_key: sent.value.key,
      external_issue_id: sent.value.id,
      synced_severity: severity ? work.severity : null,
      kev_flagged: kev !== undefined && work.facts.kev === 'yes',
      content_hash: text.content_hash,
      last_error: null,
      last_synced_at: clock(),
    });
    const target = newTarget(work, sent.value.key);
    report.add(action, 'done', target);
    await this.attach(id, target, { id: sent.value.id, attachments: [] }, text, {
      action: 'attach',
      note: null,
      detail: { findings: createItems(work).length },
    });
    return 'done';
  }
}

const unmappedSeverity = (label: string | null): string =>
  label === null
    ? 'The severity in Jira is empty, so it is left alone.'
    : `The severity in Jira is ${label}, which no level is mapped to, so it is left alone.`;
