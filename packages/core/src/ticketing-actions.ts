// Turns a plan into the exact Jira writes it needs. A preview stores this list and a live run works
// through it, so a preview can't describe anything else.
import type { Severity } from './enums.js';
import { type JiraFieldMapping, type JiraOption, ticketFields } from './ticketing-fields.js';
import {
  type CreateWork,
  type TicketItem,
  type TicketWork,
  type TicketingPlan,
  isDone,
  sha256,
  ticketMarker,
} from './ticketing-plan.js';
import {
  type AdfDocument,
  attachmentHash,
  contentHash,
  plainText,
  renderCsv,
  renderDescription,
  ticketSummary,
} from './ticketing-render.js';

/**
 * `adopt`: a ticket with this row's marker was found, so nothing was created. `attention`: a person
 * has to look at it.
 */
export const TICKET_ACTIONS = [
  'create',
  'adopt',
  'set_severity',
  'set_kev',
  'update_description',
  'comment',
  'attach',
  'close',
  'reopen',
  'attention',
] as const;
export type TicketAction = (typeof TICKET_ACTIONS)[number];

/**
 * `deferred`: left for a later run. `blocked`: something in Jira or the policy must change first.
 * `unknown`: sent, and the answer was lost.
 */
export const TICKET_ACTION_OUTCOMES = [
  'planned',
  'done',
  'deferred',
  'blocked',
  'failed',
  'unknown',
] as const;
export type TicketActionOutcome = (typeof TICKET_ACTION_OUTCOMES)[number];

export interface PlannedAction {
  readonly action: TicketAction;
  readonly note: string | null;
  readonly detail: Readonly<Record<string, unknown>>;
}

export interface TicketText {
  readonly summary: string;
  readonly description: AdfDocument;
  readonly content_hash: string;
  readonly csv: string;
  readonly attachment_hash: string;
}

export interface PlannedCreate {
  readonly work: CreateWork;
  readonly marker: string;
  readonly labels: readonly string[];
  readonly fields: Readonly<Record<string, JiraOption | number>>;
  readonly text: TicketText;
  readonly action: PlannedAction;
}

export interface PlannedUpdate {
  readonly work: TicketWork;
  /** Null when neither the description nor the attachment changes. */
  readonly text: TicketText | null;
  readonly actions: readonly PlannedAction[];
}

export interface TicketingWorkList {
  readonly updates: readonly PlannedUpdate[];
  readonly creates: readonly PlannedCreate[];
  /** Tickets past this run's cap. A later run creates them, with the findings they have then. */
  readonly later: readonly { readonly work: CreateWork; readonly action: PlannedAction }[];
  /** The same for two runs that would do the same. */
  readonly plan_hash: string;
}

/** One line of a run. A preview's lines are what a live run would do. */
export interface RunAction {
  readonly action: TicketAction;
  readonly outcome: TicketActionOutcome;
  readonly group_label: string;
  readonly part_index: number;
  readonly issue_key: string | null;
  readonly note: string | null;
  readonly detail: Readonly<Record<string, unknown>>;
}

/** Named after its content, so a run can tell whether the ticket already has it. */
export const attachmentName = (hash: string): string =>
  `panoptes-findings-${hash.slice(0, 12)}.csv`;

const createLine = (
  work: CreateWork,
  action: PlannedAction,
  outcome: TicketActionOutcome
): RunAction => ({
  ...action,
  outcome,
  group_label: work.label,
  part_index: work.part_index,
  issue_key: null,
});

/** The planned writes as run lines: existing tickets first, then creates, worst first. */
export function plannedRunActions(work: TicketingWorkList): RunAction[] {
  return [
    ...work.updates.flatMap(({ work: { link }, actions }) =>
      actions.map((action) => ({
        ...action,
        outcome: action.action === 'attention' ? ('blocked' as const) : ('planned' as const),
        group_label: link.group_label,
        part_index: link.part_index,
        issue_key: link.external_issue_key,
      }))
    ),
    ...work.creates.map(({ work: create, action }) => createLine(create, action, 'planned')),
    ...work.later.map(({ work: create, action }) => createLine(create, action, 'deferred')),
  ];
}

export interface TicketingTarget {
  readonly policy_id: string;
  readonly labels: readonly string[];
  readonly field_mapping: JiraFieldMapping;
  readonly max_description_chars: number;
  readonly max_creates_per_run: number;
  readonly desk_url: string | null;
}

const ATTENTION: Readonly<Partial<Record<TicketWork['link']['state'], string>>> = {
  creating: 'A create was started and its result is not recorded yet.',
  create_unknown:
    'Jira may already have this ticket. Give its key, or confirm that there is none, with ticketing.link_resolve.',
  missing:
    'Jira no longer shows this ticket to the sink account. Give its key, or confirm that it is gone, with ticketing.link_resolve.',
};

export const createItems = (work: CreateWork): TicketItem[] => [
  ...work.tracked.map(({ after }) => after),
  ...work.added.map(({ item }) => item),
];

export function planTicketingWork(plan: TicketingPlan, target: TicketingTarget): TicketingWorkList {
  const render = (items: readonly TicketItem[], label: string, part: number): TicketText => {
    const description = renderDescription({
      items,
      deskUrl: target.desk_url,
      maxChars: target.max_description_chars,
    });
    const csv = renderCsv(items);
    return {
      summary: ticketSummary(label, part),
      description,
      content_hash: contentHash(description),
      csv,
      attachment_hash: attachmentHash(csv),
    };
  };

  const updates = plan.tickets.map((work): PlannedUpdate => {
    const { link } = work;
    const items = [
      ...work.tracked.map(({ after }) => after),
      ...work.added.map(({ item }) => item),
    ];
    const text = render(items, link.group_label, link.part_index);
    const actions: PlannedAction[] = [];
    const add = (action: TicketAction, note: string | null, detail: Record<string, unknown> = {}) =>
      actions.push({ action, note, detail });
    const attention = link.elsewhere
      ? 'This ticket is on another Jira site than the sink points at, so it is left alone. A live run tracks it again when the new site has the same key with its marker label. For another key, or none, use ticketing.link_resolve.'
      : (ATTENTION[link.state] ??
        (work.raised === null
          ? undefined
          : `The inventory now has a ${work.raised} finding on it, and Jira shows ${link.synced_severity ?? 'no level'}. Panoptes never raises a severity, so change it in Jira if it applies.`));
    if (attention !== undefined) add('attention', attention);
    if (work.action === 'reopen') {
      add('reopen', 'A finding on it is affected again.', {
        findings: items.filter((item) => !isDone(item.state)).length,
      });
    }
    if ((link.state === 'open' && !link.elsewhere) || work.action === 'reopen') {
      if (link.content_hash !== text.content_hash) {
        add(
          'update_description',
          'If a person edited the description, it stays and new findings go in a comment.',
          { description: plainText(text.description), added: work.added.length }
        );
      }
      if (link.attachment_hash !== text.attachment_hash) {
        add('attach', null, {
          file: attachmentName(text.attachment_hash),
          findings: items.length,
        });
      }
      if (work.severity !== null) {
        add('set_severity', null, {
          from: link.synced_severity,
          to: work.severity satisfies Severity,
        });
      }
      if (work.raise_kev) add('set_kev', 'A finding on it is now known to be exploited.');
    }
    if (work.action === 'close') {
      add('close', 'Every finding on it is fixed or its resource is gone.', {
        findings: items.length,
      });
    }
    const writes = actions.some(({ action }) =>
      (['update_description', 'attach'] as TicketAction[]).includes(action)
    );
    return { work, text: writes ? text : null, actions };
  });

  const creates = plan.creates.slice(0, target.max_creates_per_run).map((work): PlannedCreate => {
    const items = createItems(work);
    const text = render(items, work.label, work.part_index);
    const marker = ticketMarker(target.policy_id, work.group_key, work.part_index);
    const labels = [...new Set([...target.labels, marker])];
    const { fields, omitted } = ticketFields(target.field_mapping, work.facts);
    return {
      work,
      marker,
      labels,
      fields,
      text,
      action: {
        action: 'create',
        note: null,
        detail: {
          summary: text.summary,
          severity: work.severity,
          findings: items.length,
          labels,
          fields,
          left_empty: omitted,
          attachment: attachmentName(text.attachment_hash),
          description: plainText(text.description),
        },
      },
    };
  });
  const later = plan.creates.slice(target.max_creates_per_run).map((work) => ({
    work,
    action: {
      action: 'create' as const,
      note: "Past this run's cap on new tickets, so a later run creates it.",
      detail: {
        summary: ticketSummary(work.label, work.part_index),
        severity: work.severity,
        findings: createItems(work).length,
      },
    },
  }));

  return {
    updates,
    creates,
    later,
    plan_hash: sha256([
      ...updates.map(({ work, actions }) => [work.link.id, actions]),
      ...[...creates, ...later].map(({ work, action }) => [
        work.group_key,
        work.part_index,
        action,
      ]),
    ]),
  };
}
