import {
  savedDefinitionSchema,
  type SavedDefinition,
  type SavedWindow,
} from '@panoptes/core/views';
import { isoFromLocal, localInputValue } from '../format.js';

type Search = Extract<SavedDefinition, { kind: 'search' }>;
type Hunt = Extract<SavedDefinition, { kind: 'hunt' }>;
type Dates = { since: string; until: string };
type SearchDraft = Omit<Search, 'kind' | 'window'> & Dates;
type HuntDraft = Omit<Hunt, 'kind' | 'window' | 'limit'> & Dates & { limit: string };
export type ViewDraft = { kind: 'search'; draft: SearchDraft } | { kind: 'hunt'; draft: HuntDraft };
export type ViewProps = { disabled: boolean } & (
  | {
      kind: 'search';
      draft: SearchDraft;
      recent: SearchDraft | null;
      apply: (draft: SearchDraft) => void;
    }
  | { kind: 'hunt'; draft: HuntDraft; recent: HuntDraft | null; apply: (draft: HuntDraft) => void }
);

export const periods = [
  ['fixed', 'Keep the dates on the form'],
  ['15', 'Last 15 minutes'],
  ['60', 'Last hour'],
  ['1440', 'Last 24 hours'],
  ['10080', 'Last 7 days'],
  ['43200', 'Last 30 days'],
  ['132480', 'Last 92 days'],
] as const;

export type DraftResult = { ok: true; definition: Search | Hunt } | { ok: false; message: string };
export function describeDraft(selection: ViewDraft, period: string): DraftResult {
  const draft = selection.draft;
  let range: SavedWindow;
  if (period === 'fixed') {
    const since = isoFromLocal(draft.since),
      until = isoFromLocal(draft.until);
    if (
      !since ||
      !until ||
      localInputValue(new Date(since)) !== draft.since ||
      localInputValue(new Date(until)) !== draft.until
    )
      return { ok: false, message: 'Set both dates on the form or choose a rolling window.' };
    if (since >= until)
      return {
        ok: false,
        message: 'Until must be later than From. Change the dates or choose a rolling window.',
      };
    if (selection.kind === 'hunt' && Date.parse(until) - Date.parse(since) > 92 * 86400000)
      return { ok: false, message: 'Hunt windows can cover up to 92 days.' };
    range = { type: 'fixed', since, until };
  } else {
    range = { type: 'relative', minutes: Number(period) };
  }
  const common = {
    actorKind: draft.actorKind,
    source: draft.source.trim(),
    action: draft.action,
    window: range,
  };
  const candidate =
    selection.kind === 'search'
      ? {
          ...common,
          kind: selection.kind,
          actorId: selection.draft.actorId.trim(),
          address: selection.draft.address.trim(),
        }
      : {
          ...common,
          kind: selection.kind,
          outcome: selection.draft.outcome,
          bucket: selection.draft.bucket,
          groups: selection.draft.groups,
          limit: Number(selection.draft.limit),
        };
  const parsed = savedDefinitionSchema.safeParse(candidate);
  if (parsed.success && parsed.data.kind !== 'findings') {
    return { ok: true, definition: parsed.data };
  }
  const field = parsed.success ? undefined : parsed.error.issues[0]?.path[0];
  const message =
    field === 'address'
      ? 'Enter a valid address or block on the search form.'
      : field === 'source'
        ? 'Check the source. Use lowercase letters, numbers, periods, hyphens or underscores.'
        : field === 'limit'
          ? 'Choose a row limit between 1 and 500.'
          : 'Check the filters and time window before saving.';
  return { ok: false, message };
}

export function windowInstants(range: SavedWindow, now: Date): Dates {
  if (range.type === 'fixed') return { since: range.since, until: range.until };
  // The query end is exclusive and both inputs have minute precision.
  const end = (Math.floor(now.getTime() / 60000) + 1) * 60000;
  return {
    since: new Date(end - range.minutes * 60000).toISOString(),
    until: new Date(end).toISOString(),
  };
}

export function editableView(definition: SavedDefinition, now: Date): ViewDraft | null {
  if (definition.kind === 'findings') return null;
  const times = windowInstants(definition.window, now);
  const since = localInputValue(new Date(times.since)),
    until = localInputValue(new Date(times.until));
  // Reject an ambiguous repeated clock minute instead of silently moving it.
  if (
    Date.parse(since) !== Date.parse(times.since) ||
    Date.parse(until) !== Date.parse(times.until)
  )
    return null;
  const common = {
    since,
    until,
    actorKind: definition.actorKind,
    source: definition.source,
    action: definition.action,
  };
  if (definition.kind === 'search')
    return {
      kind: 'search',
      draft: { ...common, address: definition.address, actorId: definition.actorId },
    };
  return {
    kind: 'hunt',
    draft: {
      ...common,
      groups: [...definition.groups],
      outcome: definition.outcome,
      bucket: definition.bucket,
      limit: String(definition.limit),
    },
  };
}

export function unpackView(kind: SavedDefinition['kind'], text: string): SavedDefinition {
  const raw: unknown = JSON.parse(text);
  const checked = savedDefinitionSchema.parse(raw);
  if (kind !== checked.kind) throw new Error('The saved view is for a different form.');
  return checked;
}
