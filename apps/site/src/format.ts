// How times, ages and outside JSON are shown.

const TIME = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** A time the API sent (ISO text), in the reader's time zone; the text itself if it is not one. */
export function formatTime(iso: string | null): string {
  if (iso === null) return '';
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : TIME.format(date);
}

export function formatWindow(first: string, last: string): string {
  const from = new Date(first);
  const to = new Date(last);
  if (!Number.isFinite(from.valueOf()) || !Number.isFinite(to.valueOf()) || from > to)
    return formatTime(first) + ' to ' + formatTime(last);
  return TIME.formatRange(from, to).replace(/\s*[\u2013\u2014]\s*/gu, ' to ');
}

/** A wait in whole seconds as a short age: `45 s`, `12 min`, `3 h 5 min`, `2 d 4 h`. */
export function formatAge(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} s`;
  const minutes = Math.floor(s / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ${minutes % 60} min`;
  return `${Math.floor(hours / 24)} d ${hours % 24} h`;
}

/** A time as a `datetime-local` input holds it, in the reader's time zone, to the minute. */
export function localInputValue(date: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return (
    `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

/** A `datetime-local` value (the reader's time zone) as ISO text in UTC; null if empty or invalid. */
export function isoFromLocal(value: string): string | null {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2})?$/.test(value)) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** Outside JSON text, indented for reading; the text as it is when it does not parse. */
export function prettyJson(text: string): string {
  try {
    const value: unknown = JSON.parse(text);
    return JSON.stringify(value, null, 2);
  } catch {
    return text;
  }
}

/** The first eight characters of an id, for a narrow column. */
export function shortId(id: string): string {
  return id.slice(0, 8);
}

/** The first seven characters of a commit, as git shows one. */
export function shortCommit(commit: string): string {
  return commit.slice(0, 7);
}

function parsed(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    return value;
  } catch {
    return undefined;
  }
}

const isText = (value: unknown): value is string => typeof value === 'string';

/** The text items of an outside JSON list (an advisory's ids and aliases); none when it is not one. */
export function jsonStrings(text: string): string[] {
  const value = parsed(text);
  return Array.isArray(value) ? value.filter(isText) : [];
}

export function duration(started: string | null, finished: string | null): string {
  if (started === null || finished === null) return '';
  const ms = new Date(finished).getTime() - new Date(started).getTime();
  return Number.isFinite(ms) ? formatAge(ms / 1_000) : '';
}

/** A run's counts that are not zero, by name. */
export function countsShown(counts: Readonly<Record<string, number>>): [string, number][] {
  return Object.entries(counts)
    .filter(([, value]) => value !== 0)
    .sort(([a], [b]) => a.localeCompare(b));
}
