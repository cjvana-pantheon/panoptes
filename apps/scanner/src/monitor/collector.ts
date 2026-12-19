// Small collector helpers shared by monitor row mapping: skipped-row counting and detail bounding.

import type { EventInput } from '@panoptes/core';

/** Why a row gave no event: a kind of row the source has that the platform does not judge. */
export interface Skipped {
  /** The source's own name for the kind of row, when it is a short identifier; else `other`. */
  kind: string;
  count: number;
}

/** A row the collector could not read, by its position (0-based) and a fixed reason. */
export interface Invalid {
  position: number;
  reason: string;
}

export interface Collected {
  events: EventInput[];
  skipped: Skipped[];
  invalid: Invalid[];
}

export interface Collector<Row> {
  /** The source name the events carry. */
  readonly source: string;
  collect(rows: Iterable<Row>): Collected;
}

const KIND_PATTERN = /^[a-z_]{1,60}$/;

/** Counts skipped rows by kind; a kind that is not a short identifier is counted as `other`. */
export class SkipCounter {
  readonly #counts = new Map<string, number>();

  add(kind: unknown): void {
    const name = typeof kind === 'string' && KIND_PATTERN.test(kind) ? kind : 'other';
    this.#counts.set(name, (this.#counts.get(name) ?? 0) + 1);
  }

  list(): Skipped[] {
    return [...this.#counts]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([kind, count]) => ({ kind, count }));
  }
}

/** The longest source detail a collector keeps, as JSON text (events.ingest's own bound). */
export const DETAIL_MAX = 4_000;

/** `detail` when its JSON fits DETAIL_MAX, else a stand-in that says it was too long. */
export function boundedDetail(detail: Record<string, unknown>): Record<string, unknown> {
  return JSON.stringify(detail).length <= DETAIL_MAX ? detail : { detail_dropped: 'too_long' };
}
