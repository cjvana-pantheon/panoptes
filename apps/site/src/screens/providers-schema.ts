import { z } from 'zod';
import {
  collectorName,
  telemetrySource,
  PROVIDER_NAMES,
  PROVIDER_ERRORS,
  PROVIDER_SOURCE_PATTERN,
} from '@panoptes/core/providers';
import { EVENT_ACTIONS } from '../enums.js';

const provider = z.enum(PROVIDER_NAMES);
const failure = z.enum(PROVIDER_ERRORS);
const source = z.string().regex(PROVIDER_SOURCE_PATTERN);
const time = z.iso.datetime();
const text = z.object({ untrusted: z.literal(true), text: z.string() }).readonly();

export const feedSchema = z.object({
  source,
  provider,
  label: text,
  configured: z.boolean(),
  state: z.enum(['off', 'pending', 'current', 'delayed', 'stale', 'failed']),
  last_error: failure.nullable(),
  last_ok_at: time.nullable(),
  next_attempt_at: time,
  collected_through: time.nullable(),
  last_received: z.int().nonnegative(),
  last_inserted: z.int().nonnegative(),
  inserted_total: z.string().regex(/^[0-9]+$/),
  auth_context: z.boolean(),
  deployment_state: z
    .enum(['requested', 'pending', 'success', 'failure', 'inactive', 'published', 'unpublished'])
    .nullable(),
  deployment_environment: z.enum(['production', 'staging', 'preview', 'other']).nullable(),
  deployment_at: time.nullable(),
  commit_sha: text.nullable(),
  previous_sha: text.nullable(),
  report_count: z.int().nonnegative(),
});
export type Feed = z.output<typeof feedSchema>;
export const feedsSchema = z.object({ as_of: time, items: z.array(feedSchema) });
export const historySchema = z.object({
  items: z.array(
    z.object({
      provider,
      source,
      at: time,
      inserted: z.int().nonnegative(),
      received: z.int().nonnegative(),
      revision_changed: z.boolean(),
      error: failure.nullable(),
    })
  ),
});
export const activitySchema = z.object({
  telemetry: z.array(
    z.object({
      service: collectorName,
      events: z.string().regex(/^[0-9]+$/),
      latest: time,
      recent: z.boolean(),
    })
  ),
  more_telemetry: z.boolean(),
  as_of: time,
  items: z.array(
    z.object({
      action: z.enum(EVENT_ACTIONS),
      events: z.string().regex(/^[0-9]+$/),
      sources: z.int().positive(),
      latest: time,
      recent: z.boolean(),
    })
  ),
});

/** Navigation carries one opaque filter in browser history. No URL parameters. */
export function providerSourceFromHistory(state: string): string {
  try {
    const input: unknown = JSON.parse(state);
    const otlp = z.strictObject({ collector: collectorName }).safeParse(input);
    if (otlp.success) return telemetrySource(otlp.data.collector);
    const saved = z.strictObject({ providerSource: source }).safeParse(input);
    return saved.success &&
      !saved.data.providerSource.startsWith('provider-dependabot-') &&
      saved.data.providerSource.split('-').length === 3
      ? saved.data.providerSource
      : '';
  } catch {
    return '';
  }
}
