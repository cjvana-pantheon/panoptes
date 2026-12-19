// No SDK, request transport, process environment reads, persistence or timers.
// The optional ring buffer below is useful for tests and local diagnostics.
import {
  EVENTS,
  type AnalyticsActorKind,
  type EventName,
  type Face,
  type OwnProps,
  type ServerEventName,
  type SharedProps,
} from './catalog.js';
export * from './catalog.js';
export * from './usage.js';

export type AnalyticsConfig = { env: 'local' };
export const APP_ENVS = ['local'] as const;
export type AppEnv = (typeof APP_ENVS)[number];
export function readAnalyticsConfig(settings?: Readonly<Record<string, string | undefined>>): null {
  void settings;
  return null;
}
export function analyticsOrigin(input: string): undefined {
  void input;
  return undefined;
}

export type UnhandledMechanism = 'onuncaughtexception' | 'onunhandledrejection';
export interface AnalyticsIdentity {
  actorKind: AnalyticsActorKind;
}
export const SYSTEM_IDENTITY: AnalyticsIdentity = Object.freeze({ actorKind: 'system' });
export const ANONYMOUS_IDENTITY: AnalyticsIdentity = Object.freeze({ actorKind: 'anonymous' });
export interface ServerEventBase {
  face: Face;
  identity: AnalyticsIdentity;
  shared: SharedProps;
}
type Value = boolean | number | null;
type Metrics = Readonly<Record<string, Value>>;
export interface AnalyticsEvent<N extends EventName = EventName> {
  event: N;
  properties: Metrics;
  timestamp?: Date;
}
export interface ExceptionContext {
  unhandled?: UnhandledMechanism;
  properties?: Readonly<Record<string, string | number | boolean | null>>;
}
export type ExceptionPropertyValue = Value | string;
export interface AnalyticsSink {
  capture(sample: AnalyticsEvent): void;
  captureException(cause: unknown, context: ExceptionContext): void;
  shutdown(deadlineMs: number): Promise<void>;
}

const allowed = new Set(Object.values(EVENTS).flatMap((event) => event.properties));
function measure(keys: Iterable<string>, source: object): Metrics {
  const sample: Record<string, Value> = {};
  for (const key of keys) {
    // Do not access arbitrary getters, unknown properties, symbols or nested objects.
    const value: unknown = Object.getOwnPropertyDescriptor(source, key)?.value;
    if (
      value === null ||
      typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))
    ) {
      sample[key] = value;
    }
  }
  return Object.freeze(sample);
}
export const SCRUBBED = '[withheld]';
export function scrub(input: { text: string }): { text: string };
export function scrub(input: object): Metrics;
export function scrub(input: object) {
  return Object.hasOwn(input, 'text') ? { text: SCRUBBED } : measure(allowed, input);
}

function sample<N extends EventName>(name: N, input: object): AnalyticsEvent<N> {
  if (!Object.hasOwn(EVENTS, name)) throw new Error('Unregistered diagnostic category');
  return Object.freeze({ event: name, properties: measure(EVENTS[name].properties, input) });
}
export function serverEvent<N extends ServerEventName>(
  _base: ServerEventBase,
  event: N,
  input: OwnProps<N>
): AnalyticsEvent<N> {
  void _base;
  const scoped = sample(event, input);
  return { event: scoped.event, properties: scoped.properties };
}
export function prepareEvent<N extends EventName>(input: AnalyticsEvent<N>): AnalyticsEvent<N> {
  return sample(input.event, input.properties);
}

// Error text, filenames, source lines and application-defined names can all
// contain external data. Use only built-in classes and strictly formed states.
export const EXCEPTION_MESSAGE = 'Details withheld';
export const MAX_FRAMES = 0;
export type ReportedFrame = never;
export interface ReportedError {
  type: string;
  value: string;
  frames: readonly ReportedFrame[];
}
export function errorClass(err: unknown): string {
  try {
    if (err instanceof TypeError) return 'TypeError';
    if (err instanceof SyntaxError) return 'SyntaxError';
    if (err instanceof RangeError) return 'RangeError';
    if (err instanceof ReferenceError) return 'ReferenceError';
    if (err instanceof Error) return 'Error';
  } catch {
    return 'NonError';
  }
  return 'NonError';
}
export function reportedError(err: unknown, _base?: string): ReportedError {
  void _base;
  return { type: errorClass(err), value: EXCEPTION_MESSAGE, frames: [] };
}
export function exceptionFacts(err: unknown): OwnProps<'$exception'> {
  const facts: OwnProps<'$exception'> = { error_class: errorClass(err) };
  try {
    if (err instanceof Error) {
      const code: unknown = Object.getOwnPropertyDescriptor(err, 'code')?.value;
      if (typeof code === 'string' && /^[0-9]{2}[A-Z0-9]{3}$/.test(code)) facts.sqlstate = code;
    }
  } catch {
    // Keep the coarse error category.
  }
  return facts;
}
export function exceptionContext(_base: ServerEventBase, error: unknown): ExceptionContext {
  void _base;
  return { properties: exceptionFacts(error) };
}
export interface PreparedException {
  error: ReportedError;
  properties: OwnProps<'$exception'>;
  mechanism: { handled: boolean; type: 'generic' | UnhandledMechanism };
}
export function prepareException(
  error: unknown,
  context: ExceptionContext,
  _path?: string
): PreparedException {
  void _path;
  const reason = context.unhandled;
  const type =
    reason === 'onuncaughtexception' || reason === 'onunhandledrejection' ? reason : 'generic';
  return {
    error: reportedError(error),
    properties: exceptionFacts(error),
    mechanism: { handled: type === 'generic', type },
  };
}
export function settleQuietly(returned: unknown): void {
  try {
    if (returned !== undefined) void Promise.resolve(returned).catch(() => undefined);
  } catch {
    return;
  }
}
export const noopSink: AnalyticsSink = Object.freeze({
  capture() {},
  captureException() {},
  shutdown() {
    return Promise.resolve();
  },
});

export interface MemorySink extends AnalyticsSink {
  readonly events: readonly AnalyticsEvent[];
  readonly exceptions: readonly PreparedException[];
}
export function memorySink(limit = 128): MemorySink {
  if (!Number.isInteger(limit) || limit < 1 || limit > 1024)
    throw new RangeError('Expected a buffer size from 1 through 1024');
  const events: AnalyticsEvent[] = [];
  const exceptions: PreparedException[] = [];
  let closed = false;
  function record<T>(buffer: T[], build: () => T) {
    if (closed) return;
    try {
      const value = build();
      if (buffer.length === limit) buffer.shift();
      buffer.push(value);
    } catch {
      // A malformed observation cannot interrupt an operation.
    }
  }
  return {
    get events() {
      return events.slice();
    },
    get exceptions() {
      return exceptions.slice();
    },
    capture(input) {
      record(events, () => prepareEvent(input));
    },
    captureException(cause, context) {
      record(exceptions, () => prepareException(cause, context));
    },
    shutdown() {
      closed = true;
      return Promise.resolve();
    },
  };
}
