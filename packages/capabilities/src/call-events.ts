// A capability call's analytics events. What a handler tracks is held until the call's transaction
// commits and dropped if it does not; capability_invoked is sent exactly when invoke writes the
// call's audit row, after that row is written. Every send goes to the sink through one guarded
// call, so a sink that throws, or returns a promise that rejects, changes nothing about the call.

import {
  type AnalyticsEvent,
  type AnalyticsIdentity,
  type CapabilityEventName,
  type CapabilityOutcome,
  type OwnProps,
  SYSTEM_IDENTITY,
  type ServerEventBase,
  serverEvent,
  settleQuietly,
} from '@panoptes/analytics';
import type { ErrorCode, Scope } from '@panoptes/core';
import type { Actor, Ctx, Track } from './define.js';

// The one place an error code becomes a capability_invoked outcome. Typed over every ErrorCode, so a
// new code does not compile until it is given one; a test checks each.
const OUTCOMES: Readonly<Record<ErrorCode, CapabilityOutcome>> = {
  unauthenticated: 'denied',
  forbidden: 'denied',
  invalid_input: 'invalid_input',
  not_found: 'not_found',
  conflict: 'conflict',
  rate_limited: 'denied',
  internal: 'error',
};

/** The capability_invoked outcome of a call that ended with `code`, or `ok` for null (success). */
export function capabilityOutcome(code: ErrorCode | null): CapabilityOutcome {
  return code === null ? 'ok' : OUTCOMES[code];
}

// The optional local sink receives a role category only.
export function analyticsIdentity(actor: Actor): AnalyticsIdentity {
  return actor.kind === 'system'
    ? SYSTEM_IDENTITY
    : { actorKind: actor.kind === 'account' ? 'session' : 'token' };
}

/** The account a call acts for: the signed-in account, a token's owner, or null for the platform. */
export function actingAccountId(actor: Actor): string | null {
  switch (actor.kind) {
    case 'account':
      return actor.id;
    case 'token':
      return actor.ownerAccountId;
    case 'system':
      return null;
  }
}

/** What capability_invoked names: a registered capability, or the unknown one (write and scope null). */
export interface InvokedCapability {
  name: string;
  write: boolean | null;
  scope: Scope | null;
}

/** One call's events. invoke makes one per call and settles it exactly once. */
export class CallEvents {
  readonly #ctx: Ctx;
  readonly #base: ServerEventBase | undefined;
  readonly #started = performance.now();
  #held: AnalyticsEvent[] = [];
  #open = true;

  constructor(ctx: Ctx) {
    this.#ctx = ctx;
    const analytics = ctx.analytics;
    if (analytics !== undefined) {
      this.#base = {
        shared: analytics.shared,
        face: analytics.face,
        identity: analyticsIdentity(ctx.actor),
      };
    }
  }

  /** The handler's `track`: holds the event until the call commits. Ignored once the call settled. */
  readonly track: Track = <N extends CapabilityEventName>(event: N, properties: OwnProps<N>) => {
    if (!this.#open || this.#base === undefined) return;
    try {
      this.#held.push(serverEvent(this.#base, event, properties));
    } catch {
      // Tracking never fails a call.
    }
  };

  /**
   * The call's transaction committed: sends capability_invoked when its `ok` audit row was written
   * (`audited`), then every event its handler tracked.
   */
  committed(capability: InvokedCapability, audited: boolean): void {
    const held = this.#settle();
    if (audited) this.#invoked(capability, null);
    for (const event of held) this.#send(event);
  }

  /** The call failed and its audit row is written: sends capability_invoked with the failure. */
  failed(capability: InvokedCapability, code: ErrorCode): void {
    this.#settle();
    this.#invoked(capability, code);
  }

  /** The call ends with nothing to send (its audit row could not be written): drops what it held. */
  dropped(): void {
    this.#settle();
  }

  #settle(): AnalyticsEvent[] {
    const held = this.#held;
    this.#held = [];
    this.#open = false;
    return held;
  }

  #invoked(capability: InvokedCapability, code: ErrorCode | null): void {
    if (this.#base === undefined) return;
    this.#send(
      serverEvent(this.#base, 'capability_invoked', {
        capability: capability.name,
        write: capability.write,
        scope: capability.scope,
        outcome: capabilityOutcome(code),
        error_code: code,
        duration_ms: Math.round((performance.now() - this.#started) * 10) / 10,
      })
    );
  }

  #send(event: AnalyticsEvent): void {
    try {
      settleQuietly(this.#ctx.analytics?.sink.capture(event));
    } catch {
      // An analytics failure never reaches the caller.
    }
  }
}
