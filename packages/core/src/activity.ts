import type { EventAction, EventActorKind, EventOutcome, IdentityKind } from './enums.js';

/** A partial identity update. Omitted properties retain their existing values. */
export interface IdentityInput {
  kind: IdentityKind;
  external_id: string;
  /** Explicit null removes the previously declared application role. */
  role?: string | null;
  display_name?: string;
  plan?: string;
  account_created_at?: string;
  team_admin?: boolean;
  org_ids?: string[];
  project_ids?: string[];
  attrs?: Record<string, unknown>;
}

/** A source identifier and its event identifier form the deduplication key. */
export interface EventInput {
  source: string;
  event_id: string;
  at: string;
  action: EventAction;
  actor: { kind: EventActorKind; id?: string };
  target?: { kind: string; id?: string };
  outcome?: EventOutcome;
  org_id?: string;
  project_id?: string;
  country?: string;
  asn?: number;
  ip?: string;
  user_agent?: string;
  detail?: Record<string, unknown>;
}
