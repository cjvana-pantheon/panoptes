// Who an alert, an event or a case is about, as the behaviour screens name it: an identity's kind
// and external id. Both are outside text. They reach the identity page through the history entry's
// state (navigation.ts), never through the address, so no identity is ever part of a URL.

import type { EventActorKind, IdentityKind, UntrustedText } from '@panoptes/core';
import { z } from 'zod';
import { IDENTITY_KINDS } from './enums.js';
import { formatAge, jsonStrings, shortId } from './format.js';

export interface IdentityRef {
  kind: IdentityKind;
  id: string;
}

const identityRefSchema = z.object({ kind: z.enum(IDENTITY_KINDS), id: z.string().min(1) });

function isIdentityKind(value: string): value is IdentityKind {
  return (IDENTITY_KINDS as readonly string[]).includes(value);
}

/** The identity an event's actor is: an admin is the same user; anonymous and system are none. */
export function identityOfActor(
  kind: EventActorKind | null,
  id: UntrustedText | null
): IdentityRef | null {
  if (kind === null || id === null || id.text === '') return null;
  if (kind === 'user' || kind === 'admin') return { kind: 'user', id: id.text };
  if (kind === 'api_key' || kind === 'share_link') return { kind, id: id.text };
  return null;
}

/** A case's identity keys (`user:<id>` and the like), from its outside JSON list. */
export function identitiesOfKeys(keys: UntrustedText): IdentityRef[] {
  return jsonStrings(keys.text).flatMap((key) => {
    const at = key.indexOf(':');
    if (at <= 0) return [];
    const kind = key.slice(0, at);
    const id = key.slice(at + 1);
    return id !== '' && isIdentityKind(kind) ? [{ kind, id }] : [];
  });
}

/** The identity a history entry's state (as JSON text) names, or null when it names none. */
export function identityFromState(json: string): IdentityRef | null {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    return null;
  }
  const parsed = identityRefSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/** How long ago a time was, as a short age (`3 h 5 min`), from `now`. */
export function ageOf(iso: string, now: number = Date.now()): string {
  const at = new Date(iso).getTime();
  return Number.isNaN(at) ? '' : formatAge((now - at) / 1_000);
}

/** An account id as the case screens show it: `You` for the signed-in account, else its start. */
export function accountName(id: string | null, me: string): string {
  if (id === null) return 'Nobody';
  return id === me ? 'You' : `Account ${shortId(id)}`;
}
