// Parts the behaviour screens share: the button that names an identity and opens its page, and a
// plain state word. The identity's kind and id are outside text: they are shown only as text nodes
// inside `ph-no-capture`, and travel in the history entry's state (identity.ts).

import type { ReactNode } from 'react';
import { label } from './enums.js';
import type { IdentityRef } from './identity.js';
import { navigate } from './navigation.js';

/** Opens an identity's page. */
export function openIdentity(identity: IdentityRef): void {
  navigate('/identity', { state: { kind: identity.kind, id: identity.id } });
}

/** A button naming an identity, which opens its page. */
export function IdentityButton({ identity }: { identity: IdentityRef }): ReactNode {
  return (
    <button
      type="button"
      onClick={() => openIdentity(identity)}
      className="ph-no-capture max-w-full text-left text-accent underline-offset-2 [overflow-wrap:anywhere] hover:underline"
    >
      <span className="text-muted">{label(identity.kind)}: </span>
      {identity.id}
    </button>
  );
}

/** A plain state word (not a severity): no colour, so nothing is said by colour alone. */
export function StateText({ value }: { value: string }): ReactNode {
  return <span className="whitespace-nowrap">{label(value)}</span>;
}
