// Local examples exercise application metadata only. No account or provider is required.
import type { EventInput, IdentityInput } from './activity.js';
export const DEFAULT_CORPUS_START = new Date('2025-01-01T09:00:00Z');
export interface Corpus {
  identities: IdentityInput[];
  events: EventInput[];
}
export function buildCorpus(options: { start?: Date } = {}): Corpus {
  const start = (options.start ?? DEFAULT_CORPUS_START).getTime();
  const identities: IdentityInput[] = [
    {
      kind: 'user',
      external_id: 'example-editor',
      display_name: 'Example editor',
      team_admin: false,
    },
    { kind: 'user', external_id: 'example-owner', display_name: 'Example owner', team_admin: true },
  ];
  const events: EventInput[] = [];
  function record(action: EventInput['action'], actor: string, minutes: number) {
    events.push({
      source: 'example-app',
      event_id: 'sample-' + String(events.length + 1),
      actor: { kind: 'user', id: actor },
      action,
      outcome: 'success',
      at: new Date(start + minutes * 60_000).toISOString(),
    });
  }
  record('sign_in', 'example-editor', 0);
  record('read', 'example-editor', 2);
  record('role_change', 'example-owner', 10);
  record('export', 'example-owner', 15);
  record('sign_out', 'example-editor', 30);
  return { identities, events };
}
