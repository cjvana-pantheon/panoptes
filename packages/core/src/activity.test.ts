import { describe, expect, it } from 'vitest';
import type { IdentityInput, EventInput } from './activity.js';
import * as enums from './enums.js';

describe('event and identity input', () => {
  it('uses the same external identifier for a team member and their activity', () => {
    const identity: IdentityInput = {
      kind: 'user',
      external_id: 'sample-operator',
      role: 'reviewer',
    };
    const activity: EventInput = {
      at: new Date().toISOString(),
      actor: { kind: 'user', id: identity.external_id },
      source: 'app',
      event_id: 'sample-event',
      action: 'export',
    };
    expect(activity.actor.id).toBe(identity.external_id);
    expect(enums.EVENT_ACTIONS).toContain(activity.action);
    expect(enums.IDENTITY_KINDS).toContain(identity.kind);
  });
  it('keeps enum members unique and analysis limited to cases', () => {
    for (const list of Object.values(enums)) {
      if (Array.isArray(list)) expect(new Set(list).size).toBe(list.length);
    }
    expect(enums.ANALYSIS_KINDS).toEqual(['case']);
  });
  it('checks every pair of scopes without inferring extra permissions', () => {
    for (const required of enums.SCOPES) {
      expect(enums.scopeAllows([], required)).toBe(false);
      for (const held of enums.SCOPES) {
        expect(enums.scopeAllows([held], required)).toBe(held === 'admin' || held === required);
      }
    }
  });
});
