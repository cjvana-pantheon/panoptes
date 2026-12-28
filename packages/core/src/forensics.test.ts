import { describe, expect, it } from 'vitest';
import { evaluateContainmentReadiness } from './forensics.js';

describe('forensic containment readiness and phase-order safety', () => {
  it('flags blocked prerequisites, live credentials, and unsafe revocation ordering', () => {
    const now = new Date('2026-12-28T12:00:00.000Z');
    const result = evaluateContainmentReadiness(
      [
        {
          id: 'step-1',
          step_order: 1,
          phase: 'revoke_derived_tokens',
          status: 'pending',
          depends_on_step_id: null,
          credential_expires_at: new Date('2027-01-10T00:00:00.000Z'),
        },
        {
          id: 'step-2',
          step_order: 2,
          phase: 'revoke_root_identity',
          status: 'pending',
          depends_on_step_id: 'step-1',
          credential_expires_at: new Date('2028-01-01T00:00:00.000Z'),
        },
        {
          id: 'step-3',
          step_order: 3,
          phase: 'preserve_evidence',
          status: 'pending',
          depends_on_step_id: null,
          credential_expires_at: null,
        },
        {
          id: 'step-4',
          step_order: 4,
          phase: 'rotate_secrets',
          status: 'pending',
          depends_on_step_id: 'step-2',
          credential_expires_at: new Date('2026-12-01T00:00:00.000Z'),
        },
        {
          id: 'step-5',
          step_order: 5,
          phase: 'close_entry_vector',
          status: 'pending',
          depends_on_step_id: null,
          credential_expires_at: null,
        },
      ],
      now
    );

    expect(result.ready_step_ids).toEqual(['step-1', 'step-3', 'step-5']);
    expect(result.blocked_step_ids).toEqual(['step-2', 'step-4']);
    expect(result.live_credentials_count).toBe(2);
    expect(result.phase_order_warnings).toHaveLength(3);
  });

  it('produces zero warnings when evidence preservation precedes root revocation, vector closure, and rotation', () => {
    const now = new Date('2026-12-28T12:00:00.000Z');
    const clean = evaluateContainmentReadiness(
      [
        {
          id: 's1',
          step_order: 1,
          phase: 'preserve_evidence',
          status: 'completed',
          depends_on_step_id: null,
          credential_expires_at: null,
        },
        {
          id: 's2',
          step_order: 2,
          phase: 'revoke_root_identity',
          status: 'pending',
          depends_on_step_id: 's1',
          credential_expires_at: new Date('2027-06-01T00:00:00.000Z'),
        },
        {
          id: 's3',
          step_order: 3,
          phase: 'revoke_derived_tokens',
          status: 'pending',
          depends_on_step_id: 's2',
          credential_expires_at: null,
        },
        {
          id: 's4',
          step_order: 4,
          phase: 'close_entry_vector',
          status: 'pending',
          depends_on_step_id: 's3',
          credential_expires_at: null,
        },
        {
          id: 's5',
          step_order: 5,
          phase: 'rotate_secrets',
          status: 'pending',
          depends_on_step_id: 's4',
          credential_expires_at: null,
        },
      ],
      now
    );

    expect(clean.phase_order_warnings).toEqual([]);
    expect(clean.ready_step_ids).toEqual(['s2']);
    expect(clean.blocked_step_ids).toEqual(['s3', 's4', 's5']);
    expect(clean.live_credentials_count).toBe(1);
  });
});
