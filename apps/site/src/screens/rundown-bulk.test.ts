import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api.js';
import { applyInTurn, bulkMessage, reviewRecorded } from './rundown-bulk.js';

const targets = ['one', 'two', 'three', 'four'].map((id) => ({ id }));
const refused = (code: string, status: number) => new ApiError(code, status);
const lost = () => new ApiError('internal', 0, [], true);
const unread = () => Promise.reject(lost());

/** A save that fails for the named findings and works for the rest. */
function saves(failures: Record<string, () => Error>) {
  return vi.fn(({ id }: { id: string }) => {
    const failure = failures[id];
    return failure ? Promise.reject(failure()) : Promise.resolve();
  });
}

describe('applyInTurn', () => {
  it('saves every finding once and leaves nothing to retry', async () => {
    const save = saves({});
    const outcome = await applyInTurn(targets, save, unread);
    expect(save.mock.calls).toEqual(targets.map((target) => [target]));
    expect(outcome).toEqual({
      updated: 4,
      skipped: 0,
      remaining: [],
      error: null,
      lost: null,
      unconfirmed: false,
    });
    expect(bulkMessage(outcome)).toBe('Updated 4 findings.');
  });

  it('stops at the first unexpected error and returns what was and was not saved', async () => {
    const save = saves({ three: () => refused('internal', 500) });
    const wasSaved = vi.fn(() => Promise.resolve(true));
    const outcome = await applyInTurn(targets, save, wasSaved);
    expect(save).toHaveBeenCalledTimes(3);
    // The server answered, so nothing was saved and there is nothing to look up.
    expect(wasSaved).not.toHaveBeenCalled();
    expect(outcome).toEqual({
      updated: 2,
      skipped: 0,
      remaining: ['three', 'four'],
      error: 'internal',
      lost: null,
      unconfirmed: false,
    });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings. 2 were not saved and stay selected. The request failed. Check your connection and try again.'
    );
  });

  it('counts a changed or removed finding as skipped and keeps going', async () => {
    const save = saves({
      one: () => refused('conflict', 409),
      three: () => refused('not_found', 404),
    });
    const outcome = await applyInTurn(targets, save, unread);
    expect(outcome).toMatchObject({ updated: 2, skipped: 2, remaining: [], error: null });
    expect(bulkMessage(outcome)).toBe('Updated 2 findings; 2 skipped after concurrent change.');
  });

  it('accounts for every finding when a skip comes before the stop', async () => {
    const save = saves({
      one: () => refused('conflict', 409),
      four: () => refused('forbidden', 403),
    });
    const outcome = await applyInTurn(targets, save, unread);
    expect(outcome).toMatchObject({ updated: 2, skipped: 1, remaining: ['four'] });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings; 1 skipped after concurrent change. 1 was not saved and stays selected. Your account is not allowed to do this. Ask a workspace administrator for access.'
    );
  });

  it('counts a decision whose reply was lost once its record shows it', async () => {
    const save = saves({ three: lost });
    const wasSaved = vi.fn(() => Promise.resolve(true));
    const outcome = await applyInTurn(targets, save, wasSaved);
    expect(wasSaved.mock.calls).toEqual([[{ id: 'three' }]]);
    expect(save.mock.calls).toEqual(targets.map((target) => [target]));
    expect(outcome).toMatchObject({ updated: 4, remaining: [], error: null });
  });

  it('keeps a finding whose reply was lost when its record does not show the decision', async () => {
    const outcome = await applyInTurn(targets, saves({ three: lost }), () =>
      Promise.resolve(false)
    );
    expect(outcome).toEqual({
      updated: 2,
      skipped: 0,
      remaining: ['three', 'four'],
      error: 'internal',
      // The server may still be saving it, so it is read once more before the next try.
      lost: 'three',
      unconfirmed: false,
    });
  });

  it('reports a batch whose first save failed as nothing updated', async () => {
    const outcome = await applyInTurn(
      targets.slice(0, 1),
      saves({ one: () => refused('internal', 500) }),
      unread
    );
    expect(bulkMessage(outcome)).toBe(
      'Updated 0 of 1 finding. 1 was not saved and stays selected. The request failed. Check your connection and try again.'
    );
  });

  it('does not claim an outcome it could not read', async () => {
    const outcome = await applyInTurn(targets, saves({ three: lost }), unread);
    expect(outcome).toMatchObject({
      updated: 2,
      remaining: ['three', 'four'],
      error: 'internal',
      lost: 'three',
      unconfirmed: true,
    });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings. 1 could not be confirmed and 1 was not saved. The request failed. Check your connection and try again. A saved decision is not sent twice.'
    );
    const larger = { ...outcome, remaining: Array.from({ length: 38 }, (_, at) => `${at}`) };
    expect(bulkMessage(larger)).toContain(
      'Updated 2 of 40 findings. 1 could not be confirmed and 37 were not saved.'
    );
  });

  it('says only what is in doubt when the last save has no known outcome', async () => {
    const outcome = await applyInTurn(targets, saves({ four: lost }), unread);
    expect(bulkMessage(outcome)).toBe(
      'Updated 3 of 4 findings. 1 could not be confirmed. The request failed. Check your connection and try again. A saved decision is not sent twice.'
    );
  });

  describe('on the next try', () => {
    const left = targets.slice(2);
    const isLost = ({ id }: { id: string }) => id === 'three';

    it('does not send a decision again once the record shows it', async () => {
      const save = saves({});
      const wasSaved = vi.fn(() => Promise.resolve(true));
      const outcome = await applyInTurn(left, save, wasSaved, isLost);
      expect(wasSaved.mock.calls).toEqual([[{ id: 'three' }]]);
      expect(save.mock.calls).toEqual([[{ id: 'four' }]]);
      expect(outcome).toMatchObject({ updated: 2, remaining: [], lost: null });
    });

    it('sends the decision when the record does not show it', async () => {
      const save = saves({});
      const outcome = await applyInTurn(left, save, () => Promise.resolve(false), isLost);
      expect(save.mock.calls).toEqual(left.map((target) => [target]));
      expect(outcome).toMatchObject({ updated: 2, remaining: [], lost: null });
    });

    it('sends nothing while the record still cannot be read', async () => {
      for (const failure of [lost(), refused('internal', 500)]) {
        const save = saves({});
        const outcome = await applyInTurn(left, save, () => Promise.reject(failure), isLost);
        expect(save).not.toHaveBeenCalled();
        expect(outcome).toMatchObject({
          updated: 0,
          remaining: ['three', 'four'],
          error: 'internal',
          lost: 'three',
          unconfirmed: true,
        });
      }
    });

    it('reports a refusal of the second send as not saved', async () => {
      const save = saves({ three: () => refused('internal', 500) });
      const outcome = await applyInTurn(left, save, () => Promise.resolve(false), isLost);
      expect(outcome).toMatchObject({
        updated: 0,
        remaining: ['three', 'four'],
        lost: null,
        unconfirmed: false,
      });
    });

    it('skips a finding that was removed in between', async () => {
      const gone = () => Promise.reject(refused('not_found', 404));
      const outcome = await applyInTurn(left, saves({}), gone, isLost);
      expect(outcome).toMatchObject({ updated: 1, skipped: 1, remaining: [], lost: null });
    });
  });
});

describe('reviewRecorded', () => {
  const since = '2026-03-02T09:00:00.000Z';
  const reason = 'Confirmed by the ledger team';
  const finding = (created_at: string, status = 'triaged', text = `triaged - ${reason}`) => ({
    status,
    comments: [{ body: { text }, created_at }],
  });
  const recorded = (record: ReturnType<typeof finding>) =>
    reviewRecorded(record, 'triaged', reason, since);

  it('finds the note this decision left', () => {
    expect(recorded(finding('2026-03-02T09:00:04.120Z'))).toBe(true);
    expect(recorded(finding(since))).toBe(true);
  });

  it('does not take an older identical note or another note for it', () => {
    expect(recorded(finding('2026-02-23T09:00:00.000Z'))).toBe(false);
    expect(recorded(finding('2026-03-02T09:00:04.120Z', 'triaged', 'triaged - Looked again'))).toBe(
      false
    );
    expect(recorded({ status: 'triaged', comments: [] })).toBe(false);
  });

  it('does not claim a decision that someone changed since', () => {
    expect(recorded(finding('2026-03-02T09:00:04.120Z', 'open'))).toBe(false);
  });
});
