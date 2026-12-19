import { describe, expect, it } from 'vitest';
import { readReviewerLogin } from './settings.js';

describe('readReviewerLogin', () => {
  it('returns undefined when unset or empty', () => {
    expect(readReviewerLogin({})).toBeUndefined();
    expect(readReviewerLogin({ PANOPTES_SCANNER_PR_REVIEWER_LOGIN: '' })).toBeUndefined();
  });

  it('accepts GitHub logins and app bot logins', () => {
    expect(readReviewerLogin({ PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'codex-bot' })).toBe(
      'codex-bot'
    );
    expect(
      readReviewerLogin({ PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'chatgpt-codex-connector[bot]' })
    ).toBe('chatgpt-codex-connector[bot]');
  });

  it('rejects invalid login values', () => {
    for (const bad of ['-bad', 'has space', 'a/b', 'x'.repeat(40), 'a[bot][bot]']) {
      expect(() => readReviewerLogin({ PANOPTES_SCANNER_PR_REVIEWER_LOGIN: bad }), bad).toThrow(
        /PANOPTES_SCANNER_PR_REVIEWER_LOGIN/
      );
    }
  });
});
