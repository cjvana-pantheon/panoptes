import { INBOX_SUBJECTS, inboxSummary, type InboxNotice } from '@panoptes/core/inbox';
import { describe, expect, it } from 'vitest';
import { NOTICE_HREF } from './notice-href.js';

const notice = (fields: Partial<InboxNotice>) =>
  ({
    kind: 'alert',
    subject: 'alert',
    subject_id: '3f0c7a52-8f0e-4d3c-9a55-0d9f5a1c2b3d',
    outcome: null,
    total: 1,
    cases: 0,
    ...fields,
  }) as InboxNotice;

describe('the addresses the inbox accepts', () => {
  it.each(INBOX_SUBJECTS)('includes the address of a %s notice', (subject) => {
    expect(inboxSummary(notice({ subject })).href).toMatch(NOTICE_HREF);
  });

  it.each([0, 1])('includes the address of unanswered work with %i cases', (cases) => {
    expect(inboxSummary(notice({ kind: 'unanswered', cases })).href).toMatch(NOTICE_HREF);
  });

  it.each(['https://example.com', '//example.com', '/findings/../settings', '/settings', ''])(
    'refuses %j',
    (href) => {
      expect(href).not.toMatch(NOTICE_HREF);
    }
  );
});
