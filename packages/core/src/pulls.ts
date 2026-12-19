// Records of pull request scanning: open and closed pull requests on watched GitHub repositories.
// Titles, authors, refs, links and reviewer comments were written on GitHub and leave as untrusted.

import { z } from 'zod';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

/** A pull request the scan saw is open, or closed (no longer in GitHub's open list). */
export const PULL_REQUEST_STATES = ['open', 'closed'] as const;
export type PullRequestState = (typeof PULL_REQUEST_STATES)[number];

/**
 * Whether a pull request's reviewer comments were read: read, no reviewer login is set, the token
 * may not read them, or the read did not run.
 */
export const REVIEW_READ_STATES = ['read', 'no_login', 'not_permitted', 'not_run'] as const;
export type ReviewReadState = (typeof REVIEW_READ_STATES)[number];

const uuid = z.guid();
const text = z.string();
const time = z.date();
const untrustedOrNull = untrustedTextSchema.nullable();
const textOrNull = (value: string | null) => (value === null ? null : untrusted(value));

const pullRequestRow = z.object({
  id: uuid,
  repo_id: uuid,
  number: z.int(),
  title: text,
  author: text.nullable(),
  url: text.nullable(),
  base_ref: text,
  head_ref: text,
  head_sha: text,
  from_fork: z.boolean(),
  draft: z.boolean(),
  state: z.enum(PULL_REQUEST_STATES),
  opened_at: time.nullable(),
  updated_at: time.nullable(),
  seen_at: time,
  closed_at: time.nullable(),
  scanned_sha: text.nullable(),
  scanned_at: time.nullable(),
  scan: z.record(text, z.unknown()),
  review_state: z.enum(REVIEW_READ_STATES),
  review_read_at: time.nullable(),
  review_comments: z.array(z.unknown()),
});
export const pullRequestSchema = pullRequestRow.extend({
  title: untrustedTextSchema,
  author: untrustedOrNull,
  url: untrustedOrNull,
  base_ref: untrustedTextSchema,
  head_ref: untrustedTextSchema,
  review_comments: untrustedTextSchema,
});
export type PullRequest = z.output<typeof pullRequestSchema>;
export function pullRequestFromRow(this: void, input: unknown): PullRequest {
  const row = pullRequestRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    author: textOrNull(row.author),
    url: textOrNull(row.url),
    base_ref: untrusted(row.base_ref),
    head_ref: untrusted(row.head_ref),
    review_comments: untrustedJson(row.review_comments),
  };
}

export const pullRequestRecords = {
  pull_requests: {
    row: pullRequestRow,
    schema: pullRequestSchema,
    untrusted: ['title', 'author', 'url', 'base_ref', 'head_ref', 'review_comments'],
    fromRow: pullRequestFromRow,
  },
} as const;
