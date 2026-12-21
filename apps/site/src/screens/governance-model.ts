import type { DATA_CLASSES, REVIEW_DECISIONS } from '@panoptes/core';
import { z } from 'zod';
import type { ApiClient } from '../api.js';
import { getInstallationIdentity } from '../brand-mark.js';

export const classes = [
  'unclassified',
  'credential',
  'credential_derived',
  'payment',
  'contact',
  'network',
  'business_figures',
  'user_content',
  'file_reference',
  'membership',
  'sharing',
] as const satisfies typeof DATA_CLASSES;
const decisions = [
  'keep',
  'remove_requested',
  'automatic',
  ...classes,
] as const satisfies typeof REVIEW_DECISIONS;
export const grantStates = [
  'unreviewed',
  'changed',
  'expired',
  'kept',
  'remove_requested',
] as const;
export const labelStates = ['automatic', 'marked', 'changed'] as const;

const captions: Record<string, string> = {
  user: 'User',
  api_key: 'API key',
  due: 'All due',
  unreviewed: 'Not reviewed',
  changed: 'Changed',
  expired: 'Review expired',
  kept: 'Kept',
  keep: 'Keep access',
  remove_requested: 'Removal requested',
  automatic: 'Automatic',
  marked: 'Manual',
  unclassified: 'Unclassified',
  credential: 'Credential',
  credential_derived: 'Derived credential',
  payment: 'Payment',
  contact: 'Contact',
  network: 'Network',
  business_figures: 'Business figures',
  user_content: 'User content',
  file_reference: 'File reference',
  membership: 'Membership',
  sharing: 'Sharing',
};
export const caption = (key: string) => captions[key] ?? key;

const external = z.object({ untrusted: z.literal(true), text: z.string() }).readonly();
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const instant = z.iso.datetime({ offset: true });
const ids = z.array(z.guid()).max(250);
export const scopeSchema = z.object({
  version: z.int(),
  review_days: z.int(),
  identity_ids: ids,
  selected: z.int(),
  active_subjects: z.int().optional().default(0),
  empty_scope_warning: z.boolean().optional().default(false),
  scope_warnings: z.array(z.string()).optional().default([]),
  configured: z.boolean().default(false),
  unconfigured_reason: z.string().nullable().default(null),
});
export const decisionSchema = z.object({
  id: z.string(),
  kind: z.enum(['grant', 'data']),
  subject: digest,
  revision: digest,
  decision: z.enum(decisions),
  reviewer_id: z.guid(),
  reviewed_at: instant,
  expires_at: instant.nullable(),
  reason: external,
});
export const historySchema = z.object({
  items: z.array(decisionSchema),
  next_cursor: z.string().nullable(),
});
const ref = { id: digest, revision: digest, review: decisionSchema.nullable() };
const grant = z.object({
  ...ref,
  identity_id: z.guid(),
  kind: z.enum(['user', 'api_key']),
  role: external.nullable(),
  plan: external.nullable(),
  team_admin: z.boolean().nullable(),
  audience: external.nullable(),
  scopes: z.array(external),
  group_count: z.int(),
  project_count: z.int(),
  created_at: instant.nullable(),
  last_active_at: instant.nullable(),
  expires_at: instant.nullable(),
  due_at: instant.nullable(),
  status: z.enum(grantStates),
});
const data = z.object({
  ...ref,
  asset_id: z.guid(),
  asset_key: external,
  table: external,
  column: external.nullable(),
  type: external.nullable(),
  observed_at: instant,
  column_count: z.int().nullable(),
  suggested: z.enum(classes),
  data_class: z.enum(classes),
  basis: z.string(),
  status: z.enum(labelStates),
});
const counts = {
  invalid: z.int(),
  matching: z.int(),
  total: z.int(),
  next_cursor: z.string().nullable(),
  snapshot: digest,
};
const grantsPage = z.object({
  ...counts,
  items: z.array(grant),
  policy: scopeSchema,
  configured: z.boolean().default(false),
  unconfigured_reason: z.string().nullable().default(null),
  export_enabled: z.boolean().default(false),
  export_disabled_reason: z.string().nullable().default(null),
  due: z.int(),
  excluded: z.int(),
  removals: z.int(),
  empty_scope_warning: z.boolean().optional().default(false),
  scope_warnings: z.array(z.string()).optional().default([]),
});
const dataPage = z.object({
  ...counts,
  items: z.array(data),
  export_enabled: z.boolean().default(false),
  export_disabled_reason: z.string().nullable().default(null),
  names_only: z.int(),
  clipped: z.int(),
  partial: z.boolean(),
  counts: z.array(z.object({ data_class: z.enum(classes), count: z.int() })),
});

export type View = 'grants' | 'data';
export type Scope = z.output<typeof scopeSchema>;
export type Item = z.output<typeof grant> | z.output<typeof data>;
export type Page = z.output<typeof grantsPage> | z.output<typeof dataPage>;
export type Filters = { query: string; kind: string; status: string };

export function parseIds(value: string): string[] | null {
  const parts = value
    .trim()
    .toLowerCase()
    .split(/[\s,]+/)
    .filter(Boolean);
  if (value.trim() && !parts.length) return null;
  return new Set(parts).size === parts.length && ids.safeParse(parts).success ? parts : null;
}

export function readPage(
  api: ApiClient,
  view: View,
  filters: Filters,
  cursor: string | null,
  limit: number
): Promise<Page> {
  const { kind, query, status } = filters;
  const request = {
    limit,
    ...(cursor ? { cursor } : {}),
    ...(query ? { q: query } : {}),
    ...(status ? { status } : {}),
    ...(kind ? { [view === 'grants' ? 'kind' : 'data_class']: kind } : {}),
  };
  return view === 'grants'
    ? api.call('governance.grants', request, grantsPage)
    : api.call('governance.data', request, dataPage);
}

export async function exportRows(
  api: ApiClient,
  view: View,
  filters: Filters,
  page: Page,
  progress: (count: number) => boolean
) {
  const items: Item[] = [];
  let cursor: string | null = null;
  do {
    const batch = await readPage(api, view, filters, cursor, 200);
    if (
      batch.snapshot !== page.snapshot ||
      batch.matching !== page.matching ||
      !batch.items.length ||
      items.length + batch.items.length > page.matching
    )
      throw new Error('Review contents changed');
    items.push(...batch.items);
    if (!progress(items.length)) return null;
    cursor = batch.next_cursor;
  } while (cursor);
  if (items.length !== page.matching) throw new Error('Incomplete result');
  // A filtered export must never include IDs selected in other parts of the review.
  const policy =
    'policy' in page
      ? {
          policy: {
            version: page.policy.version,
            review_days: page.policy.review_days,
            selected: page.policy.selected,
            active_subjects: page.policy.active_subjects,
            empty_scope_warning: page.policy.empty_scope_warning,
            scope_warnings: page.policy.scope_warnings,
          },
        }
      : {};
  const identity = getInstallationIdentity();
  return {
    ...page,
    ...policy,
    installation: {
      instance_name: identity.instanceName,
      host: identity.host,
      public_origin: identity.publicOrigin,
    },
    items,
    next_cursor: null,
    view,
    exported_at: new Date().toISOString(),
  };
}

export function buildGovernanceSetupChecklist(
  reviewDays: number,
  installationSummary?: string
): string {
  return [
    'Panoptes access-review setup checklist (/governance)',
    ...(installationSummary ? ['Installation: ' + installationSummary] : []),
    'Current state: 0 identities selected / Every ' +
      String(reviewDays) +
      ' days (Export disabled)',
    '',
    'Administrator steps:',
    '1. Open /governance -> Access reviews in this Panoptes installation.',
    '2. Choose "Configure review scope & export" (Edit scope).',
    '3. Select the internal user and API key records to include in periodic review (up to 250) and confirm the review interval (e.g. 90 days).',
    '4. Save scope so active records enter the review queue, then record Keep or Request removal decisions with business reasons.',
    '5. Once active matching records exist in scope, use Export JSON to download the scoped attestation snapshot.',
  ].join('\n');
}

export function quantity(value: number, singular: string, plural = singular + 's') {
  return String(value) + ' ' + (value === 1 ? singular : plural);
}
