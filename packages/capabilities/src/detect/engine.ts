import { createHash } from 'node:crypto';
import type { EventAction, RuleDocument, Severity } from '@panoptes/core';
import { SEVERITIES } from '@panoptes/core';
import { z } from 'zod';
import { networkOf } from './net.js';

export const eventRow = z.object({
  id: z.string(),
  at: z.date(),
  action: z.string(),
  outcome: z.string(),
  source: z.string(),
  actor_kind: z.string(),
  actor_id: z.string().nullable(),
  target_kind: z.string().nullable(),
  target_id: z.string().nullable(),
  ip: z.string().nullable(),
  country: z.string().nullable(),
  asn: z.number().nullable(),
  user_agent: z.string().nullable(),
  address_lists: z.array(z.string()),
});
export function identityKeyOf(kind: string | null, id: string | null) {
  if (!kind || !id || !['user', 'admin', 'api_key', 'share_link'].includes(kind)) return null;
  return (kind === 'admin' ? 'user' : kind) + ':' + id;
}
export function parseIdentityKey(key: string) {
  const colon = key.indexOf(':');
  return { kind: key.slice(0, colon), id: key.slice(colon + 1) };
}
export function targetSubjectKeyOf(kind: string | null, id: string | null): string | null {
  const cleanKind = kind?.replaceAll(String.fromCharCode(0), '').trim() ?? '';
  const cleanId = id?.replaceAll(String.fromCharCode(0), '').trim() ?? '';
  if (!cleanKind && !cleanId) return null;
  const raw = cleanKind && cleanId ? `${cleanKind}:${cleanId}` : cleanKind || `target:${cleanId}`;
  let bounded = raw.slice(0, 300);
  const last = bounded.charCodeAt(bounded.length - 1);
  if (raw.length > 300 && last >= 0xd800 && last <= 0xdbff) bounded = bounded.slice(0, -1);
  bounded = bounded.trim();
  return bounded.length > 0 && bounded.isWellFormed() ? bounded : null;
}
/** What trim() removes. SQL btrim() alone removes only spaces, so queries that match a trimmed
 * user agent pass this set to it. */
export const TRIMMED_CHARACTERS =
  '\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a' +
  '\u2028\u2029\u202f\u205f\u3000\ufeff';
export function userAgentSubjectKeyOf(userAgent: string | null): string | null {
  const clean = userAgent?.replaceAll(String.fromCharCode(0), '').toWellFormed().trim() ?? '';
  if (!clean) return null;
  // '=' cannot appear in target_kind (identifierSchema), preventing collisions with targetSubjectKeyOf,
  // and distinct prefixes ('ua=' vs 'ua#=') prevent raw values from colliding with hashed tails.
  const full = `ua=${clean}`;
  if (full.length <= 300) return full;
  const hash = createHash('sha256').update(clean, 'utf8').digest('hex').slice(0, 24);
  let prefix = clean.slice(0, 260);
  const last = prefix.charCodeAt(prefix.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) prefix = prefix.slice(0, -1);
  return `ua#=${prefix.trimEnd()}#${hash}`;
}
export function asEvent(row: z.infer<typeof eventRow>) {
  const normalizedUa =
    row.user_agent?.replaceAll(String.fromCharCode(0), '').toWellFormed().trim() ?? '';
  return {
    ...row,
    user_agent: normalizedUa || null,
    at: row.at.getTime(),
    identity: identityKeyOf(row.actor_kind, row.actor_id),
    target_identity: identityKeyOf(row.target_kind, row.target_id),
    hour_utc: row.at.getUTCHours(),
    network: networkOf(row.ip),
  };
}
export type JudgedEvent = ReturnType<typeof asEvent>;
export function maxSeverity(a: Severity, b: Severity) {
  return SEVERITIES.indexOf(a) > SEVERITIES.indexOf(b) ? a : b;
}
export interface DetectionRule {
  key: string;
  title: string;
  severity: Severity;
  description: string;
  actions: EventAction[];
  windowMs: number;
  needsBaseline: boolean;
  readsContext: boolean;
  document: RuleDocument;
  version?: number;
}
export interface Alerting {
  source: string;
  identity: string | null;
  network: string | null;
  subjectKey: string | null;
  firstAt: number;
  lastAt: number;
  severity: Severity;
  summary: string;
  eventIds: string[];
  evidence: { count: number; minutes: number };
}
