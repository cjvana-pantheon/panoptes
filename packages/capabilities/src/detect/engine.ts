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
export function asEvent(row: z.infer<typeof eventRow>) {
  return {
    ...row,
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
