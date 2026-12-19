import type { ListValueType } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { addressInBlock, isAddressOrBlock } from './net.js';

export const LIST_NAME_PATTERN = /^[a-z][a-z0-9_]{0,59}$/;
export const TEAM_ADMINS = 'team_admins';
export function normaliseValue(type: ListValueType, raw: string): string | null {
  const value = raw.trim();
  if (!value || value.length > 300) return null;
  switch (type) {
    case 'address':
      return isAddressOrBlock(value) ? value.toLowerCase() : null;
    case 'country':
      return /^[a-z]{2}$/i.test(value) ? value.toUpperCase() : null;
    case 'asn':
      return /^\d{1,10}$/.test(value) && Number(value) <= 4294967295 ? String(Number(value)) : null;
    case 'identity':
      return /^(user|organisation|api_key|share_link):\S+$/.test(value) ? value : null;
    case 'email_domain':
      return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value)
        ? value.toLowerCase()
        : null;
    case 'user_agent':
      return value.toLowerCase();
    case 'string':
      return value;
  }
}
export type ListLookup = (name: string, value: string | number) => boolean;
export function entryMatches(type: ListValueType, entry: string, value: string | number) {
  const text = String(value);
  if (type === 'address') return addressInBlock(text, entry);
  if (type === 'email_domain') return text.toLowerCase().split('@').at(-1) === entry;
  if (type === 'user_agent') return text.toLowerCase().includes(entry);
  return normaliseValue(type, text) === entry;
}
export async function listTypes(db: Sql | TransactionSql) {
  const rows = await db<
    { name: string; value_type: ListValueType }[]
  >`select name,value_type from reference_lists`;
  const types = new Map(rows.map((r) => [r.name, r.value_type]));
  types.set(TEAM_ADMINS, 'identity');
  return types;
}
export async function listNames(db: Sql | TransactionSql) {
  return new Set((await listTypes(db)).keys());
}
export async function loadLists(
  db: Sql | TransactionSql,
  names: readonly string[],
  now: Date
): Promise<ListLookup> {
  const groups = new Map<string, { type: ListValueType; values: Set<string> }>();
  if (!names.length) return () => false;
  const rows = await db<{ name: string; value_type: ListValueType; value: string }[]>`
  select l.name,l.value_type,e.value from reference_lists l join reference_list_entries e on e.list_id=l.id
  where l.name=any(${[...names]}::text[]) and (e.expires_at is null or e.expires_at>${now})`;
  for (const row of rows) {
    const group = groups.get(row.name) ?? { type: row.value_type, values: new Set<string>() };
    group.values.add(row.value);
    groups.set(row.name, group);
  }
  if (names.includes(TEAM_ADMINS)) {
    const admin = await db<
      { key: string }[]
    >`select kind||':'||external_id as key from identities where team_admin`;
    groups.set(TEAM_ADMINS, { type: 'identity', values: new Set(admin.map((r) => r.key)) });
  }
  return (key, value) => {
    const list = groups.get(key);
    if (!list) return false;
    const { type, values } = list;
    if (key === TEAM_ADMINS) return values.has(String(value));
    if (type === 'address' || type === 'user_agent' || type === 'email_domain') {
      for (const entry of values) if (entryMatches(type, entry, value)) return true;
      return false;
    }
    return values.has(normaliseValue(type, String(value)) ?? '');
  };
}
