// What the fleet inventory capabilities and the worker's cloud collector share.
import {
  type ClassificationRule,
  DEFAULT_INVENTORY_SETTINGS,
  type InventorySettings,
  PanoptesError,
  VULN_ID_PATTERN,
  classificationRuleFromRow,
  inventorySettingsFromRow,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { type Actor, storedTextSchema } from './define.js';

export async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

export const trimmedText = (min: number, max: number) =>
  storedTextSchema(min, max).refine((v) => v.trim().length >= min, {
    message: `must contain at least ${min} non-whitespace character(s)`,
  });

/** The one mark, in `posture_attrs`, of a resource that a complete listing no longer returned. */
export const RETIRED = 'panoptes_retired';
export const RETIRED_AT = 'panoptes_retired_at';

/** The condition that `cr`, a cloud_resources row, was not retired by a complete listing. */
export const isLive = (db: Sql | TransactionSql) =>
  db`(cr.posture_attrs -> ${RETIRED}) is distinct from 'true'::jsonb`;

/**
 * Taken before any row of a cloud account is written, exclusively by whoever lists the whole
 * account (the scanner uses the same key) and shared by ingest calls, which may overlap each other.
 */
export const cloudAccountLock = (accountId: string): string =>
  `panoptes:posture.cloud:${accountId}`;

export interface Classifier {
  readonly rules: readonly ClassificationRule[];
  readonly settings: InventorySettings;
}

export async function inventorySettings(db: Sql | TransactionSql): Promise<InventorySettings> {
  const [row] = await db`select * from inventory_settings`;
  return row === undefined ? DEFAULT_INVENTORY_SETTINGS : inventorySettingsFromRow(row);
}

export async function loadClassifier(db: Sql | TransactionSql): Promise<Classifier> {
  const rules = await db`
    select * from resource_classification_rules where enabled order by priority, name collate "C"`;
  return {
    rules: rules.map((row) => classificationRuleFromRow(row)),
    settings: await inventorySettings(db),
  };
}

/**
 * The id and every other id of the same vulnerability, as stored advisories give them. Two CVE ids
 * are never the same vulnerability, even when one advisory names both.
 */
export async function sameVulnerability(db: TransactionSql, vulnId: string): Promise<string[]> {
  const namedWith = async (ids: readonly string[]): Promise<string[]> => {
    const rows = await db<{ id: string }[]>`
      select distinct named.id
      from intel_items i
      cross join lateral jsonb_array_elements_text(i.identifiers || to_jsonb(i.key)) named(id)
      where i.key = any(${[...ids]}::text[]) or i.identifiers ?| ${[...ids]}::text[]`;
    return rows.map((row) => row.id).filter((id) => VULN_ID_PATTERN.test(id));
  };
  const isCve = (id: string) => id.startsWith('CVE-');
  const named = await namedWith([vulnId]);
  if (isCve(vulnId)) return [vulnId, ...named.filter((id) => !isCve(id)).sort()];
  const cves = named.filter(isCve);
  // Two GHSA ids can name one CVE without naming each other.
  const siblings = cves.length === 0 ? [] : await namedWith(cves);
  const others = new Set([...named, ...siblings.filter((id) => !isCve(id))]);
  others.delete(vulnId);
  return [vulnId, ...[...others].sort()];
}
