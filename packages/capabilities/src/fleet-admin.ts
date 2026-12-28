// Administrator settings for the fleet inventory: who may write an account's inventory, which paths
// are left out, and how resources get a trust level, owner, environment and group.
import {
  CLOUD_ENVIRONMENTS,
  CLOUD_POSTURE_PROVIDERS,
  LABEL_ENVIRONMENTS,
  PanoptesError,
  TRUST_LEVELS,
  classificationRuleFromRow,
  classificationRuleSchema,
  cloudAccountFromRow,
  cloudAccountSchema,
  matchLicenseGlob,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability, identifierSchema } from './define.js';
import {
  assertActiveAdmin,
  cloudAccountLock,
  inventorySettings,
  trimmedText,
} from './fleet-shared.js';

export const globSchema = (max: number) =>
  trimmedText(1, max).refine((glob) => /[^*?\s]/.test(glob), {
    message: 'a pattern needs at least one character other than * and ?',
  });

/** Makes the worker read cloud inventory again on its next cycle, so new rules take effect. */
async function collectSoon(db: TransactionSql): Promise<void> {
  await db`select pg_advisory_xact_lock(hashtextextended('provider_feeds.poll', 0))`;
  await db`update provider_feeds set inventory_next_at = null
    where current_scope and inventory_next_at is not null`;
}

export const inventoryIngestAccessSet = defineCapability({
  name: 'inventory.ingest_access_set',
  title: 'Set who may write a cloud account inventory',
  description:
    'Sets the API tokens allowed to call inventory.fleet_ingest for one registered cloud account, ' +
    'and the path globs whose packages are left out of its lookups. Leaving a list out keeps it ' +
    'as it is. A package path that no longer matches a glob counts again at once. A new glob ' +
    'applies to each host from its next package list. Requires an active administrator session.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.enum(CLOUD_POSTURE_PROVIDERS).default('gcp'),
    account_key: identifierSchema,
    ingest_token_ids: z.array(z.guid().toLowerCase()).max(50).optional(),
    exclude_path_globs: z.array(globSchema(300)).max(100).optional(),
  }),
  output: cloudAccountSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    await assertActiveAdmin(db, ctx.actor);
    const [found] = await db<{ id: string }[]>`
      select id from cloud_accounts
      where provider = ${input.provider} and account_key = ${input.account_key}`;
    if (found === undefined) {
      throw new PanoptesError(
        'not_found',
        'register this account with cloudposture.account_upsert first'
      );
    }
    await db`select pg_advisory_xact_lock(hashtextextended(${cloudAccountLock(found.id)}, 0))`;
    const [current] = await db`
      select * from cloud_accounts where id = ${found.id} for no key update`;
    const account = cloudAccountFromRow(current);
    const tokenIds =
      input.ingest_token_ids === undefined
        ? account.ingest_token_ids
        : [...new Set(input.ingest_token_ids)];
    const added = tokenIds.filter((id) => !account.ingest_token_ids.includes(id));
    if (added.length > 0) {
      const known = await db`
        select id from api_tokens where id = any(${added}::uuid[]) and revoked_at is null`;
      if (known.length !== added.length) {
        throw new PanoptesError('invalid_input', 'a listed token does not exist or was revoked');
      }
    }
    const globs =
      input.exclude_path_globs === undefined
        ? account.exclude_path_globs
        : [...new Set(input.exclude_path_globs)];
    if (input.exclude_path_globs !== undefined) {
      const hidden = await db<{ location_path: string }[]>`
        select distinct crs.location_path
        from cloud_resource_software crs
        join cloud_resources cr on cr.id = crs.cloud_resource_id
        where cr.cloud_account_id = ${account.id}
          and crs.removed_at is null and crs.excluded_by_path`;
      const shown = hidden
        .map((row) => row.location_path)
        .filter((path) => !globs.some((glob) => matchLicenseGlob(glob, path)));
      if (shown.length > 0) {
        await db`
          update cloud_resource_software crs set excluded_by_path = false
          from cloud_resources cr
          where cr.id = crs.cloud_resource_id and cr.cloud_account_id = ${account.id}
            and crs.excluded_by_path and crs.location_path = any(${shown}::text[])`;
      }
    }
    const [saved] = await db`
      update cloud_accounts
      set ingest_token_ids = ${tokenIds}::uuid[], exclude_path_globs = ${globs}::text[],
          updated_at = ${ctx.now()}
      where id = ${account.id}
      returning *`;
    return cloudAccountFromRow(saved);
  },
});

const keyList = z.array(trimmedText(1, 128)).max(20);
const settingsSchema = z.object({
  default_trust_level: z.enum(TRUST_LEVELS),
  trust_level_keys: z.array(z.string()).readonly(),
  owner_keys: z.array(z.string()).readonly(),
  environment_keys: z.array(z.string()).readonly(),
  resource_group_keys: z.array(z.string()).readonly(),
  environment_values: z.record(z.string(), z.enum(LABEL_ENVIRONMENTS)).readonly(),
  cve_reviews_enabled: z.boolean(),
  rescans_enabled: z.boolean(),
  auto_rescan_on_events: z.boolean(),
});

export const inventorySettingsGet = defineCapability({
  name: 'inventory.settings_get',
  title: 'Read fleet inventory settings',
  description:
    'Returns the label and tag keys read for trust level, owner, environment and resource group, ' +
    'what each environment value means, the trust level to score an unclassified resource at, and ' +
    'whether the worker runs scheduled vulnerability reviews, answers rescan requests, and ' +
    'automatically enqueues event-driven rescans (auto_rescan_on_events).',
  scope: 'read',
  write: false,
  mcp: false,
  input: z.strictObject({}),
  output: settingsSchema,
  handler: (ctx) => inventorySettings(ctx.db),
});

export const inventorySettingsSet = defineCapability({
  name: 'inventory.settings_set',
  title: 'Change fleet inventory settings',
  description:
    'Sets the label and tag keys read for trust level, owner, environment and resource group, what ' +
    'each environment value means, and the trust level to score an unclassified resource at. ' +
    'cve_reviews_enabled and rescans_enabled turn the worker steps that review vulnerabilities and ' +
    'answer rescan requests on or off; auto_rescan_on_events (off by default) lets the worker ' +
    'enqueue bounded, deduplicated rescans from GCP cloud_config_changed events, production ' +
    'GitHub deployments, and new critical/KEV vulnerability claims while rescans_enabled is on. ' +
    'A setting left out keeps its value. No label value can mean sandbox: only a classification ' +
    'rule can hide a resource. Collected resources change on the next collection, ingested ones ' +
    'when they are next sent. Requires an active administrator session.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    default_trust_level: z.enum(TRUST_LEVELS).optional(),
    trust_level_keys: keyList.optional(),
    owner_keys: keyList.optional(),
    environment_keys: keyList.optional(),
    resource_group_keys: keyList.optional(),
    environment_values: z
      .record(trimmedText(1, 128).toLowerCase(), z.enum(LABEL_ENVIRONMENTS))
      .refine((values) => Object.keys(values).length <= 100, 'at most 100 values')
      .optional(),
    cve_reviews_enabled: z.boolean().optional(),
    rescans_enabled: z.boolean().optional(),
    auto_rescan_on_events: z.boolean().optional(),
  }),
  output: settingsSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const actorId = await assertActiveAdmin(db, ctx.actor);
    await db`select pg_advisory_xact_lock(hashtextextended('panoptes:inventory_settings', 0))`;
    const current = await inventorySettings(db);
    const next = {
      default_trust_level: input.default_trust_level ?? current.default_trust_level,
      trust_level_keys: input.trust_level_keys ?? [...current.trust_level_keys],
      owner_keys: input.owner_keys ?? [...current.owner_keys],
      environment_keys: input.environment_keys ?? [...current.environment_keys],
      resource_group_keys: input.resource_group_keys ?? [...current.resource_group_keys],
      environment_values: input.environment_values ?? { ...current.environment_values },
      cve_reviews_enabled: input.cve_reviews_enabled ?? current.cve_reviews_enabled,
      rescans_enabled: input.rescans_enabled ?? current.rescans_enabled,
      auto_rescan_on_events: input.auto_rescan_on_events ?? current.auto_rescan_on_events,
    };
    await db`
      insert into inventory_settings ${db({
        ...next,
        environment_values: db.json(next.environment_values),
        updated_by: actorId,
        updated_at: ctx.now(),
      })}
      on conflict (singleton) do update set
        default_trust_level = excluded.default_trust_level,
        trust_level_keys = excluded.trust_level_keys,
        owner_keys = excluded.owner_keys,
        environment_keys = excluded.environment_keys,
        resource_group_keys = excluded.resource_group_keys,
        environment_values = excluded.environment_values,
        cve_reviews_enabled = excluded.cve_reviews_enabled,
        rescans_enabled = excluded.rescans_enabled,
        auto_rescan_on_events = excluded.auto_rescan_on_events,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at`;
    const switches = ['cve_reviews_enabled', 'rescans_enabled', 'auto_rescan_on_events'];
    if (Object.keys(input).some((key) => !switches.includes(key))) await collectSoon(db);
    return next;
  },
});

export const inventoryClassificationRulesList = defineCapability({
  name: 'inventory.classification_rules_list',
  title: 'List resource classification rules',
  description:
    'Lists the rules that give cloud resources a trust level, owner, environment or resource group, ' +
    'or leave them out of lookups, in the order they are tried. The first enabled match decides.',
  scope: 'read',
  write: false,
  mcp: false,
  input: z.strictObject({}),
  output: z.object({ items: z.array(classificationRuleSchema) }),
  async handler(ctx) {
    const rows = await ctx.db`
      select * from resource_classification_rules order by priority, name collate "C"`;
    return { items: rows.map((row) => classificationRuleFromRow(row)) };
  },
});

const MAX_RULES = 1000;

export const inventoryClassificationRuleUpsert = defineCapability({
  name: 'inventory.classification_rule_upsert',
  title: 'Create or change a resource classification rule',
  description:
    'Saves the rule with this name. Every pattern it sets has to match: project, name, uid, or one ' +
    'label key with a value pattern (* and ? are wildcards, case is ignored). The first enabled ' +
    'match by priority decides, and labels fill in what it leaves unset. Only a rule can mark a ' +
    'resource excluded or sandbox. A field left out keeps its value, null clears it, and enabled ' +
    'false turns the rule off. Collected resources change on the next collection, ingested ones ' +
    'when they are next sent. Requires an active administrator session.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    name: identifierSchema.max(120),
    priority: z.int().min(1).max(10_000).optional(),
    enabled: z.boolean().optional(),
    match_project: globSchema(200).nullable().optional(),
    match_name: globSchema(300).nullable().optional(),
    match_uid: globSchema(400).nullable().optional(),
    match_label_key: trimmedText(1, 128).nullable().optional(),
    match_label_value: globSchema(256).nullable().optional(),
    trust_level: z.enum(TRUST_LEVELS).nullable().optional(),
    owner_team: trimmedText(1, 120).nullable().optional(),
    environment: z.enum(CLOUD_ENVIRONMENTS).nullable().optional(),
    resource_group: trimmedText(1, 200).nullable().optional(),
    excluded: z.boolean().optional(),
    note: trimmedText(1, 500).nullable().optional(),
  }),
  output: classificationRuleSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const actorId = await assertActiveAdmin(db, ctx.actor);
    const now = ctx.now();
    await db`select pg_advisory_xact_lock(hashtextextended('panoptes:classification_rules', 0))`;
    const [stored] = await db`
      select * from resource_classification_rules where name = ${input.name}`;
    if (stored === undefined) {
      const [total] = await db<{ rules: number }[]>`
        select count(*)::int as rules from resource_classification_rules`;
      if ((total?.rules ?? 0) >= MAX_RULES) {
        throw new PanoptesError('conflict', `there can be at most ${MAX_RULES} rules`);
      }
    }
    const current = stored === undefined ? undefined : classificationRuleFromRow(stored);
    const keep = <T>(given: T | undefined, before: T | undefined, otherwise: T): T =>
      given === undefined ? (before ?? otherwise) : given;
    const rule = {
      name: input.name,
      priority: keep(input.priority, current?.priority, 100),
      enabled: keep(input.enabled, current?.enabled, true),
      match_project: keep(input.match_project, current?.match_project, null),
      match_name: keep(input.match_name, current?.match_name, null),
      match_uid: keep(input.match_uid, current?.match_uid, null),
      match_label_key: keep(input.match_label_key, current?.match_label_key, null),
      match_label_value: keep(input.match_label_value, current?.match_label_value, null),
      trust_level: keep(input.trust_level, current?.trust_level, null),
      owner_team: keep(input.owner_team, current?.owner_team, null),
      environment: keep(input.environment, current?.environment, null),
      resource_group: keep(input.resource_group, current?.resource_group, null),
      excluded: keep(input.excluded, current?.excluded, false),
      note: keep(input.note, current?.note?.text, null),
    };
    if ((rule.match_label_key === null) !== (rule.match_label_value === null)) {
      throw new PanoptesError('invalid_input', 'match_label_key and match_label_value go together');
    }
    if (
      ![rule.match_project, rule.match_name, rule.match_uid, rule.match_label_key].some(Boolean)
    ) {
      throw new PanoptesError('invalid_input', 'a rule needs at least one pattern');
    }
    if (
      !rule.excluded &&
      ![rule.trust_level, rule.owner_team, rule.environment, rule.resource_group].some(Boolean)
    ) {
      throw new PanoptesError('invalid_input', 'a rule needs something to set');
    }
    const row = { ...rule, updated_by: actorId, updated_at: now };
    const [saved] =
      current === undefined
        ? await db`
            insert into resource_classification_rules ${db({ ...row, created_at: now })}
            returning *`
        : await db`
            update resource_classification_rules set ${db(row)}
            where id = ${current.id} returning *`;
    await collectSoon(db);
    return classificationRuleFromRow(saved);
  },
});

export const fleetAdminCapabilities = [
  inventoryIngestAccessSet,
  inventorySettingsGet,
  inventorySettingsSet,
  inventoryClassificationRulesList,
  inventoryClassificationRuleUpsert,
] as const;
