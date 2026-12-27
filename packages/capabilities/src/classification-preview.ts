// Which stored resources a classification rule would match and decide, before anyone saves it.
import {
  CLOUD_RESOURCE_KINDS,
  type CloudResourceKind,
  type ClassificationPatterns,
  PanoptesError,
  type ResourceFacts,
  type ResourceManager,
  classificationRuleMatches,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability, identifierSchema } from './define.js';
import { globSchema } from './fleet-admin.js';
import { isLive, loadClassifier, trimmedText } from './fleet-shared.js';

const PAGE = 2000;
const SHOWN = 25;
const NO_RESOURCE = '00000000-0000-0000-0000-000000000000';
const countSchema = z.int().min(0);

interface StoredFacts {
  id: string;
  resource_kind: CloudResourceKind;
  resource_uid: string;
  name: string;
  cloud_project: string;
  tags: Record<string, unknown>;
  managed_by: ResourceManager | null;
  collected_labels: { labels?: Record<string, unknown>; tags?: Record<string, unknown> };
  excluded: boolean;
}

const textLabels = (labels: Record<string, unknown> = {}): Record<string, string> =>
  Object.fromEntries(
    Object.entries(labels).filter(
      (entry): entry is [string, string] => typeof entry[1] === 'string'
    )
  );

/** The facts the collector or an ingest call classified this resource by. */
const factsOf = (row: StoredFacts): ResourceFacts => ({
  project: row.cloud_project,
  name: row.name,
  uid: row.resource_uid,
  labels: textLabels(row.tags),
  // Only the collector reads a project's labels, so only its resources are matched with them.
  projectLabels:
    row.managed_by === 'collector'
      ? { ...textLabels(row.collected_labels.labels), ...textLabels(row.collected_labels.tags) }
      : {},
});

export const inventoryClassificationRulePreview = defineCapability({
  name: 'inventory.classification_rule_preview',
  title: 'Preview what a classification rule matches',
  description:
    'Lists the stored resources that the given patterns match, without saving anything. ' +
    'decided_resources are those the rule would decide at that priority. The others match an ' +
    'enabled rule that is tried first, and decided_by_earlier_rule names those rules. Give name to ' +
    'leave the stored rule with that name out. newly_excluded_resources are in lookups now and ' +
    'would leave them if the rule sets excluded. Retired resources are not counted. Labels and ' +
    'names are as they were last collected or sent, so a resource nobody reported is not here.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  mcp: false,
  input: z.strictObject({
    name: identifierSchema.max(120).optional(),
    priority: z.int().min(1).max(10_000).default(100),
    match_project: globSchema(200).nullable().default(null),
    match_name: globSchema(300).nullable().default(null),
    match_uid: globSchema(400).nullable().default(null),
    match_label_key: trimmedText(1, 128).nullable().default(null),
    match_label_value: globSchema(256).nullable().default(null),
  }),
  output: z.object({
    as_of: z.date(),
    checked_resources: countSchema,
    matched_resources: countSchema,
    decided_resources: countSchema,
    newly_excluded_resources: countSchema,
    /** In the order the rules are tried. */
    decided_by_earlier_rule: z.array(z.object({ name: z.string(), resources: countSchema })),
    /** Resources the rule would decide, at most 25. */
    items: z.array(
      z.object({
        cloud_resource_id: z.guid(),
        resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
        name: untrustedTextSchema,
        cloud_project: untrustedTextSchema,
      })
    ),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const patterns: ClassificationPatterns = input;
    if ((patterns.match_label_key === null) !== (patterns.match_label_value === null)) {
      throw new PanoptesError('invalid_input', 'match_label_key and match_label_value go together');
    }
    if (
      ![
        patterns.match_project,
        patterns.match_name,
        patterns.match_uid,
        patterns.match_label_key,
      ].some(Boolean)
    ) {
      throw new PanoptesError('invalid_input', 'a rule needs at least one pattern');
    }
    // A tie goes to the name that sorts first, and a rule with no name yet can't claim that.
    const earlier = (await loadClassifier(db)).rules.filter(
      (rule) =>
        rule.name !== input.name &&
        (rule.priority < input.priority ||
          (rule.priority === input.priority &&
            (input.name === undefined || rule.name < input.name)))
    );
    const taken = new Map<string, number>();
    const items: StoredFacts[] = [];
    let checked = 0;
    let matched = 0;
    let decided = 0;
    let newlyExcluded = 0;
    let after = NO_RESOURCE;
    for (;;) {
      const page = await db<StoredFacts[]>`
        select cr.id, cr.resource_kind, cr.resource_uid, cr.name, cr.tags, m.managed_by,
               coalesce(m.cloud_project, left(ca.account_key, 128)) as cloud_project,
               ca.collected_labels, coalesce(m.excluded, false) as excluded
        from cloud_resources cr
        join cloud_accounts ca on ca.id = cr.cloud_account_id
        left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
        where cr.id > ${after}::uuid and ${isLive(db)}
        order by cr.id
        limit ${PAGE}`;
      checked += page.length;
      for (const row of page) {
        const facts = factsOf(row);
        if (!classificationRuleMatches(patterns, facts)) continue;
        matched += 1;
        const first = earlier.find((rule) => classificationRuleMatches(rule, facts));
        if (first !== undefined) {
          taken.set(first.name, (taken.get(first.name) ?? 0) + 1);
          continue;
        }
        decided += 1;
        if (!row.excluded) newlyExcluded += 1;
        if (items.length < SHOWN) items.push(row);
      }
      if (page.length < PAGE) break;
      after = page.at(-1)!.id;
    }
    return {
      as_of: ctx.now(),
      checked_resources: checked,
      matched_resources: matched,
      decided_resources: decided,
      newly_excluded_resources: newlyExcluded,
      decided_by_earlier_rule: earlier
        .filter((rule) => taken.has(rule.name))
        .map((rule) => ({ name: rule.name, resources: taken.get(rule.name) ?? 0 })),
      items: items.map((row) => ({
        cloud_resource_id: row.id,
        resource_kind: row.resource_kind,
        name: untrusted(row.name),
        cloud_project: untrusted(row.cloud_project),
      })),
    };
  },
});
