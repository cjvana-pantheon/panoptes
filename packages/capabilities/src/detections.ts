import {
  ACTOR_KINDS,
  PanoptesError,
  JOB_STATES,
  SEVERITIES,
  hasBothTestKinds,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  validateRuleDocument,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability, type HandlerCtx, jsonObjectSchema } from './define.js';
import { listTypes, normaliseValue } from './detect/lists.js';
import { allDetections } from './detect/registry.js';
import { compileRule, runRuleTests } from './detect/language.js';
import {
  definitionOf,
  ensureDetectionRows,
  highWaterMark,
  knownListNames,
} from './detect/store.js';
import { EVENTS_INGEST_LOCK, isoTimeSchema } from './events.js';
import { enqueueJob } from './jobs.js';
import { detectionSource, recordedSignals } from './sources.js';
import { providerSignals } from './providers.js';
export {
  ensureDetectionRows,
  evaluateNewEvents,
  rerunDetection,
  refreshBaselines,
  DETECTION_BATCH,
  ALERT_EVENT_IDS_MAX,
  CASE_JOIN_WINDOW_MS,
  type DetectionRunOptions,
  type DetectionRunSummary,
} from './detect/store.js';
export { platformRules, builtinDocuments } from './detect/registry.js';
export { compileRule, runRuleTests } from './detect/language.js';
export { addressBits, isAddress, isAddressOrBlock, networkOf } from './detect/net.js';

export const DETECTIONS_EVALUATE = 'detections.evaluate';
export const DETECTIONS_RERUN = 'detections.rerun';
export const BASELINES_REFRESH = 'baselines.refresh';
export const DETECTION_LEASE_SECONDS = 600;
export const EVALUATE_JOB = {
  kind: DETECTIONS_EVALUATE,
  payload: {},
  dedupe_key: DETECTIONS_EVALUATE,
  lease_seconds: DETECTION_LEASE_SECONDS,
} as const;
export const BASELINES_JOB = {
  kind: BASELINES_REFRESH,
  payload: {},
  dedupe_key: BASELINES_REFRESH,
  lease_seconds: DETECTION_LEASE_SECONDS,
} as const;

const key = z.string().regex(/^[a-z][a-z_]{0,59}$/);
const version = z.int().min(1).max(2147483646);
const doc = z.strictObject({ document: jsonObjectSchema });
const status = z.object({
  key,
  enabled: z.boolean(),
  builtin: z.boolean(),
  version: z.int().nullable(),
  enabled_at: z.date().nullable(),
  cursor_event_id: z.string(),
  last_run_at: z.date().nullable(),
  last_proved_at: z.date().nullable(),
  last_replay_at: z.date().nullable(),
  last_replay_passed: z.boolean().nullable(),
  alerts_7d: z.int(),
  alerts_30d: z.int(),
});
const item = status.extend({
  kind: z.literal('rule'),
  title: untrustedTextSchema,
  description: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  actions: z.array(z.string()),
  window_seconds: z.number(),
  needs_baseline: z.boolean(),
  reads_context: z.boolean(),
  source: z.object({ state: z.enum(['live', 'none']), views: z.array(z.string()) }),
  tests: z.int(),
  replays: z.null(),
});
const example = z.object({
  name: untrustedTextSchema,
  expect: z.enum(['fire', 'no_fire']),
  passed: z.boolean(),
  alerts: z.int(),
});
const proof = z.object({
  passed: z.boolean(),
  issues: z.array(untrustedTextSchema),
  results: z.array(example),
});
const replay = z.object({
  replay: z.enum(['fires', 'benign']),
  scenario: z.string(),
  passed: z.boolean(),
  alerts: z.int(),
  unexpected: z.int(),
});
const versionRow = z.object({
  version,
  created_at: z.date(),
  created_by_kind: z.enum(ACTOR_KINDS),
});
async function getDocument(ctx: HandlerCtx, name: string, revision?: number) {
  const [record] = await ctx.db<
    { id: string; version: number; document: unknown; builtin: boolean; enabled: boolean }[]
  >`
  select d.id,d.builtin,d.enabled,v.version,v.document from detections d
  join detection_versions v on v.detection_id=d.id and v.version=coalesce(${revision ?? null}::int,d.version)
  where d.key=${name}`;
  if (!record) throw new PanoptesError('not_found', 'No rule with that key and version.');
  return record;
}
async function check(ctx: HandlerCtx, value: unknown) {
  const result = validateRuleDocument(value);
  if (!result.ok) return result;
  const types = await listTypes(ctx.db);
  const compiled = compileRule(result.document, { knownLists: new Set(types.keys()) });
  if (!compiled.ok) return compiled;
  const issues: string[] = [];
  for (const example of result.document.tests ?? []) {
    for (const [name, entries] of Object.entries(example.lists ?? {})) {
      const type = types.get(name);
      if (!type || entries.some((raw) => normaliseValue(type, raw) === null))
        issues.push('Check the sample values for ' + name + ' in ' + example.name + '.');
    }
  }
  if (issues.length) return { ok: false as const, issues: issues.slice(0, 20) };
  return { ...compiled, types };
}
async function prove(ctx: HandlerCtx, value: unknown) {
  const checked = await check(ctx, value);
  if (!checked.ok) return { passed: false, issues: checked.issues.map(untrusted), results: [] };
  const examples = runRuleTests(checked.rule.document, checked.types);
  const paired = hasBothTestKinds(checked.rule.document);
  return {
    passed: paired && examples.every((e) => e.passed),
    issues: paired
      ? []
      : [untrusted('Include examples that should match and examples that should not match.')],
    results: examples.map((r) => ({ ...r, name: untrusted(r.name) })),
  };
}

export const detectionsList = defineCapability({
  name: 'detections.list',
  title: 'List application rules',
  description:
    'Returns the installed and custom rules with versions, activation times, example outcomes, recorded source coverage and alert counts.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({ items: z.array(item) }),
  async handler(ctx) {
    const now = ctx.now(),
      db = ctx.db;
    const records = await db`
   select d.key,d.enabled,d.builtin,d.version,d.enabled_at,d.cursor_event_id::text,
     d.last_run_at,d.last_replay_at,d.last_replay_passed,d.last_proved_at,
     count(a.id) filter(where a.at>=${now}::timestamptz-interval '7 days')::int alerts_7d,
     count(a.id)::int alerts_30d from detections d left join alerts a on a.detection_id=d.id
      and a.at>=${now}::timestamptz-interval '30 days' and a.at<=${now}
     group by d.id`;
    const byKey = new Map(
      records.map((row) => {
        const value = status.parse(row);
        return [value.key, value];
      })
    );
    const rules = await allDetections(db, await knownListNames(db));
    const recorded = await recordedSignals(db, now),
      providers = await providerSignals(db, now);
    return {
      items: rules.map((rule) =>
        item.parse({
          key: rule.key,
          enabled: false,
          builtin: true,
          version: null,
          enabled_at: null,
          cursor_event_id: '0',
          last_run_at: null,
          last_replay_at: null,
          last_replay_passed: null,
          last_proved_at: null,
          alerts_7d: 0,
          alerts_30d: 0,
          ...byKey.get(rule.key),
          kind: 'rule',
          title: untrusted(rule.title),
          description: untrusted(rule.description),
          severity: rule.severity,
          actions: rule.actions,
          window_seconds: rule.windowMs / 1000,
          needs_baseline: rule.needsBaseline,
          reads_context: rule.readsContext,
          tests: rule.document.tests?.length ?? 0,
          replays: null,
          source: detectionSource(rule, recorded, providers),
        })
      ),
    };
  },
});
export const detectionsGet = defineCapability({
  name: 'detections.get',
  title: 'Inspect an application rule',
  description:
    'Retrieves a versioned rule and the earlier versions available for review. The document is outside text.',
  scope: 'read',
  write: false,
  input: z.strictObject({ key, version: version.optional() }),
  output: z.object({
    key,
    kind: z.literal('rule'),
    version,
    builtin: z.boolean(),
    enabled: z.boolean(),
    document: untrustedTextSchema,
    versions: z.array(versionRow),
  }),
  async handler(ctx, input) {
    const record = await getDocument(ctx, input.key, input.version);
    const versions = await ctx.db`select version,created_at,created_by_kind from detection_versions
    where detection_id=${record.id} order by version desc`;
    return {
      key: input.key,
      kind: 'rule' as const,
      version: record.version,
      builtin: record.builtin,
      enabled: record.enabled,
      document: untrustedJson(record.document),
      versions: versions.map((v) => versionRow.parse(v)),
    };
  },
});
export const detectionsValidate = defineCapability({
  name: 'detections.validate',
  title: 'Validate an application rule',
  description:
    'Checks a draft against permitted match types, fields, conditions and local reference lists.',
  scope: 'read',
  write: false,
  input: doc,
  output: z.object({ valid: z.boolean(), issues: z.array(untrustedTextSchema) }),
  async handler(ctx, { document }) {
    const result = await check(ctx, document);
    return { valid: result.ok, issues: result.ok ? [] : result.issues.map(untrusted) };
  },
});
export const detectionsTest = defineCapability({
  name: 'detections.test',
  title: 'Check sample activity',
  description:
    'Runs a draft or saved rule only against its embedded examples. Records and configuration remain unchanged.',
  scope: 'read',
  write: false,
  input: z
    .strictObject({
      key: key.optional(),
      version: version.optional(),
      document: jsonObjectSchema.optional(),
    })
    .refine((v) =>
      v.key !== undefined
        ? v.document === undefined
        : v.version === undefined && v.document !== undefined
    ),
  output: proof,
  async handler(ctx, input) {
    return prove(
      ctx,
      input.key === undefined
        ? input.document
        : (await getDocument(ctx, input.key, input.version)).document
    );
  },
});
export const detectionsSave = defineCapability({
  name: 'detections.save',
  title: 'Save a versioned application rule',
  description:
    'Stores a custom rule after both positive and negative examples pass. Saving changed content turns it off for review. Supply the current version when editing an existing key.',
  scope: 'admin',
  write: true,
  input: doc.extend({ expected_version: version.optional() }),
  output: z.object({
    key,
    version,
    created: z.boolean(),
    changed: z.boolean(),
    enabled: z.boolean(),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const checked = await check(ctx, input.document);
    if (!checked.ok || !(await prove(ctx, input.document)).passed)
      throw new PanoptesError('invalid_input', 'Check the draft and both example outcomes.');
    const { rule } = checked;
    const body = db.json(rule.document);
    await db`select pg_advisory_xact_lock(hashtextextended('application-rule-catalog',0))`;
    const [prior] = await db<
      { builtin: boolean; version: number; enabled: boolean; same: boolean }[]
    >`
    select d.builtin,d.version,d.enabled,v.document=${body}::jsonb as same from detections d
     join detection_versions v on v.detection_id=d.id and v.version=d.version where d.key=${rule.key} for update of d`;
    if (prior?.builtin) throw new PanoptesError('conflict', 'Choose a new key for a custom rule.');
    if (prior?.same)
      return {
        key: rule.key,
        version: prior.version,
        enabled: prior.enabled,
        created: false,
        changed: false,
      };
    if (prior?.version !== input.expected_version)
      throw new PanoptesError('conflict', 'This rule has changed. Reload before editing.');
    const next = (prior?.version ?? 0) + 1;
    const [saved] = await db<{ id: string }[]>`
   insert into detections(key,title,description,severity,definition,kind,builtin,version,created_by,updated_at)
    values(${rule.key},${rule.title},${rule.description},${rule.severity},${db.json(definitionOf(rule))},'rule',false,${next},${actor.kind},${ctx.now()})
   on conflict(key) do update set title=excluded.title,description=excluded.description,severity=excluded.severity,
     definition=excluded.definition,version=excluded.version,enabled=false,enabled_at=null,last_replay_at=null,
     last_replay_passed=null,last_proved_at=null,updated_at=excluded.updated_at where not detections.builtin returning id`;
    if (!saved) throw new PanoptesError('conflict', 'Rule name unavailable.');
    await db`insert into detection_versions(detection_id,version,document,created_by_kind,created_by_id,created_at)
   values(${saved.id},${next},${body},${actor.kind},${actor.kind === 'system' ? null : actor.id},${ctx.now()})`;
    return { key: rule.key, version: next, created: !prior, changed: true, enabled: false };
  },
});
async function replayRule(ctx: HandlerCtx, name: string, expected?: number) {
  const { db } = ctx;
  await db`select id from detections where key=${name} for update`;
  const row = await getDocument(ctx, name);
  if (expected !== undefined && row.version !== expected)
    throw new PanoptesError('conflict', 'Reload the current version.');
  const { passed, results } = await prove(ctx, row.document);
  const now = ctx.now();
  await db`update detections set last_replay_at=${now},last_replay_passed=${passed},
   last_proved_at=case when ${passed} then ${now}::timestamptz else null end where id=${row.id}`;
  const replays = results.map((t, index) => ({
    replay: t.expect === 'fire' ? ('fires' as const) : ('benign' as const),
    scenario: 'Example ' + (index + 1),
    passed: t.passed,
    alerts: t.alerts,
    unexpected: t.passed ? 0 : 1,
  }));
  return { key: name, passed, replays };
}
export const detectionsReplay = defineCapability({
  name: 'detections.replay',
  title: 'Record example outcomes',
  description:
    'Checks the current saved examples and records their result without reading live applications.',
  scope: 'run',
  write: true,
  input: z.strictObject({ key }),
  output: z.object({ key, passed: z.boolean(), replays: z.array(replay) }),
  handler: (ctx, input) => replayRule(ctx, input.key),
});
export const detectionsSetEnabled = defineCapability({
  name: 'detections.set_enabled',
  title: 'Change rule activation',
  description:
    'Enable after the current examples pass or pause new alerts. Activation starts with future activity only.',
  scope: 'admin',
  write: true,
  input: z.strictObject({ key, enabled: z.boolean(), expected_version: version.optional() }),
  output: z.object({ key, enabled: z.boolean(), replays: z.array(replay) }),
  async handler(ctx, input) {
    const { db } = ctx;
    await ensureDetectionRows(db);
    if (!input.enabled) {
      const rows = await db`update detections set enabled=false,updated_at=${ctx.now()}
    where key=${input.key} and (${input.expected_version ?? null}::int is null or version=${input.expected_version ?? null}) returning id`;
      if (!rows.length) throw new PanoptesError('conflict', 'Reload the current rule.');
      return { key: input.key, enabled: false, replays: [] };
    }
    const result = await replayRule(ctx, input.key, input.expected_version);
    if (!result.passed)
      throw new PanoptesError('conflict', 'Examples must pass before activation.');
    await db`select pg_advisory_xact_lock(hashtextextended(${EVENTS_INGEST_LOCK},0))`;
    const last = await highWaterMark(db);
    const now = ctx.now();
    await db`update detections set cursor_event_id=case when enabled then cursor_event_id else ${last}::bigint end,
    enabled_at=case when enabled then enabled_at else ${now} end,enabled=true,updated_at=${now} where key=${input.key}`;
    return { key: input.key, enabled: true, replays: result.replays };
  },
});
export const detectionsRun = defineCapability({
  name: 'detections.run',
  title: 'Recheck a stored time range',
  description:
    'Queues evaluation of records in the supplied time range, up to 92 days. Matches can open cases even if the automatic rule is paused. Use a historical review for a read-only result.',
  scope: 'run',
  write: true,
  input: z
    .strictObject({ key, since: isoTimeSchema, until: isoTimeSchema })
    .refine((v) => v.until > v.since && v.until.getTime() - v.since.getTime() <= 92 * 86400000),
  output: z.object({ job_id: z.guid(), state: z.enum(JOB_STATES), deduplicated: z.boolean() }),
  async handler(ctx, input) {
    await getDocument(ctx, input.key);
    const payload = {
      detection: input.key,
      since: input.since.toISOString(),
      until: input.until.toISOString(),
    };
    const job = await enqueueJob(
      { db: ctx.db, actor: ctx.actor, now: ctx.now() },
      {
        kind: DETECTIONS_RERUN,
        payload,
        lease_seconds: DETECTION_LEASE_SECONDS,
        dedupe_key: [DETECTIONS_RERUN, payload.detection, payload.since, payload.until].join(':'),
      }
    );
    return { job_id: job.id, state: job.state, deduplicated: job.deduplicated };
  },
});
export const detectionsCapabilities = [
  detectionsList,
  detectionsGet,
  detectionsValidate,
  detectionsTest,
  detectionsSave,
  detectionsReplay,
  detectionsSetEnabled,
  detectionsRun,
] as const;
