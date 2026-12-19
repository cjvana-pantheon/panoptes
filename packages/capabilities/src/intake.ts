import { z } from 'zod';
import {
  type AssetKind,
  PanoptesError,
  INTAKE_FORMATS,
  SCANNER_CHANNEL_KEPT,
  intakeRecords,
  isScannerChannel,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { fileFinding } from './findings.js';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  encodeCursor,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
  type Actor,
} from './define.js';
import {
  inspectDocument,
  reportInput,
  reportKey,
  type ReportInput,
  type ReportItem,
} from './intake-document.js';

const reports = intakeRecords.intake_reports;
const entries = intakeRecords.intake_entries;
const checksum = z.string().regex(/^[a-f0-9]{64}$/);
const totals = z.object({
  format: z.enum(INTAKE_FORMATS),
  channel: untrustedTextSchema,
  count: z.int().nonnegative(),
  skipped: z.int().nonnegative(),
  duplicates: z.int().nonnegative(),
  digest: checksum,
});
const previewRow = entries.schema.pick({ name: true, path: true, severity: true, line: true });

/**
 * Only the system may file under the scanner's channel. The input rule already refuses a caller
 * that types the name. This check reads the channel the receipt would carry, so it also covers
 * the default taken from the file's own tool name, and a caller that reaches the save another way.
 * Both kinds of channel have passed the report label rule, which trims and admits ASCII only.
 */
function refuseScannerChannel(actor: Actor, channel: string): void {
  if (actor.kind !== 'system' && isScannerChannel(channel))
    throw new PanoptesError('invalid_input', SCANNER_CHANNEL_KEPT);
}

export const intakePreview = defineCapability({
  name: 'intake.preview',
  title: 'Preview report',
  description:
    'Preview a SARIF, OpenGrep JSON, CycloneDX or Issues v1 file. Check the counts and sample before using the digest to save the report. Previewing a file creates no findings or receipts.',
  scope: 'run',
  write: false,
  input: reportInput,
  output: totals.extend({ sample: z.array(previewRow).max(8) }),
  handler({ actor }, input) {
    const { summary, items } = inspectDocument(input);
    refuseScannerChannel(actor, summary.channel.text);
    return Promise.resolve({
      ...summary,
      sample: items.slice(0, 8).map((row) => previewRow.parse(row)),
    });
  },
});

type Plan = ReturnType<typeof inspectDocument>;
type Asset = { id: string; key: string };

export async function repositoryAsset(db: TransactionSql, name: string, at: Date): Promise<Asset> {
  const key = 'repo:' + name;
  const [repo] = await db<Asset[]>`
    insert into assets(kind,key,name,first_seen_at,last_seen_at)
    values ('repo',${key},${name},${at},${at})
    on conflict(key) do update set last_seen_at=greatest(assets.last_seen_at,excluded.last_seen_at)
    where assets.retired_at is null and assets.kind='repo' and assets.parent_id is null returning id,key`;
  if (!repo)
    throw new PanoptesError('conflict', 'The repository is retired or its key is already in use.');
  return repo;
}

/**
 * Ensures a child asset exists under `parent` (a repository asset). Attaches an existing unparented
 * asset of the same kind (e.g. imported from an earlier database) to `parent`, while refusing
 * retired assets or keys owned by another kind or parent.
 */
export async function childAsset(
  db: TransactionSql,
  parent: Asset,
  input: { kind: AssetKind; key: string; name: string },
  at: Date
): Promise<Asset> {
  const [child] = await db<Asset[]>`
    insert into assets(kind,key,name,parent_id,first_seen_at,last_seen_at)
    values (${input.kind},${input.key},${input.name},${parent.id},${at},${at})
    on conflict(key) do update set
      name=excluded.name,
      parent_id=coalesce(assets.parent_id,excluded.parent_id),
      last_seen_at=greatest(assets.last_seen_at,excluded.last_seen_at)
    where assets.retired_at is null and assets.kind=excluded.kind
      and (assets.parent_id is null or assets.parent_id=excluded.parent_id)
    returning id,key`;
  if (!child)
    throw new PanoptesError(
      'conflict',
      'The asset is retired or its key is already in use with another kind or parent.'
    );
  return child;
}

async function saveParts(
  db: TransactionSql,
  items: ReportItem[],
  parent: Asset,
  workspace: string,
  at: Date
) {
  const assets = items.map((row) => ({
    parent_id: parent.id,
    key: 'component:' + reportKey([parent.key, workspace, row.key]),
    kind: row.kind,
    name: row.name.text,
    first_seen_at: at,
    last_seen_at: at,
  }));
  const saved = await db<Asset[]>`
    insert into assets ${db(assets)}
    on conflict(key) do update set last_seen_at=greatest(assets.last_seen_at,excluded.last_seen_at)
    where assets.kind=excluded.kind and assets.parent_id=excluded.parent_id and assets.retired_at is null
    returning key,id`;
  const ids = new Map(saved.map((item) => [item.key, item.id]));
  return assets.map((asset) => {
    const id = ids.get(asset.key);
    if (!id)
      throw new PanoptesError(
        'conflict',
        'A component is retired or belongs to another repository.'
      );
    return id;
  });
}

async function saveSnapshot(
  db: TransactionSql,
  input: ReportInput,
  plan: Plan,
  id: string,
  at: Date
) {
  if (plan.items.length === 0) return;
  const { repository, workspace, branch, commit_sha } = input;
  const parent = await repositoryAsset(db, repository, at);
  const components =
    plan.summary.format === 'cyclonedx'
      ? await saveParts(db, plan.items, parent, workspace, at)
      : [];
  const snapshots = [];
  for (const [index, row] of plan.items.entries()) {
    let findingId: string | null = null;
    if (row.kind === 'issue') {
      const result = await fileFinding(db, at, {
        source: 'scanner',
        rule_id: row.rule,
        asset_key: parent.key,
        anchor: reportKey([workspace, row.key]),
        title: row.name.text,
        severity: row.severity,
        ref: branch,
        location: { path: row.path.text, start_line: row.line, branch, commit: commit_sha },
        evidence: {
          report_id: id,
          format: plan.summary.format,
          repository,
          workspace,
          branch,
          commit_sha,
        },
      });
      findingId = result.filed.id;
    }
    snapshots.push({
      report_id: id,
      ordinal: index + 1,
      asset_id: components[index] ?? parent.id,
      finding_id: findingId,
      name: row.name.text,
      path: row.path?.text ?? null,
      line: row.line,
      severity: row.severity,
    });
  }
  await db`insert into intake_entries ${db(snapshots)}`;
}

/** The digest a caller confirms before saving: the one intake.preview gives for the same input. */
export function reportDigest(input: ReportInput): string {
  return inspectDocument(input).summary.digest;
}

/**
 * Save a reviewed report in the caller's transaction: the receipt, its entries, and the
 * findings or component assets they stand for. intake.apply is this, called for a person or
 * a pipeline. The scanner calls it as the system with the channel `scanner`, so what it
 * reads from a repository goes through the same checks and lands in the same views.
 */
export async function applyReport(
  db: TransactionSql,
  actor: Actor,
  at: Date,
  input: ReportInput & { digest: string }
) {
  const plan = inspectDocument(input);
  const { summary } = plan;
  refuseScannerChannel(actor, summary.channel.text);
  if (summary.digest !== input.digest)
    throw new PanoptesError('conflict', 'Preview the current file and its source again.');

  // Keep concurrent imports into the same series in a single chain. The constraint
  // on previous_id also prevents a database writer from forking a receipt.
  await db`select pg_advisory_xact_lock(hashtextextended(${plan.series}::text,0))`;
  const [saved] = await db<
    { id: string }[]
  >`select id from intake_reports where digest=${summary.digest}`;
  if (saved) return { ...summary, id: saved.id, reused: true };
  const { repository, workspace, branch, commit_sha } = input;
  const { format, channel, digest, count, skipped, duplicates } = summary;
  const [created] = await db<{ id: string }[]>`
      with prior as (
        select id,created_at from intake_reports
        where repository=${repository} and workspace=${workspace} and branch=${branch}
          and format=${format} and channel=${channel.text}
        order by created_at desc,id desc limit 1
      )
      insert into intake_reports
        (repository,workspace,branch,commit_sha,format,channel,digest,count,skipped,duplicates,
          actor_kind,actor_id,previous_id,created_at)
      values (${repository},${workspace},${branch},${commit_sha},${format},${channel.text},
        ${digest},${count},${skipped},${duplicates},${actor.kind},${actor.kind === 'system' ? null : actor.id},
        (select id from prior), greatest(clock_timestamp(),(select created_at+interval '1 microsecond' from prior)))
      returning id`;
  if (!created) throw new PanoptesError('internal', 'The receipt could not be stored.');
  await saveSnapshot(db, input, plan, created.id, at);
  return { ...summary, id: created.id, reused: false };
}

export const intakeApply = defineCapability({
  name: 'intake.apply',
  title: 'Save report',
  description:
    'Save the reviewed projection in a single transaction. Existing receipts are reused on retry. Issues become findings and components become assets. No jobs are scheduled and no missing issue is closed.',
  scope: 'run',
  write: true,
  input: reportInput.extend({ digest: checksum }),
  output: totals.extend({ id: z.guid(), reused: z.boolean() }),
  handler({ db, actor, now }, input) {
    return applyReport(db, actor, now(), input);
  },
});

export const intakeHistory = defineCapability({
  name: 'intake.history',
  title: 'Report history',
  description:
    'Read the newest submitted receipts, optionally filtering by repository, workspace, channel, branch, commit or format.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    query: storedTextSchema(0, 120).optional(),
    repository: reportInput.shape.repository.optional(),
    workspace: reportInput.shape.workspace.optional(),
    format: z.enum(INTAKE_FORMATS).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart, checksum])).optional(),
  }),
  output: pageSchema(reports.schema),
  async handler({ db }, { query, repository, workspace, format, limit, cursor }) {
    const filter = query?.trim() ?? '';
    const key = reportKey([filter, format, repository, workspace]);
    if (cursor && cursor[2] !== key)
      throw new PanoptesError(
        'invalid_input',
        'The history filters changed. Start at the first page.'
      );
    const rows = await db`
      select *,to_char(created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
      from intake_reports where true
      ${repository ? db`and repository=${repository}` : db``}
      ${workspace ? db`and workspace=${workspace}` : db``}
      ${format ? db`and format=${format}` : db``}
      ${filter ? db`and strpos(lower(concat_ws(' ',repository,workspace,branch,channel,commit_sha)),lower(${filter}))>0` : db``}
      ${cursor ? db`and (created_at,id)<(${cursor[0]}::timestamptz,${cursor[1]}::uuid)` : db``}
      order by created_at desc,id desc limit ${limit + 1}`;
    return pageFrom(rows, limit, reports.fromRow, (r) => [
      z.string().parse(r.stamp),
      z.guid().parse(r.id),
      key,
    ]);
  },
});

async function receiptById(db: TransactionSql, id: string) {
  const [row] = await db`select * from intake_reports where id=${id}`;
  if (!row) throw new PanoptesError('not_found', 'No receipt has this ID.');
  return reports.fromRow(row);
}

const detailInput = (mode: 'entries' | 'changes') =>
  z
    .strictObject({
      id: z.guid(),
      limit: pageLimitSchema,
      cursor: cursorSchema(
        z.tuple([cursorUuidPart, z.literal(mode), z.string().regex(/^[1-9][0-9]{0,3}$/)])
      ).optional(),
    })
    .refine((v) => !v.cursor || v.cursor[0] === v.id, 'The cursor belongs to a different receipt.');

export const intakeGet = defineCapability({
  name: 'intake.get',
  title: 'View report receipt',
  description:
    'Read a page of the entries saved at import time, including their linked assets and findings.',
  scope: 'read',
  write: false,
  input: detailInput('entries'),
  output: pageSchema(entries.schema).extend({ report: reports.schema }),
  async handler({ db }, { id, limit, cursor }) {
    const report = await receiptById(db, id);
    const rows = await db`select * from intake_entries where report_id=${id}
      and ordinal>${Number(cursor?.[2] ?? 0)} order by ordinal limit ${limit + 1}`;
    return {
      report,
      ...pageFrom(rows, limit, entries.fromRow, (r) => [
        id,
        'entries',
        String(z.int().parse(r.ordinal)),
      ]),
    };
  },
});

const changeSchema = z.object({
  change: z.enum(['added', 'changed', 'omitted']),
  entry: entries.schema,
  before: entries.schema.nullable(),
});
type Change = z.infer<typeof changeSchema>;
type Entry = z.infer<typeof entries.schema>;
const identity = (e: Entry) => (e.finding_id ? 'issue:' + e.finding_id : 'asset:' + e.asset_id);

export const intakeCompare = defineCapability({
  name: 'intake.compare',
  title: 'Compare report receipts',
  description:
    'Compare this receipt with the preceding upload from the same repository, workspace, branch, channel and format. Omitted entries do not imply resolution.',
  scope: 'read',
  write: false,
  input: detailInput('changes'),
  output: pageSchema(changeSchema).extend({
    previous: reports.schema.nullable(),
    added: z.int(),
    changed: z.int(),
    unchanged: z.int(),
    omitted: z.int(),
  }),
  async handler({ db }, { id, limit, cursor }) {
    const current = await receiptById(db, id);
    const totals = { added: 0, changed: 0, unchanged: 0, omitted: 0 };
    if (!current.previous_id) return { ...totals, previous: null, items: [], next_cursor: null };
    const previous = await receiptById(db, current.previous_id);
    // Only two immutable snapshots, bounded to 500 issues or 4,000 parts each.
    // Never consult current triage state when reading historical changes.
    const rows =
      await db`select * from intake_entries where report_id in (${id},${previous.id}) order by ordinal`;
    const prior = new Map<string, Entry>();
    const active: Entry[] = [];
    for (const row of rows) {
      const entry = entries.fromRow(row);
      if (entry.report_id === previous.id) prior.set(identity(entry), entry);
      else active.push(entry);
    }
    const changes: Change[] = [];
    for (const entry of active) {
      const key = identity(entry);
      const before = prior.get(key);
      prior.delete(key);
      if (!before) {
        totals.added++;
        changes.push({ change: 'added', entry, before: null });
      } else if (
        entry.line !== before.line ||
        entry.severity !== before.severity ||
        entry.path?.text !== before.path?.text ||
        entry.name.text !== before.name.text
      ) {
        totals.changed++;
        changes.push({ change: 'changed', entry, before });
      } else totals.unchanged++;
    }
    for (const entry of prior.values()) {
      totals.omitted++;
      changes.push({ change: 'omitted', entry, before: null });
    }
    const start = Number(cursor?.[2] ?? 0);
    const items = changes.slice(start, start + limit);
    const end = start + items.length;
    return {
      ...totals,
      previous,
      items,
      next_cursor: end < changes.length ? encodeCursor([id, 'changes', String(end)]) : null,
    };
  },
});

export const intakeCapabilities = [
  intakePreview,
  intakeApply,
  intakeHistory,
  intakeGet,
  intakeCompare,
] as const;
