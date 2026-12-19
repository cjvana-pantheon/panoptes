// Drift: where the live monitored database and the migrations of the branch its source is tied to
// disagree, filed as posture findings on the source with rule ids `drift:<kind>`.
//
// The model side is the stored graph of that branch: the tables, views and functions a migration
// created (nodes with a path), each table's row-level security, client privileges and policies, and
// each function's owner rights and EXECUTE for the client roles and PUBLIC. The live side is the
// source's last catalog snapshot. Only the schemas the migrations create objects in are compared,
// so Supabase's own schemas (auth, storage, ...) are not drift.
//
// One finding per kind per source, with the count and up to 20 names; except drift that widens
// access on the live side, which is one finding per object, its severity by the object's value as a
// target: row-level security off live where the migrations turn it on, an always-true permissive
// policy live (with no restrictive one that narrows it) where the migrations' policy is not, and
// EXECUTE for anon or PUBLIC on an owner-rights function live where the migrations grant neither.

import { fileFinding, repositoryAsset } from '@panoptes/capabilities';
import {
  type CatalogSnapshot,
  type LivePolicy,
  type Severity,
  isRepoName,
  narrowing,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { closeFinding, cutText } from '../close.js';

export const GRAPH_DRIFT_KINDS = [
  'not_in_code',
  'not_live',
  'rls_differs',
  'policy_differs',
  'grant_differs',
  'definer_differs',
  'rls_off_live',
  'policy_open_live',
  'execute_open_live',
] as const;

export const LIVE_POSTURE_DRIFT_KINDS = [
  'rls_disabled_live',
  'definer_unpinned_live',
  'cron_changed',
] as const;

export const DRIFT_KINDS = [...GRAPH_DRIFT_KINDS, ...LIVE_POSTURE_DRIFT_KINDS] as const;
export type DriftKind = (typeof DRIFT_KINDS)[number];

/** Kinds filed one finding per object: the live side gives more access than the migrations. */
export const WIDENING: ReadonlySet<DriftKind> = new Set([
  'rls_off_live',
  'policy_open_live',
  'execute_open_live',
]);

/** Names kept in one aggregate finding. */
export const DRIFT_NAMES_MAX = 20;

/** One graph node as the drift check reads it. */
export interface DriftNode {
  natural: string;
  kind: string;
  attrs: Record<string, unknown>;
}

/** One difference: its kind, the object's name, what differs, and its value as a target. */
export interface DriftItem {
  kind: DriftKind;
  name: string;
  detail: string;
  value: number | null;
}

const CLIENT_ROLES = ['anon', 'authenticated'] as const;
const COMMANDS: Readonly<Record<string, LivePolicy['command']>> = {
  '*': 'all',
  r: 'select',
  a: 'insert',
  w: 'update',
  d: 'delete',
};
/** Functions extensions bring (CREATE EXTENSION), which no migration declares one by one. */
const EXTENSION_LANGUAGES = new Set(['c', 'internal']);

interface ModelPolicy {
  name: string;
  permissive: boolean;
  roles: string[];
  command: string;
  using_true: boolean;
  check_true: boolean;
}

const nameOf = (natural: string): string => natural.slice(natural.indexOf(':') + 1);
const schemaOf = (name: string): string => name.slice(0, name.indexOf('.'));
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function valueOf(attrs: Record<string, unknown>): number | null {
  const target = attrs.target;
  return isRecord(target) && typeof target.value === 'number' ? target.value : null;
}

function modelPolicies(attrs: Record<string, unknown>): ModelPolicy[] | undefined {
  if (!Array.isArray(attrs.policies)) return undefined;
  return attrs.policies.filter(
    (p): p is ModelPolicy =>
      isRecord(p) &&
      typeof p.name === 'string' &&
      typeof p.permissive === 'boolean' &&
      Array.isArray(p.roles) &&
      typeof p.command === 'string'
  );
}

const sortedRoles = (roles: readonly string[]): string => [...roles].sort().join(',');

/** Whether a policy is always true for the command it covers. */
const alwaysTrue = (command: string, usingTrue: boolean, checkTrue: boolean): boolean =>
  command === 'insert' ? checkTrue : usingTrue;

/** The differences between the stored graph of a branch and a live catalog snapshot. */
export function computeDrift(nodes: readonly DriftNode[], snapshot: CatalogSnapshot): DriftItem[] {
  const items: DriftItem[] = [];
  const add = (
    kind: DriftKind,
    name: string,
    detail: string,
    value: number | null = null
  ): void => {
    items.push({ kind, name, detail, value });
  };
  const tables = new Map<string, DriftNode>();
  const views = new Map<string, DriftNode>();
  const functions = new Map<string, DriftNode>();
  for (const node of nodes) {
    // Only what a migration created: a node with the file it was read from.
    if (typeof node.attrs.path !== 'string') continue;
    const name = nameOf(node.natural);
    if (node.kind === 'table') tables.set(name, node);
    else if (node.kind === 'view') views.set(name, node);
    else if (node.kind === 'db_function') functions.set(name, node);
  }
  const liveSchemas = new Set(snapshot.schemas.map((s) => s.name));
  const compared = new Set(
    [...tables.keys(), ...views.keys(), ...functions.keys()]
      .map(schemaOf)
      .filter((schema) => liveSchemas.has(schema))
  );
  const liveRelations = new Map(
    snapshot.relations
      .filter((r) => compared.has(r.schema) && ['r', 'p', 'v', 'm'].includes(r.kind))
      .map((r) => [`${r.schema}.${r.name}`, r])
  );
  const liveFunctions = new Map<string, CatalogSnapshot['functions']>();
  for (const fn of snapshot.functions) {
    if (!compared.has(fn.schema)) continue;
    const key = `${fn.schema}.${fn.name}`;
    liveFunctions.set(key, [...(liveFunctions.get(key) ?? []), fn]);
  }
  const livePolicies = new Map<string, LivePolicy[]>();
  for (const p of snapshot.policies) {
    const key = `${p.schema}.${p.table}`;
    livePolicies.set(key, [
      ...(livePolicies.get(key) ?? []),
      {
        name: p.name,
        permissive: p.permissive,
        roles: p.roles,
        command: COMMANDS[p.cmd] ?? 'all',
        usingTrue: p.using_true === true,
        checkTrue: p.has_check ? p.check_true === true : p.using_true === true,
      },
    ]);
  }

  // In the migrations and not live; live and not in the migrations.
  for (const [name, node] of [...tables, ...views, ...functions]) {
    if (!compared.has(schemaOf(name))) continue;
    const live = node.kind === 'db_function' ? liveFunctions.has(name) : liveRelations.has(name);
    if (!live) add('not_live', name, `${name} is created by the migrations and is not live.`);
  }
  for (const [name, relation] of liveRelations) {
    if (!tables.has(name) && !views.has(name))
      add(
        'not_in_code',
        name,
        `${name} (relation kind ${relation.kind}) is live and no migration creates it.`
      );
  }
  for (const [name, overloads] of liveFunctions) {
    if (functions.has(name)) continue;
    if (overloads.every((fn) => EXTENSION_LANGUAGES.has(fn.language))) continue;
    add('not_in_code', name, `${name} is live and no migration creates it.`);
  }

  // Both sides: row-level security, privileges and policies of a table; privileges of a view.
  for (const [name, node] of [...tables, ...views]) {
    const live = liveRelations.get(name);
    if (live === undefined) continue;
    const value = valueOf(node.attrs);
    if (
      node.kind === 'table' &&
      typeof node.attrs.rls === 'boolean' &&
      node.attrs.rls !== live.rls
    ) {
      if (live.rls)
        add(
          'rls_differs',
          name,
          `${name}: row-level security is off in the migrations and on live.`
        );
      else
        add(
          'rls_off_live',
          name,
          `${name}: row-level security is on in the migrations and off live.`,
          value
        );
    }
    const grants = node.attrs.grants;
    if (isRecord(grants)) {
      for (const role of CLIENT_ROLES) {
        const model = grants[role];
        if (!isRecord(model)) continue;
        for (const [flag, liveFlags] of [
          ['select', live.select],
          ['write', live.write],
        ] as const) {
          const liveHolds = liveFlags?.[role] === true;
          if (model[flag] === liveHolds) continue;
          add(
            'grant_differs',
            name,
            `${name}: ${role} ${liveHolds ? 'may' : 'may not'} ${flag} live, and the migrations say it ${liveHolds ? 'may not' : 'may'}.`
          );
        }
      }
    }
    const policies = node.kind === 'table' ? modelPolicies(node.attrs) : undefined;
    if (policies === undefined) continue;
    const onLive = livePolicies.get(name) ?? [];
    const modelByName = new Map(policies.map((p) => [p.name, p]));
    const liveByName = new Map(onLive.map((p) => [p.name, p]));
    for (const p of policies) {
      const other = liveByName.get(p.name);
      if (other === undefined) {
        add('policy_differs', name, `${name}: policy ${p.name} is in the migrations and not live.`);
        continue;
      }
      const differs: string[] = [];
      if (other.permissive !== p.permissive) differs.push('kind');
      if (sortedRoles(other.roles) !== sortedRoles(p.roles)) differs.push('roles');
      if (other.command !== p.command) differs.push('command');
      if (
        alwaysTrue(other.command, other.usingTrue, other.checkTrue) !==
        alwaysTrue(p.command, p.using_true, p.check_true)
      )
        differs.push('always true');
      if (differs.length > 0)
        add(
          'policy_differs',
          name,
          `${name}: policy ${p.name} differs live (${differs.join(', ')}).`
        );
    }
    for (const p of onLive) {
      if (!modelByName.has(p.name) && policies.length < 40)
        add('policy_differs', name, `${name}: policy ${p.name} is live and not in the migrations.`);
      // An always-true permissive policy live, where the migrations' is not, with row-level
      // security on and no restrictive policy that narrows it for any of its roles.
      if (!p.permissive || !live.rls) continue;
      if (!alwaysTrue(p.command, p.usingTrue, p.checkTrue)) continue;
      const model = modelByName.get(p.name);
      if (
        model !== undefined &&
        model.permissive &&
        alwaysTrue(model.command, model.using_true, model.check_true)
      )
        continue;
      const roles = p.roles.includes('public')
        ? [...CLIENT_ROLES]
        : p.roles.filter((r) => (CLIENT_ROLES as readonly string[]).includes(r));
      const commands =
        p.command === 'all' ? (['select', 'insert', 'update', 'delete'] as const) : [p.command];
      const open = roles.some((role) => narrowing(onLive, role, [...commands]) === undefined);
      if (!open) continue;
      add(
        'policy_open_live',
        `${name}.${p.name}`,
        `${name}: policy ${p.name} is always true live for ${roles.join(' and ')}, and the migrations do not make it so.`,
        value
      );
    }
  }

  // Both sides: owner rights, and EXECUTE for anon or PUBLIC on an owner-rights function.
  for (const [name, node] of functions) {
    const overloads = liveFunctions.get(name);
    if (overloads === undefined) continue;
    const liveDefiner = overloads.some((fn) => fn.definer);
    if (typeof node.attrs.definer === 'boolean' && node.attrs.definer !== liveDefiner)
      add(
        'definer_differs',
        name,
        `${name} runs with ${liveDefiner ? "its owner's" : "its caller's"} rights live and ${liveDefiner ? "its caller's" : "its owner's"} in the migrations.`
      );
    const execute = node.attrs.execute;
    if (!isRecord(execute)) continue;
    const opened = overloads.some(
      (fn) => fn.definer && !fn.returns_trigger && (fn.execute?.anon === true || fn.public_execute)
    );
    if (opened && execute.anon !== true && execute.public !== true)
      add(
        'execute_open_live',
        name,
        `${name} runs with its owner's rights and anon or PUBLIC may execute it live; the migrations grant neither.`,
        valueOf(node.attrs)
      );
  }
  return items;
}

/** A widening finding's severity, by the value of the object as a target. */
export function widenedSeverity(value: number | null): Severity {
  if (value === null || value < 5) return 'low';
  return value >= 8 ? 'high' : 'medium';
}

const TITLES: Readonly<Record<DriftKind, (count: number, name: string) => string>> = {
  not_in_code: (n) => `${n} objects are live in the database and no migration creates them`,
  not_live: (n) => `${n} objects the migrations create are not live in the database`,
  rls_differs: (n) => `Row-level security is on live and off in the migrations for ${n} tables`,
  policy_differs: (n) =>
    `${n} row-level security policy differences between the migrations and the live database`,
  grant_differs: (n) =>
    `${n} client privilege differences between the migrations and the live database`,
  definer_differs: (n) => `${n} functions run with different rights live than in the migrations`,
  rls_off_live: (_n, name) =>
    `Row-level security is off live on ${name}, which the migrations turn on`,
  policy_open_live: (_n, name) => `Policy ${name} is always true live and not in the migrations`,
  execute_open_live: (_n, name) =>
    `Anyone may execute ${name} live, an owner-rights function the migrations keep closed`,
  rls_disabled_live: (_n, name) => `Row-level security is disabled live on ${name}`,
  definer_unpinned_live: (_n, name) =>
    `Owner-rights function ${name} lacks a pinned search_path live`,
  cron_changed: (_n, name) => `Scheduled cron job ${name} changed live`,
};

const REMEDIATION =
  'Find which side is right. If the live database is, write the migration that records it; if the ' +
  'migrations are, apply them (or undo the change made by hand) on the live database. Each ' +
  'difference is listed with the object it concerns.';

const LIVE_POSTURE_REMEDIATION: Readonly<
  Record<(typeof LIVE_POSTURE_DRIFT_KINDS)[number], string>
> = {
  rls_disabled_live:
    'Enable row-level security on the public table via a forward migration and verify client role policies.',
  definer_unpinned_live:
    "Pin search_path (for example SET search_path = '') on the SECURITY DEFINER function via a forward migration.",
  cron_changed:
    'Verify the pg_cron job change against approved migrations and release logs, and revert or remove unapproved jobs.',
};

type LiveCronJob = NonNullable<CatalogSnapshot['cron_jobs']>[number];

interface NormalizedCronJob {
  jobid: string;
  jobname: string | null;
  schedule: string | null;
  active: boolean | null;
  nodename: string | null;
  database: string | null;
  username: string | null;
}

function cutNullable(value: string | null | undefined, max: number): string | null {
  return typeof value === 'string' ? cutText(value, max) : null;
}

function normalizeCronJob(job: LiveCronJob): NormalizedCronJob {
  return {
    jobid: cutText(String(job.jobid), 64),
    jobname: cutNullable(job.jobname, 200),
    schedule: cutNullable(job.schedule, 200),
    active: typeof job.active === 'boolean' ? job.active : null,
    nodename: cutNullable(job.nodename, 200),
    database: cutNullable(job.database, 200),
    username: cutNullable(job.username, 200),
  };
}

function parseBaselineCronJob(raw: unknown): NormalizedCronJob | null {
  if (!isRecord(raw) || typeof raw.jobid !== 'string') return null;
  return {
    jobid: cutText(raw.jobid, 64),
    jobname: cutNullable(typeof raw.jobname === 'string' ? raw.jobname : null, 200),
    schedule: cutNullable(typeof raw.schedule === 'string' ? raw.schedule : null, 200),
    active: typeof raw.active === 'boolean' ? raw.active : null,
    nodename: cutNullable(typeof raw.nodename === 'string' ? raw.nodename : null, 200),
    database: cutNullable(typeof raw.database === 'string' ? raw.database : null, 200),
    username: cutNullable(typeof raw.username === 'string' ? raw.username : null, 200),
  };
}

function cronJobLabel(job: NormalizedCronJob): string {
  const trimmed = job.jobname?.trim() ?? '';
  return trimmed.length > 0 ? trimmed : job.jobid;
}

function sameCronJob(a: NormalizedCronJob | null, b: NormalizedCronJob | null): boolean {
  if (a === null || b === null) return a === b;
  return (
    a.jobid === b.jobid &&
    a.jobname === b.jobname &&
    a.schedule === b.schedule &&
    a.active === b.active &&
    a.nodename === b.nodename &&
    a.database === b.database &&
    a.username === b.username
  );
}

/** Completeness flags for the 3 live security_monitor posture views. */
export interface LivePostureCompleteness {
  rls: boolean;
  definer: boolean;
  cron: boolean;
}

/** The asset the drift of one source is filed on. */
export const driftAssetKey = (source: string): string => `monitor:${source}`;

export interface FiledDrift {
  kinds: Partial<Record<DriftKind, number>>;
  findings_filed: number;
  findings_closed: number;
}

/** Optional reader for graph nodes (used in tests or custom wiring). */
export type DriftNodeReader = (
  tx: TransactionSql,
  repo: string,
  branch: string
) => Promise<DriftNode[]>;

/**
 * Files the drift between the stored graph of `repo` and `branch` and `snapshot` on the source's
 * asset, and closes the drift findings this run no longer finds. In the caller's transaction.
 * When `graph_nodes` is not installed yet (and no `readNodes` hook is provided), returns empty
 * counts without closing existing drift findings.
 */
export async function fileDrift(
  tx: TransactionSql,
  at: Date,
  input: {
    source: string;
    repo: string | null;
    branch: string | null;
    snapshot: CatalogSnapshot;
    previousSnapshot?: CatalogSnapshot;
    liveComplete?: LivePostureCompleteness;
    readNodes?: DriftNodeReader;
  }
): Promise<FiledDrift> {
  let nodes: DriftNode[] = [];
  if (input.readNodes !== undefined) {
    nodes = await input.readNodes(tx, input.repo ?? '', input.branch ?? '');
  } else if (input.repo !== null && input.branch !== null) {
    const [hasGraph] = await tx<{ exists: boolean }[]>`
      select to_regclass('public.graph_nodes') is not null as exists`;
    if (hasGraph?.exists === true) {
      const repo = input.repo;
      const rows = await tx<
        { natural_key: string; kind: string; attrs: Record<string, unknown> }[]
      >`
        select natural_key, kind, attrs from graph_nodes
        where repo = ${repo} and branch = ${input.branch} and gone_at is null
          and kind in ('table', 'view', 'db_function')`;
      nodes = rows.map((row) => ({
        natural: row.natural_key.slice(repo.length + 1),
        kind: row.kind,
        attrs: row.attrs,
      }));
    }
  }
  const graphChecked = nodes.length > 0;
  const liveComplete: LivePostureCompleteness = input.liveComplete ?? {
    rls: input.snapshot.rls_disabled_tables !== undefined,
    definer: input.snapshot.unpinned_definers !== undefined,
    cron: input.snapshot.cron_jobs !== undefined,
  };
  const hasAnyLiveView =
    input.snapshot.rls_disabled_tables !== undefined ||
    input.snapshot.unpinned_definers !== undefined ||
    input.snapshot.cron_jobs !== undefined;
  if (!graphChecked && !hasAnyLiveView) {
    return { kinds: {}, findings_filed: 0, findings_closed: 0 };
  }

  const items = graphChecked ? computeDrift(nodes, input.snapshot) : [];
  const assetKey = driftAssetKey(input.source);
  const kinds: Partial<Record<DriftKind, number>> = {};
  for (const item of items) kinds[item.kind] = (kinds[item.kind] ?? 0) + 1;

  // Determine live cron changes against open baselines and the prior snapshot.
  const cronChanges: {
    jobid: string;
    label: string;
    change: 'added' | 'removed' | 'modified';
    baseline: NormalizedCronJob | null;
    current: NormalizedCronJob | null;
  }[] = [];
  if (input.snapshot.cron_jobs !== undefined) {
    const currentById = new Map<string, NormalizedCronJob>();
    for (const job of input.snapshot.cron_jobs) {
      const norm = normalizeCronJob(job);
      currentById.set(norm.jobid, norm);
    }
    const openCronRows = await tx<{ evidence: unknown }[]>`
      select f.evidence from findings f join assets a on a.id = f.asset_id
      where a.key = ${assetKey} and f.source = 'posture' and f.rule_id = 'drift:cron_changed'
        and f.status in ('open', 'awaiting_promotion')`;
    const openBaselineById = new Map<string, NormalizedCronJob | null>();
    for (const row of openCronRows) {
      if (!isRecord(row.evidence) || typeof row.evidence.jobid !== 'string') continue;
      const baseline =
        row.evidence.baseline === null ? null : parseBaselineCronJob(row.evidence.baseline);
      openBaselineById.set(row.evidence.jobid, baseline);
    }
    const prevById = new Map<string, NormalizedCronJob>();
    const hasPrevCron = input.previousSnapshot?.cron_jobs !== undefined;
    if (hasPrevCron) {
      for (const job of input.previousSnapshot?.cron_jobs ?? []) {
        const norm = normalizeCronJob(job);
        prevById.set(norm.jobid, norm);
      }
    }
    const jobIds = new Set([...currentById.keys(), ...prevById.keys(), ...openBaselineById.keys()]);
    for (const jobid of jobIds) {
      const current = currentById.get(jobid) ?? null;
      let baseline: NormalizedCronJob | null;
      if (openBaselineById.has(jobid)) {
        baseline = openBaselineById.get(jobid) ?? null;
      } else if (hasPrevCron) {
        baseline = prevById.get(jobid) ?? null;
      } else {
        continue;
      }
      if (sameCronJob(baseline, current)) continue;
      const change =
        baseline === null ? 'added' : current === null ? 'removed' : ('modified' as const);
      // Do not file false `'removed'` findings for rows truncated past LIVE_POSTURE_MAX.
      if (change === 'removed' && !liveComplete.cron) continue;
      const ref = current ?? baseline;
      const label = ref === null ? jobid : cronJobLabel(ref);
      cronChanges.push({ jobid, label, change, baseline, current });
    }
  }

  const rlsDisabled = input.snapshot.rls_disabled_tables ?? [];
  const unpinnedDefiners = input.snapshot.unpinned_definers ?? [];
  const hasFindingsToFile =
    items.length > 0 ||
    rlsDisabled.length > 0 ||
    unpinnedDefiners.length > 0 ||
    cronChanges.length > 0;
  if (graphChecked || hasFindingsToFile) {
    const parentId =
      input.repo !== null && isRepoName(input.repo)
        ? (await repositoryAsset(tx, input.repo, at)).id
        : null;
    await tx`
      insert into assets as a (kind, key, name, parent_id, first_seen_at, last_seen_at)
      values ('database_object', ${assetKey}, ${cutText(input.source, 200)}, ${parentId}, ${at}, ${at})
      on conflict (key) do update set
        parent_id = coalesce(excluded.parent_id, a.parent_id),
        last_seen_at = excluded.last_seen_at,
        retired_at = null`;
  }

  const filed = new Set<string>();
  const context = { repo: input.repo, branch: input.branch, taken_at: input.snapshot.taken_at };
  const file = async (
    kind: DriftKind,
    severity: Severity,
    title: string,
    evidence: Record<string, unknown>,
    anchor?: string,
    description?: string,
    remediation?: string
  ): Promise<void> => {
    const result = await fileFinding(
      tx,
      at,
      {
        source: 'posture',
        rule_id: `drift:${kind}`,
        asset_key: assetKey,
        title: cutText(title, 500),
        severity,
        ...(anchor === undefined ? {} : { anchor: cutText(anchor, 2_000) }),
        location: { source: cutText(input.source, 200) },
        evidence: { kind, ...context, ...evidence },
        description:
          description ??
          'The live monitored database and the migrations of the branch its source is tied to ' +
            'disagree. Names are read from the database.',
        remediation: remediation ?? REMEDIATION,
      },
      true
    );
    filed.add(result.filed.fingerprint);
  };
  for (const kind of GRAPH_DRIFT_KINDS) {
    const ofKind = items.filter((item) => item.kind === kind);
    if (ofKind.length === 0) continue;
    if (WIDENING.has(kind)) {
      for (const item of ofKind) {
        await file(
          kind,
          widenedSeverity(item.value),
          TITLES[kind](1, item.name),
          {
            name: cutText(item.name, 500),
            detail: cutText(item.detail, 1_000),
            target_value: item.value,
          },
          item.name
        );
      }
    } else {
      // The count is of differences; the names are the objects they concern, each once.
      const names = [...new Set(ofKind.map((item) => cutText(item.name, 500)))];
      await file(kind, 'low', TITLES[kind](ofKind.length, ''), {
        count: ofKind.length,
        objects: names.length,
        names: names.slice(0, DRIFT_NAMES_MAX),
        details: ofKind.slice(0, DRIFT_NAMES_MAX).map((item) => cutText(item.detail, 1_000)),
      });
    }
  }
  for (const table of rlsDisabled) {
    const name = `${cutText(table.schema, 200)}.${cutText(table.name, 200)}`;
    kinds.rls_disabled_live = (kinds.rls_disabled_live ?? 0) + 1;
    await file(
      'rls_disabled_live',
      'high',
      TITLES.rls_disabled_live(1, name),
      {
        name: cutText(name, 500),
        table_schema: cutText(table.schema, 200),
        table_name: cutText(table.name, 200),
        policy_count: table.policy_count ?? null,
      },
      name,
      'Live security_monitor.catalog_rls_status reported a public table with row-level security disabled.',
      LIVE_POSTURE_REMEDIATION.rls_disabled_live
    );
  }
  for (const fn of unpinnedDefiners) {
    const signature = `${cutText(fn.schema, 200)}.${cutText(fn.name, 200)}(${cutText(fn.args, 500)})`;
    kinds.definer_unpinned_live = (kinds.definer_unpinned_live ?? 0) + 1;
    await file(
      'definer_unpinned_live',
      'high',
      TITLES.definer_unpinned_live(1, signature),
      {
        name: cutText(signature, 500),
        function_schema: cutText(fn.schema, 200),
        function_name: cutText(fn.name, 200),
        identity_args: cutText(fn.args, 500),
        anon_execute: fn.anon_execute ?? null,
        authenticated_execute: fn.authenticated_execute ?? null,
        public_execute: fn.public_execute ?? null,
      },
      signature,
      'Live security_monitor.catalog_definer_functions reported a public SECURITY DEFINER function without a pinned search_path.',
      LIVE_POSTURE_REMEDIATION.definer_unpinned_live
    );
  }
  for (const entry of cronChanges) {
    kinds.cron_changed = (kinds.cron_changed ?? 0) + 1;
    await file(
      'cron_changed',
      'medium',
      TITLES.cron_changed(1, entry.label),
      {
        jobid: cutText(entry.jobid, 64),
        name: cutText(entry.label, 200),
        change: entry.change,
        baseline: entry.baseline,
        current: entry.current,
      },
      `cron:${entry.jobid}`,
      'Live security_monitor.cron_jobs reported a change to a scheduled pg_cron job compared with the previous catalog baseline.',
      LIVE_POSTURE_REMEDIATION.cron_changed
    );
  }

  const closable: string[] = [];
  if (graphChecked) {
    for (const kind of GRAPH_DRIFT_KINDS) closable.push(`drift:${kind}`);
  }
  if (liveComplete.rls) closable.push('drift:rls_disabled_live');
  if (liveComplete.definer) closable.push('drift:definer_unpinned_live');
  if (liveComplete.cron) closable.push('drift:cron_changed');

  let closed = 0;
  if (closable.length > 0) {
    const open = await tx<{ id: string; fingerprint: string }[]>`
      select f.id, f.fingerprint from findings f join assets a on a.id = f.asset_id
      where a.key = ${assetKey} and f.source = 'posture' and f.rule_id = any(${closable}::text[])
        and f.status in ('open', 'awaiting_promotion')`;
    for (const row of open) {
      if (filed.has(row.fingerprint)) continue;
      if (await closeFinding(tx, row.id, at, 'Closed as fixed by the platform: the drift is gone.'))
        closed += 1;
    }
  }
  return { kinds, findings_filed: filed.size, findings_closed: closed };
}
