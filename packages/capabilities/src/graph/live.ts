// The live half of the graph: a structure snapshot of a connected PostgreSQL database (the catalog
// job's read, or the controller's file of the same shape), and what it says of each database step
// of a chain on the branch its source is tied to.
//
// A step's live state: confirmed (the object exists and the role holds what the step claims),
// absent (the object is not in the live database), contradicted (it exists and does not allow
// what the step claims, or a restrictive policy narrows it), or not checked (buckets, edge
// functions, workflows, secrets, packages, and what a function body does, which the catalog holds
// only as a hash). Row-level security steps follow the model's rule (narrowingFor) on the live
// policies. A function is judged by name: EXECUTE on any overload confirms the step, since the
// model keeps a function's access per name too.

import type { ChainLiveState } from '@panoptes/core';
import { z } from 'zod';
import type { ChainRecord, ChainStep } from './model.js';

const roleFlags = z.record(z.string(), z.boolean().nullable());

/** One catalog snapshot, as the catalog job reads it and as the controller's file holds it. */
export const catalogSnapshotSchema = z.object({
  taken_at: z.string(),
  as_role: z.string(),
  server_version: z.string(),
  schemas: z
    .array(z.object({ name: z.string(), usage: roleFlags.nullable() }))
    .nullable()
    .transform((rows) => rows ?? []),
  relations: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        kind: z.string(),
        rls: z.boolean(),
        rls_forced: z.boolean(),
        options: z.string(),
        select: roleFlags.nullable(),
        write: roleFlags.nullable(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
  policies: z
    .array(
      z.object({
        schema: z.string(),
        table: z.string(),
        name: z.string(),
        cmd: z.string(),
        permissive: z.boolean(),
        roles: z.array(z.string()),
        using_true: z.boolean().nullable(),
        check_true: z.boolean().nullable(),
        has_using: z.boolean(),
        has_check: z.boolean(),
        using_md5: z.string(),
        check_md5: z.string(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
  functions: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        args: z.string(),
        kind: z.string(),
        definer: z.boolean(),
        language: z.string(),
        returns_trigger: z.boolean(),
        execute: roleFlags.nullable(),
        public_execute: z.boolean(),
        body_md5: z.string(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
});
export type CatalogSnapshot = z.infer<typeof catalogSnapshotSchema>;

/** What a snapshot holds, by kind: the counts Sources shows. */
export function catalogCounts(snapshot: CatalogSnapshot): Record<string, number> {
  return {
    schemas: snapshot.schemas.length,
    relations: snapshot.relations.length,
    tables: snapshot.relations.filter((r) => r.kind === 'r' || r.kind === 'p').length,
    views: snapshot.relations.filter((r) => r.kind === 'v' || r.kind === 'm').length,
    policies: snapshot.policies.length,
    restrictive_policies: snapshot.policies.filter((p) => !p.permissive).length,
    functions: snapshot.functions.length,
  };
}

/** A live policy in the shape the narrowing rule reads (the model's PolicyShape). */
export interface LivePolicy {
  name: string;
  permissive: boolean;
  roles: readonly string[];
  command: 'all' | 'select' | 'insert' | 'update' | 'delete';
  usingTrue: boolean;
  checkTrue: boolean;
}

const COMMANDS: Readonly<Record<string, LivePolicy['command']>> = {
  '*': 'all',
  r: 'select',
  a: 'insert',
  w: 'update',
  d: 'delete',
};

/** A snapshot indexed by qualified name. */
export interface CatalogIndex {
  schemas: Set<string>;
  relations: Map<string, CatalogSnapshot['relations'][number]>;
  policies: Map<string, LivePolicy[]>;
  functions: Map<string, CatalogSnapshot['functions']>;
}

export function indexCatalog(snapshot: CatalogSnapshot): CatalogIndex {
  const relations = new Map(snapshot.relations.map((r) => [`${r.schema}.${r.name}`, r]));
  const policies = new Map<string, LivePolicy[]>();
  for (const p of snapshot.policies) {
    const key = `${p.schema}.${p.table}`;
    const command = COMMANDS[p.cmd] ?? 'all';
    const usingTrue = p.using_true === true;
    policies.set(key, [
      ...(policies.get(key) ?? []),
      {
        name: p.name,
        permissive: p.permissive,
        roles: p.roles,
        command,
        usingTrue,
        // No WITH CHECK: an insert or update is checked by USING (Postgres uses it for both).
        checkTrue: p.has_check ? p.check_true === true : usingTrue,
      },
    ]);
  }
  const functions = new Map<string, CatalogSnapshot['functions']>();
  for (const f of snapshot.functions) {
    const key = `${f.schema}.${f.name}`;
    functions.set(key, [...(functions.get(key) ?? []), f]);
  }
  return { schemas: new Set(snapshot.schemas.map((s) => s.name)), relations, policies, functions };
}

export interface StepLive {
  state: ChainLiveState;
  reason: string;
}

type RowCommand = 'select' | 'insert' | 'update' | 'delete';

/** The restrictive live policy that narrows `role`'s `command`, as the model's narrowingPolicy. */
export function narrowing(
  policies: readonly LivePolicy[],
  role: string,
  commands: readonly RowCommand[]
): LivePolicy | undefined {
  let first: LivePolicy | undefined;
  for (const command of commands) {
    const found = policies.find((p) => {
      if (p.permissive) return false;
      if (!p.roles.includes(role) && !p.roles.includes('public')) return false;
      if (p.command !== 'all' && p.command !== command) return false;
      return !(command === 'insert' ? p.checkTrue : p.usingTrue);
    });
    if (found === undefined) return undefined;
    first ??= found;
  }
  return first;
}

const nameOf = (natural: string): string => natural.slice(natural.indexOf(':') + 1);
const kindOf = (natural: string): string => natural.slice(0, natural.indexOf(':'));
const relationKinds = new Set(['table', 'view']);

/** What the snapshot says of one step, or not checked. */
export function liveStep(step: ChainStep, catalog: CatalogIndex): StepLive {
  const notChecked = (reason: string): StepLive => ({ state: 'not_checked', reason });
  const toKind = kindOf(step.to);
  const fromKind = step.from === null ? '' : kindOf(step.from);
  const inCatalog = (natural: string): boolean =>
    catalog.schemas.has(nameOf(natural).split('.')[0] ?? '');
  const exists = (natural: string): boolean | undefined => {
    const kind = kindOf(natural);
    const name = nameOf(natural);
    if (relationKinds.has(kind)) return catalog.relations.has(name);
    if (kind === 'function') return catalog.functions.has(name);
    return undefined;
  };
  const absent = (natural: string): StepLive => ({
    state: 'absent',
    reason: `${nameOf(natural)} is not in the live database.`,
  });
  // A step whose database endpoints are checked for existence, at least.
  for (const natural of [step.from, step.to]) {
    if (natural === null) continue;
    if (exists(natural) === false && inCatalog(natural)) return absent(natural);
  }
  if (step.kind === 'target') {
    return exists(step.to) === true
      ? { state: 'confirmed', reason: `${nameOf(step.to)} is in the live database.` }
      : notChecked('The target is not a database object.');
  }
  const role = step.from !== null && fromKind === 'role' ? nameOf(step.from) : null;
  if (
    role !== null &&
    (step.kind === 'may_read' || step.kind === 'may_write') &&
    relationKinds.has(toKind)
  ) {
    const name = nameOf(step.to);
    const relation = catalog.relations.get(name);
    if (relation === undefined) return notChecked('The schema is not in the snapshot.');
    const flags = step.kind === 'may_read' ? relation.select : relation.write;
    const verb = step.kind === 'may_read' ? 'SELECT' : 'INSERT, UPDATE or DELETE';
    if (flags?.[role] !== true)
      return { state: 'contradicted', reason: `${role} holds no ${verb} on ${name} live.` };
    if (!relation.rls || toKind === 'view')
      return {
        state: 'confirmed',
        reason: `${role} holds ${verb} on ${name}, row-level security off live.`,
      };
    const policies = catalog.policies.get(name) ?? [];
    const commands: RowCommand[] =
      step.kind === 'may_read' ? ['select'] : ['insert', 'update', 'delete'];
    const applying = policies.filter(
      (p) =>
        p.permissive &&
        (p.roles.includes(role) || p.roles.includes('public')) &&
        (p.command === 'all' || commands.includes(p.command))
    );
    if (applying.length === 0)
      return {
        state: 'contradicted',
        reason: `Row-level security is on for ${name} live and no permissive policy lets ${role} in.`,
      };
    // A step the model reads as open (row-level security off, or an always-true policy) claims
    // more than one guarded by a condition: only that one is held to the always-true rule.
    const claimsOpen = step.via === 'no_rls' || step.via === 'policy_always_true';
    if (!claimsOpen)
      return {
        state: 'confirmed',
        reason: `A permissive policy for ${role} applies on ${name} live.`,
      };
    const open = applying.find((p) =>
      step.kind === 'may_read' ? p.usingTrue : p.usingTrue || p.checkTrue
    );
    if (open === undefined)
      return {
        state: 'contradicted',
        reason: `Every permissive policy for ${role} on ${name} has a condition live.`,
      };
    const narrows = narrowing(
      policies,
      role,
      step.kind === 'may_read' ? ['select'] : open.command === 'all' ? commands : [open.command]
    );
    if (narrows !== undefined)
      return {
        state: 'contradicted',
        reason: `Restrictive policy ${narrows.name} narrows ${role} on ${name} live.`,
      };
    return {
      state: 'confirmed',
      reason: `Policy ${open.name} on ${name} is always true for ${role} live.`,
    };
  }
  if (role !== null && step.kind === 'may_execute' && toKind === 'function') {
    const name = nameOf(step.to);
    const overloads = catalog.functions.get(name);
    if (overloads === undefined) return notChecked('The schema is not in the snapshot.');
    if (overloads.some((f) => f.execute?.[role] === true))
      return { state: 'confirmed', reason: `${role} may execute ${name} live.` };
    return { state: 'contradicted', reason: `${role} may not execute ${name} live.` };
  }
  return notChecked('The catalog does not answer this step.');
}

const ORDER: readonly ChainLiveState[] = ['absent', 'contradicted', 'confirmed', 'not_checked'];

/** A chain's steps with their live state, and the chain's: its worst step's, with that step. */
export function liveChain(
  chain: ChainRecord,
  catalog: CatalogIndex | null
): { steps: (ChainStep & { live: StepLive })[]; state: ChainLiveState; reason: string | null } {
  if (catalog === null) {
    const live: StepLive = { state: 'not_checked', reason: 'No source is tied to this branch.' };
    return {
      steps: chain.steps.map((step) => ({ ...step, live })),
      state: 'not_checked',
      reason: live.reason,
    };
  }
  const steps = chain.steps.map((step) => ({ ...step, live: liveStep(step, catalog) }));
  for (const state of ORDER) {
    const index = steps.findIndex((step) => step.live.state === state);
    const step = steps[index];
    if (step === undefined) continue;
    return {
      steps,
      state,
      reason: state === 'not_checked' ? step.live.reason : `Step ${index + 1}: ${step.live.reason}`,
    };
  }
  return { steps, state: 'not_checked', reason: null };
}

/** Whether a chain's live state takes it out of the open count. */
export const refutes = (state: ChainLiveState): boolean =>
  state === 'absent' || state === 'contradicted';
