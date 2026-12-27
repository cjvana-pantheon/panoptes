// Helpers for this package's tests. Nothing here is exported from the package.

import {
  type AccountRole,
  type CloudEnvironment,
  type CloudExposure,
  type CloudResourceKind,
  type ErrorCode,
  type OsBuildSource,
  PanoptesError,
  type ResourceSoftwareLayer,
  type Scope,
  type Severity,
  type TrustLevel,
} from '@panoptes/core';
import { type Sql, createDb, testDatabaseUrl } from '@panoptes/db';
import { expect } from 'vitest';
import { type Actor, type Ctx, encodeCursor } from './define.js';
import { mintToken } from './tokens.js';

/** A small seeded random generator (mulberry32), so generated test inputs repeat run to run. */
function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Cursor strings no list wrote, or wrote for another list, or that hold values at and past the
 * edges a cursor part allows: hand-picked ones plus seeded random strings and random encoded
 * arrays. A list capability must answer each with a page or `invalid_input`, never `internal`.
 */
export function adversarialCursors(): string[] {
  const random = seededRandom(20261205);
  const pick = <T>(items: readonly T[]): T => {
    const item = items[Math.floor(random() * items.length)];
    if (item === undefined) throw new Error('nothing to pick from');
    return item;
  };
  const uuid = '00000000-0000-4000-8000-000000000001';
  const parts = [
    '',
    'x',
    '0',
    '-1',
    '1',
    '9223372036854775807',
    '9223372036854775808',
    '99999999999999999999999',
    '0001-01-01T00:00:00.000000Z',
    '0000-01-01T00:00:00.000000Z',
    '9999-12-31T23:59:59.999999Z',
    '294277-01-01T00:00:00.000000Z',
    '2026-02-30T00:00:00.000000Z',
    'infinity',
    uuid,
    '00000000-0000-0000-0000-000000000000',
    'zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz',
    '1); drop table api_tokens; --',
    String.fromCharCode(0),
    String.fromCharCode(0xd800),
    'a'.repeat(400),
  ];
  const json = (value: unknown): string =>
    Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  const cursors: string[] = [
    '',
    ' ',
    '%%%',
    'a'.repeat(512),
    'a'.repeat(513),
    json([]),
    json([1]),
    json([null]),
    json([[]]),
    json([{}]),
    json(['1', 2]),
    json({ a: 1 }),
    json('1'),
    json(1),
    json(null),
    `${encodeCursor(['1'])}=`,
    `${encodeCursor(['1'])}.`,
  ];
  for (const first of parts) {
    cursors.push(encodeCursor([first]));
    for (const second of parts) {
      cursors.push(encodeCursor([first, second]));
    }
  }
  const characters = [
    ...'ABCxyz019-_=+/.%[]{}":, ',
    String.fromCharCode(0),
    String.fromCharCode(0xd800),
    String.fromCodePoint(0xe9),
    String.fromCodePoint(0x1f600),
  ];
  for (let i = 0; i < 200; i += 1) {
    let text = '';
    const length = Math.floor(random() * 80);
    for (let j = 0; j < length; j += 1) text += pick(characters);
    cursors.push(text);
    const count = Math.floor(random() * 4);
    cursors.push(encodeCursor(Array.from({ length: count }, () => pick(parts))));
  }
  return cursors;
}

/** The clock most tests run at. */
export const NOW = new Date('2026-12-05T12:00:00.000Z');

export function ctxFor(db: Sql, actor: Actor, now: Date = NOW): Ctx {
  return { db, actor, now: () => now };
}

export const SYSTEM: Actor = { kind: 'system' };

/** The owner account and prefix a hand-built token actor carries when a test names neither. */
export const TEST_TOKEN_OWNER = '00000000-0000-4000-8000-0000000000f1';
export const TEST_TOKEN_PREFIX = 'Ab3dE6gH';

/**
 * A token actor built by hand, as authenticateToken would return it, for tests that need a token's
 * id and scopes but no row: its owner and prefix are placeholders unless given.
 */
export function tokenActor(
  id: string,
  scopes: Scope[],
  owner: { ownerAccountId?: string; prefix?: string } = {}
): Actor {
  return {
    kind: 'token',
    id,
    scopes,
    ownerAccountId: owner.ownerAccountId ?? TEST_TOKEN_OWNER,
    prefix: owner.prefix ?? TEST_TOKEN_PREFIX,
  };
}

/** Awaits a call that must fail with an PanoptesError of `code`, and returns the error. */
export async function expectCode(call: Promise<unknown>, code: ErrorCode): Promise<PanoptesError> {
  type Outcome = { failed: false; value: unknown } | { failed: true; error: unknown };
  const outcome = await call.then(
    (value: unknown): Outcome => ({ failed: false, value }),
    (error: unknown): Outcome => ({ failed: true, error })
  );
  if (!outcome.failed) {
    // Only the keys: a returned value can hold a token or a sign-in link.
    const shape =
      typeof outcome.value === 'object' && outcome.value !== null
        ? `an object with keys ${Object.keys(outcome.value).join(', ')}`
        : typeof outcome.value;
    throw new Error(`expected ${code}, but the call returned ${shape}`);
  }
  expect(outcome.error).toBeInstanceOf(PanoptesError);
  if (!(outcome.error instanceof PanoptesError)) throw outcome.error;
  expect(outcome.error.code).toBe(code);
  return outcome.error;
}

let accountCounter = 0;

/** Inserts an account straight into the table and returns its id. */
export async function insertAccount(
  db: Sql,
  options: { role?: AccountRole; email?: string; disabled?: boolean } = {}
): Promise<string> {
  accountCounter += 1;
  const email = options.email ?? `person${accountCounter}@example.com`;
  const disabledAt = options.disabled === true ? NOW : null;
  const rows = await db<{ id: string }[]>`
    insert into accounts (email, display_name, role, disabled_at)
    values (${email}, ${'Person'}, ${options.role ?? 'admin'}, ${disabledAt})
    returning id`;
  const id = rows[0]?.id;
  if (id === undefined) throw new Error('the account was not inserted');
  return id;
}

/** Inserts an API token straight into the table and returns its id and plaintext. */
export async function insertToken(
  db: Sql,
  options: { owner: string; scopes: Scope[]; expiresAt?: Date; revokedAt?: Date }
): Promise<{ id: string; token: string }> {
  const minted = mintToken();
  const expiresAt = options.expiresAt ?? new Date(NOW.getTime() + 30 * 86_400_000);
  const rows = await db<{ id: string }[]>`
    insert into api_tokens (name, owner_account_id, prefix, token_hash, scopes, expires_at, revoked_at)
    values (${'test token'}, ${options.owner}, ${minted.prefix}, ${minted.hash}, ${options.scopes},
            ${expiresAt}, ${options.revokedAt ?? null})
    returning id`;
  const id = rows[0]?.id;
  if (id === undefined) throw new Error('the token was not inserted');
  return { id, token: minted.token };
}

export interface AuditRow {
  actor_kind: string;
  actor_id: string | null;
  capability: string;
  args: unknown;
  outcome: string;
  error_code: string | null;
}

export function auditRows(db: Sql): Promise<AuditRow[]> {
  return db<AuditRow[]>`
    select actor_kind, actor_id, capability, args, outcome, error_code
    from audit_log order by id`;
}

/**
 * `count` separate clients on the database `db` is connected to, each with a pool of its own, so
 * one call on each runs on a connection of its own. End them with `endClients`.
 */
export function clientsOn(db: Sql, count: number): Sql[] {
  const name = db.options.database;
  if (name === null) throw new Error('the test client names no database');
  const url = new URL(testDatabaseUrl());
  url.pathname = `/${name}`;
  return Array.from({ length: count }, () => createDb(url.toString()));
}

export async function endClients(clients: readonly Sql[]): Promise<void> {
  await Promise.all(clients.map((client) => client.end({ timeout: 5 })));
}

export type Settled = { ok: true; value: unknown } | { ok: false; error: unknown };

/**
 * Makes calls overlap for certain. In an open transaction on `db`, locks `table` in ACCESS
 * EXCLUSIVE mode, starts the calls `start` returns, waits until `waiters` sessions of this database
 * are waiting for a lock on `table`, then commits, so every call goes on from the same point at
 * once. Returns how each call settled, in order. Fails after 10 seconds if fewer calls reach the
 * lock, which means they did not all touch `table` while it was held.
 */
export async function releasedTogether(
  db: Sql,
  table: string,
  waiters: number,
  start: () => Promise<unknown>[]
): Promise<Settled[]> {
  let settled: Promise<Settled>[] = [];
  await db.begin(async (tx) => {
    await tx`lock table ${tx(table)} in access exclusive mode`;
    settled = start().map((call) =>
      call.then(
        (value: unknown): Settled => ({ ok: true, value }),
        (error: unknown): Settled => ({ ok: false, error })
      )
    );
    const deadline = Date.now() + 10_000;
    for (;;) {
      // Polled on the pool, outside this transaction: pg_locks is read afresh by each statement.
      const rows = await db<{ waiting: number }[]>`
        select count(*)::int as waiting from pg_locks
        where relation = ${table}::regclass and not granted
          and database = (select oid from pg_database where datname = current_database())`;
      if ((rows[0]?.waiting ?? 0) >= waiters) break;
      if (Date.now() > deadline) {
        throw new Error(`only ${rows[0]?.waiting ?? 0} of ${waiters} calls reached the lock`);
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  });
  return Promise.all(settled);
}

/** What a collector stores beside an account it listed in full at `NOW`. */
const LISTED = { instances: { status: 'ok', error: null, items: 1 } };

/** Registers a cloud account and lets the tokens write its inventory, as an administrator would. */
export async function allowIngest(
  db: Sql,
  accountKey: string,
  tokenIds: string[],
  options: {
    status?: string;
    environment?: CloudEnvironment;
    globs?: string[];
    /** False for an account no collector lists. */
    listed?: boolean;
  } = {}
): Promise<string> {
  const [account] = await db<{ id: string }[]>`
    insert into cloud_accounts
      (provider, account_key, display_name, environment, last_status, last_scanned_at,
       collection_sections, ingest_token_ids, exclude_path_globs)
    values ('gcp', ${accountKey}, 'Acme Cloud', ${options.environment ?? 'production'},
            ${options.status ?? 'ok'}, ${NOW}, ${db.json(options.listed === false ? {} : LISTED)},
            ${tokenIds}::uuid[], ${options.globs ?? []})
    on conflict (provider, account_key) do update set
      ingest_token_ids = excluded.ingest_token_ids
    returning id`;
  return account!.id;
}

export interface HostFixture {
  /** The account key, created on first use. */
  account?: string;
  accountStatus?: string;
  kind?: CloudResourceKind;
  exposure?: CloudExposure;
  project?: string;
  owner?: string | null;
  group?: string | null;
  environment?: CloudEnvironment;
  trustLevel?: TrustLevel | null;
  excluded?: boolean;
  retired?: boolean;
  osName?: string | null;
  osBuild?: string | null;
  osBuildSource?: OsBuildSource | null;
  /** When the last complete software snapshot was taken. Null for none. */
  snapshotAt?: Date | null;
  /** When its packages were checked for vulnerabilities. The snapshot's time unless given. */
  claimsAt?: Date | null;
}

/** Inserts one cloud resource with its metadata straight into the tables and returns its ids. */
export async function insertHost(
  db: Sql,
  name: string,
  options: HostFixture = {}
): Promise<{ id: string; accountId: string; uid: string }> {
  const project = options.project ?? 'acme-prod';
  const uid = `//compute.example.com/projects/${project}/instances/${name}`;
  const osBuild = options.osBuild ?? null;
  const snapshotAt = options.snapshotAt === undefined ? NOW : options.snapshotAt;
  const [account] = await db<{ id: string }[]>`
    insert into cloud_accounts
      (provider, account_key, display_name, last_status, last_scanned_at, collection_sections)
    values ('gcp', ${options.account ?? 'acme-cloud'}, 'Acme Cloud',
            ${options.accountStatus ?? 'ok'}, ${NOW}, ${db.json(LISTED)})
    on conflict (provider, account_key) do update set display_name = excluded.display_name
    returning id`;
  const [resource] = await db<{ id: string }[]>`
    insert into cloud_resources
      (cloud_account_id, provider, resource_kind, resource_uid, name, exposure, posture_attrs)
    values (${account!.id}, 'gcp', ${options.kind ?? 'vm_instance'}, ${uid}, ${name},
            ${options.exposure ?? 'private'},
            ${db.json(options.retired === true ? { panoptes_retired: true } : {})})
    returning id`;
  await db`
    insert into cloud_resource_metadata
      (cloud_resource_id, cloud_project, trust_level, trust_level_source, owner_team,
       resource_group, environment, excluded, os_name, os_build_id, os_build_source,
       os_build_observed_at, software_snapshot_at, claims_at)
    values (${resource!.id}, ${project}, ${options.trustLevel ?? null},
            ${options.trustLevel ? 'rule' : 'default'}, ${options.owner ?? null},
            ${options.group ?? null}, ${options.environment ?? 'production'},
            ${options.excluded ?? false}, ${options.osName ?? null}, ${osBuild},
            ${osBuild === null ? null : (options.osBuildSource ?? null)},
            ${osBuild === null ? null : NOW},
            ${snapshotAt}, ${options.claimsAt === undefined ? snapshotAt : options.claimsAt})`;
  return { id: resource!.id, accountId: account!.id, uid };
}

/** Puts one package on a host straight into the tables and returns its catalog id. */
export async function insertPackage(
  db: Sql,
  resourceId: string,
  purl: string,
  options: {
    layer?: ResourceSoftwareLayer;
    path?: string;
    excludedByPath?: boolean;
    firstSeenAt?: Date;
    removedAt?: Date | null;
  } = {}
): Promise<string> {
  const [name, version] = purl.slice(purl.lastIndexOf('/') + 1).split('@');
  const [software] = await db<{ id: string }[]>`
    insert into software_catalog (purl, ecosystem, package_name, version)
    values (${purl}, 'fixture', ${name!}, ${version ?? ''})
    on conflict (purl) do update set last_seen_at = excluded.last_seen_at
    returning id`;
  await db`
    insert into cloud_resource_software
      (cloud_resource_id, software_id, source_layer, location_path, excluded_by_path,
       first_seen_at, removed_at)
    values (${resourceId}, ${software!.id}, ${options.layer ?? 'os_package'}, ${options.path ?? ''},
            ${options.excludedByPath ?? false}, ${options.firstSeenAt ?? NOW},
            ${options.removedAt ?? null})`;
  return software!.id;
}

/** Records that one account claims a package has a vulnerability. */
export async function insertClaim(
  db: Sql,
  softwareId: string,
  accountId: string,
  vulnId: string,
  options: {
    severity?: Severity | null;
    fixedVersion?: string | null;
    fixedOsBuilds?: string[];
    firstSeenAt?: Date;
    withdrawnAt?: Date | null;
  } = {}
): Promise<void> {
  await db`
    insert into software_cves
      (software_id, cloud_account_id, vuln_id, severity, fixed_version, fixed_os_builds,
       first_seen_at, last_seen_at, withdrawn_at)
    values (${softwareId}, ${accountId}, ${vulnId}, ${options.severity ?? null},
            ${options.fixedVersion ?? null}, ${options.fixedOsBuilds ?? []},
            ${options.firstSeenAt ?? NOW}, ${NOW}, ${options.withdrawnAt ?? null})`;
}
