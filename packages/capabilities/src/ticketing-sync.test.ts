import { randomUUID } from 'node:crypto';
import {
  type StoredTicketingPolicy,
  type TicketItem,
  ticketMarker,
  ticketingConfigHash,
} from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  insertClaim,
  insertHost,
  insertPackage,
  tokenActor,
} from './test-support.js';
import { draftTicketingPlan } from './ticketing-plan.js';
import { ticketingSyncCapabilities } from './ticketing-sync.js';

const CVE = 'CVE-2026-90001';
const SITE = 'https://acme.atlassian.net';
const SINK = { site_url: SITE, secret_fingerprint: null };
const reader = tokenActor(randomUUID(), ['read']);
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
const later = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);

const call = (db: Sql, actor: Actor, name: string, input: unknown = {}, now = NOW) =>
  invokeWith(ticketingSyncCapabilities, ctxFor(db, actor, now), `ticketing.${name}`, input);
type Saved = StoredTicketingPolicy;

async function setUp(db: Sql, settings: Record<string, unknown> = {}) {
  const adminId = await insertAccount(db);
  const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
  const [sink] = await db<{ id: string }[]>`
    insert into alert_sinks (kind, name, target_config)
    values ('jira', 'Acme Jira', ${db.json({ site_url: SITE, project_key: 'SEC' })}) returning id`;
  const policy = (await call(db, admin, 'policy_upsert', {
    name: 'Northwind Ledger',
    project_key: 'SEC',
    alert_sink_id: sink!.id,
    enabled: true,
    ...settings,
  })) as Saved;
  return { admin, sinkId: sink!.id, policy };
}

/** A host with one package claimed to be affected, listed in full at `snapshotAt`. */
async function affectedHost(
  db: Sql,
  name: string,
  options: {
    vuln?: string;
    group?: string | null;
    severity?: 'low' | 'medium' | 'high' | 'critical' | null;
    fixed?: string | null;
    path?: string;
    purl?: string;
    host?: Parameters<typeof insertHost>[2];
    seen?: Date;
  } = {}
) {
  const host = await insertHost(db, name, { group: options.group ?? 'edge', ...options.host });
  const software = await insertPackage(
    db,
    host.id,
    options.purl ?? 'pkg:deb/debian/openssl@3.0.1',
    {
      path: options.path ?? '',
      firstSeenAt: options.seen ?? daysAgo(4),
    }
  );
  await db`update cloud_resource_software set claims = '[]'::jsonb where cloud_resource_id = ${host.id}`;
  const [claimed] = await db`
    select 1 from software_cves where software_id = ${software} and cloud_account_id = ${host.accountId}
      and vuln_id = ${options.vuln ?? CVE}`;
  if (!claimed) {
    await insertClaim(db, software, host.accountId, options.vuln ?? CVE, {
      severity: options.severity === undefined ? 'high' : options.severity,
      fixedVersion: options.fixed === undefined ? '3.0.9' : options.fixed,
      firstSeenAt: options.seen ?? daysAgo(4),
    });
  }
  return { ...host, software };
}

const draft = (db: Sql, policyId: string, now = NOW) =>
  db.begin('isolation level repeatable read read only', (tx) =>
    draftTicketingPlan(tx, policyId, now, { deskUrl: null })
  );

/** Stores what a plan creates, as if Jira had answered. */
async function track(db: Sql, policyId: string, now = NOW): Promise<string[]> {
  const { work } = await draft(db, policyId, now);
  const ids: string[] = [];
  for (const [index, entry] of work.creates.entries()) {
    const [link] = await db<{ id: string }[]>`
      insert into ticketing_sync_links
        (policy_id, group_key, group_label, part_index, marker, site_url, project_key,
         external_issue_key, state, original_severity, content_hash, attachment_hash)
      values (${policyId}, ${entry.work.group_key}, ${entry.work.label}, ${entry.work.part_index},
              ${entry.marker}, ${SITE}, 'SEC', ${`SEC-${100 + ids.length + index}`}, 'open',
              ${entry.work.original_severity}, ${entry.text.content_hash},
              ${entry.text.attachment_hash})
      returning id`;
    ids.push(link!.id);
    for (const { item } of entry.work.added) await insertItem(db, policyId, link!.id, item, now);
  }
  return ids;
}
const insertItem = (db: Sql, policyId: string, linkId: string, item: TicketItem, now: Date) => db`
  insert into ticketing_sync_items
    (policy_id, link_id, vuln_id, claimed_as, cloud_resource_id, resource_uid, resource_name,
     owner_team, software_ids, package_name, installed_versions, fixed_versions, fixed_os_builds,
     source_layer, location_path, original_severity, effective_severity, kev_state, first_detected,
     affected_at, state, state_reason, state_changed_at, listed_at)
  values (${policyId}, ${linkId}, ${item.vuln_id}, ${[...item.claimed_as]},
          ${item.cloud_resource_id}, ${item.resource_uid}, ${item.resource_name},
          ${item.owner_team}, ${[...item.software_ids]}, ${item.package_name},
          ${[...item.installed_versions]}, ${[...item.fixed_versions]},
          ${[...item.fixed_os_builds]}, ${item.source_layer}, ${item.location_path},
          ${item.original_severity}, ${item.effective_severity}, ${item.kev_state},
          ${item.first_detected}, ${item.affected_at}, ${item.state}, ${item.state_reason}, ${now},
          ${now})`;

/** One ticket's action and its items' states, for the inventory as it is at `now`. */
async function verdict(db: Sql, policyId: string, now = later(1)) {
  const { plan } = await draft(db, policyId, now);
  return {
    actions: plan.tickets.map((ticket) => ticket.action),
    items: plan.tickets.flatMap((ticket) =>
      ticket.tracked.map(({ after }) => `${after.state}: ${after.state_reason}`)
    ),
    creates: plan.creates.length,
  };
}
const relist = (db: Sql, resourceId: string, at = later(1)) => db`
  update cloud_resource_metadata set software_snapshot_at = ${at}, claims_at = ${at}
  where cloud_resource_id = ${resourceId}`;

describe('configuring a policy', () => {
  it('starts disabled and in preview, and only for a signed-in administrator', () =>
    withRuntimeTestDb(async (db) => {
      expect(
        ticketingSyncCapabilities.filter((entry) => !exposedOverMcp(entry)).map((c) => c.name)
      ).toEqual([
        'ticketing.policy_upsert',
        'ticketing.policy_mode_set',
        'ticketing.link_resolve',
        'ticketing.link_exception_set',
      ]);
      const admin: Actor = {
        kind: 'account',
        id: await insertAccount(db),
        scopes: ['admin', 'read'],
      };
      const input = { name: 'Northwind Ledger', project_key: 'SEC' };
      for (const actor of [reader, tokenActor(randomUUID(), ['admin'])]) {
        await expectCode(call(db, actor, 'policy_upsert', input), 'forbidden');
      }
      expect(await call(db, admin, 'policy_upsert', input)).toMatchObject({
        enabled: false,
        mode: 'preview',
        grouping_mode: 'per_resource_severity_date',
        allow_lower_only_writeback: false,
        max_description_chars: 32_000,
      });
      await expectCode(call(db, admin, 'policy_upsert', { name: 'Other' }), 'invalid_input');
      await expectCode(
        call(db, admin, 'policy_upsert', { ...input, enabled: true }),
        'invalid_input'
      );
      await expectCode(
        call(db, admin, 'policy_upsert', { ...input, labels: [`panoptes-${'a'.repeat(24)}`] }),
        'invalid_input'
      );
    }));

  it('keeps every setting an update leaves out', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId, policy } = await setUp(db, {
        auto_close_resolved: false,
        grouping_mode: 'per_finding',
        labels: ['fleet'],
        field_mapping: { criticality_field_id: 'customfield_10003' },
      });
      const after = (await call(db, admin, 'policy_upsert', {
        name: 'Northwind Ledger',
        min_severity: 'high',
      })) as Saved;
      expect(after).toEqual({
        ...policy,
        min_severity: 'high',
        updated_at: after.updated_at,
      });
      expect(after).toMatchObject({ alert_sink_id: sinkId, enabled: true, labels: ['fleet'] });
    }));

  it('refuses a sink that was deleted or is not Jira', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId } = await setUp(db);
      const [slack] = await db<{ id: string }[]>`
        insert into alert_sinks (kind, name) values ('slack', 'Acme Cloud') returning id`;
      const input = { name: 'Second', project_key: 'OPS' };
      await expectCode(
        call(db, admin, 'policy_upsert', { ...input, alert_sink_id: slack!.id }),
        'not_found'
      );
      await db`update alert_sinks set target_config = '{"deleted":true}' where id = ${sinkId}`;
      await expectCode(
        call(db, admin, 'policy_upsert', { ...input, alert_sink_id: sinkId }),
        'not_found'
      );
      await expectCode(
        call(db, admin, 'policy_upsert', { name: 'Northwind Ledger', min_severity: 'low' }),
        'invalid_input'
      );
    }));
});

describe('approving live mode', () => {
  const addRun = async (
    db: Sql,
    policy: Saved,
    over: { hash?: string; plan?: string; status?: string; check?: string; at?: Date } = {}
  ) => {
    const at = over.at ?? daysAgo(1);
    const [run] = await db<{ id: string }[]>`
      insert into ticketing_sync_runs
        (policy_id, mode, status, config_hash, field_check, plan_hash, summary, started_at,
         finished_at)
      values (${policy.id}, 'preview', ${over.status ?? 'ok'},
              ${over.hash ?? ticketingConfigHash(policy, SINK)}, ${over.check ?? 'ok'},
              ${(over.plan ?? 'a').repeat(64)}, 'Preview.', ${at}, ${at})
      returning id`;
    return run!.id;
  };

  it('needs a current preview, with the same settings and plan, that Jira could answer', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, policy } = await setUp(db);
      const approve = (id?: string) =>
        call(db, admin, 'policy_mode_set', {
          policy_id: policy.id,
          mode: 'live',
          ...(id === undefined ? {} : { preview_run_id: id }),
        });
      await expectCode(approve(), 'invalid_input');
      await expectCode(approve(randomUUID()), 'not_found');
      await expectCode(approve(await addRun(db, policy, { hash: 'b'.repeat(64) })), 'conflict');
      await expectCode(approve(await addRun(db, policy, { at: daysAgo(8) })), 'conflict');
      await expectCode(
        approve(await addRun(db, policy, { check: 'failed', at: daysAgo(6) })),
        'conflict'
      );
      await expectCode(
        approve(await addRun(db, policy, { check: 'not_checked', at: daysAgo(5) })),
        'conflict'
      );
      const good = await addRun(db, policy, { at: daysAgo(4) });
      const changed = await addRun(db, policy, { plan: 'c', at: daysAgo(3) });
      await expectCode(approve(good), 'conflict');
      await addRun(db, policy, { status: 'error', at: daysAgo(2) });
      await expectCode(approve(changed), 'conflict');
      const last = await addRun(db, policy, { plan: 'c' });
      await expectCode(
        call(db, reader, 'policy_mode_set', { policy_id: policy.id, mode: 'preview' }),
        'forbidden'
      );
      // The same plan was seen in an earlier run, and nothing about it changed.
      expect(await approve(changed)).toMatchObject({ mode: 'live' });
      expect(await approve(last)).toMatchObject({
        approved_config_hash: ticketingConfigHash(policy, SINK),
      });
    }));

  it('goes back to preview when a setting that is written to Jira changes, or the site does', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId, policy } = await setUp(db);
      const golive = async (current: Saved) =>
        (await call(db, admin, 'policy_mode_set', {
          policy_id: policy.id,
          mode: 'live',
          preview_run_id: await addRun(db, current),
        })) as Saved;
      const change = async (input: object) =>
        (await call(db, admin, 'policy_upsert', { name: 'Northwind Ledger', ...input })) as Saved;
      await golive(policy);
      expect((await change({ sync_interval_minutes: 30, max_creates_per_run: 5 })).mode).toBe(
        'live'
      );
      const off = await change({ min_severity: 'low' });
      expect([off.mode, off.approved_config_hash, off.approved_by]).toEqual([
        'preview',
        null,
        null,
      ]);
      await golive(off);
      await db`
        update alert_sinks set target_config = ${db.json({ site_url: 'https://other.atlassian.net' })}
        where id = ${sinkId}`;
      expect((await change({})).mode).toBe('preview');
      expect(
        await call(db, admin, 'policy_mode_set', { policy_id: policy.id, mode: 'preview' })
      ).toMatchObject({ mode: 'preview', approved_at: null });
    }));

  it('allows one live policy for a Jira project', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId, policy } = await setUp(db);
      const second = (await call(db, admin, 'policy_upsert', {
        name: 'Second',
        project_key: 'SEC',
        alert_sink_id: sinkId,
        enabled: true,
      })) as Saved;
      const approve = async (target: Saved) =>
        call(db, admin, 'policy_mode_set', {
          policy_id: target.id,
          mode: 'live',
          preview_run_id: await addRun(db, target),
        });
      const outcomes = await Promise.allSettled([approve(policy), approve(second)]);
      expect(outcomes.map((outcome) => outcome.status).sort()).toEqual(['fulfilled', 'rejected']);
      expect(await db`select 1 from ticketing_sync_policies where mode = 'live'`).toHaveLength(1);
      await call(db, admin, 'policy_mode_set', { policy_id: second.id, mode: 'preview' });
      await approve(policy);
      await expectCode(approve(second), 'conflict');
      await call(db, admin, 'policy_mode_set', { policy_id: policy.id, mode: 'preview' });
      expect(await approve(second)).toMatchObject({ mode: 'live' });
    }));

  it('refuses a policy while another one still has open tickets in the project', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId, policy } = await setUp(db);
      await affectedHost(db, 'app-01');
      await track(db, policy.id);
      const second = (await call(db, admin, 'policy_upsert', {
        name: 'Second',
        project_key: 'SEC',
        alert_sink_id: sinkId,
        enabled: true,
      })) as Saved;
      const approve = async (target: Saved) =>
        call(db, admin, 'policy_mode_set', {
          policy_id: target.id,
          mode: 'live',
          preview_run_id: await addRun(db, target),
        });
      await expectCode(approve(second), 'conflict');
      // Its tickets move along when the site of its sink is renamed.
      await db`update ticketing_sync_links set site_url = 'https://old-acme.atlassian.net'`;
      await expectCode(approve(second), 'conflict');
      expect(await approve(policy)).toMatchObject({ mode: 'live' });
      await call(db, admin, 'policy_mode_set', { policy_id: policy.id, mode: 'preview' });
      await db`update ticketing_sync_links set state = 'closed_manual', closed_at = ${NOW}`;
      expect(await approve(second)).toMatchObject({ mode: 'live' });
    }));
});

describe('a plan from the stored inventory', () => {
  it('puts the hosts of a resource group on one ticket and says what it left out', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      await affectedHost(db, 'app-01', { path: '/usr/lib' });
      await affectedHost(db, 'app-02');
      await affectedHost(db, 'lab-01', { host: { environment: 'sandbox' } });
      await affectedHost(db, 'old-01', { host: { excluded: true } });
      await affectedHost(db, 'db-01', {
        vuln: 'CVE-2026-90002',
        purl: 'pkg:deb/debian/zlib@1.2.0',
        fixed: null,
      });
      await affectedHost(db, 'db-02', {
        vuln: 'CVE-2026-90003',
        purl: 'pkg:deb/debian/curl@8.0.0',
        severity: null,
      });
      const preview = (await call(db, reader, 'plan_preview', { policy_id: policy.id })) as {
        actions: {
          action: string;
          outcome: string;
          group_label: { text: string };
          detail: { text: string };
        }[];
      };
      expect(preview).toMatchObject({
        mode: 'preview',
        new_tickets: 1,
        actions_total: 1,
        finding_count: 4,
        tracked_count: 0,
        skipped_counts: {
          sandbox: 1,
          excluded_resource: 1,
          no_fix_available: 1,
          severity_unknown: 1,
        },
      });
      const [action] = preview.actions;
      expect(action).toMatchObject({ action: 'create', outcome: 'planned' });
      expect(action!.group_label.text).toBe(
        'High vulnerabilities on acme-prod / edge, first detected 2026-12-01'
      );
      const detail = JSON.parse(action!.detail.text) as { findings: number; description: string };
      expect(detail.findings).toBe(2);
      expect(detail.description).toContain(
        'openssl 3.0.1, fixed in 3.0.9, on app-01 at /usr/lib (os package), first detected 2026-12-01'
      );
      // Reading a plan stores nothing.
      expect(await db`select 1 from ticketing_sync_links`).toHaveLength(0);
      expect(await db`select 1 from ticketing_sync_runs`).toHaveLength(0);
      await expectCode(call(db, reader, 'plan_preview', { policy_id: randomUUID() }), 'not_found');
    }));

  it('has nothing to do on the second look', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      await affectedHost(db, 'app-02', { group: 'core' });
      expect(await track(db, policy.id)).toHaveLength(2);
      const again = await draft(db, policy.id, later(1));
      expect(again.work.creates).toEqual([]);
      expect(again.work.updates.flatMap((update) => update.actions)).toEqual([]);
      await relist(db, host.id);
      const relisted = await draft(db, policy.id, later(2));
      expect(relisted.work.updates.flatMap((update) => update.actions)).toEqual([]);
    }));

  it('closes a ticket only when a newer complete list shows the fix', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      await track(db, policy.id);
      const remove = () => db`
        update cloud_resource_software set removed_at = ${later(1)}
        where cloud_resource_id = ${host.id}`;

      // The host stopped reporting: nothing changed, and time alone never closes it.
      expect(await verdict(db, policy.id, later(24 * 30))).toEqual({
        actions: ['none'],
        items: ['open: affected'],
        creates: 0,
      });
      // Removed without a newer complete list, as when a list was cut short.
      await remove();
      expect((await verdict(db, policy.id)).items).toEqual(['open: not_confirmed']);
      await relist(db, host.id, NOW);
      expect((await verdict(db, policy.id)).actions).toEqual(['none']);
      await db`update cloud_resource_metadata set software_snapshot_at = null`;
      expect((await verdict(db, policy.id)).items).toEqual(['open: not_confirmed']);

      await relist(db, host.id);
      expect(await verdict(db, policy.id)).toEqual({
        actions: ['close'],
        items: ['resolved: package_removed'],
        creates: 0,
      });
    }));

  it('closes on a new version only when that version was checked', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      await track(db, policy.id);
      await db`update cloud_resource_software set removed_at = ${later(1)}`;
      const next = await insertPackage(db, host.id, 'pkg:deb/debian/openssl@3.0.5');
      await relist(db, host.id);
      expect((await verdict(db, policy.id)).items).toEqual(['open: not_checked']);
      await db`update cloud_resource_software set claims = '[]'::jsonb where software_id = ${next}`;
      expect(await verdict(db, policy.id)).toMatchObject({
        actions: ['close'],
        items: ['resolved: version_changed'],
      });
      await insertClaim(db, next, host.accountId, CVE, { severity: 'high', fixedVersion: '3.0.9' });
      expect(await verdict(db, policy.id)).toEqual({
        actions: ['none'],
        items: ['open: affected'],
        creates: 0,
      });
    }));

  it('does not take a fixed version from another account as proof', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      const other = await insertHost(db, 'lab-01', { account: 'acme-lab', project: 'acme-lab' });
      await insertClaim(db, host.software, other.accountId, CVE, {
        severity: 'low',
        fixedVersion: '3.0.2',
      });
      await track(db, policy.id);
      await db`update cloud_resource_software set removed_at = ${later(1)}`;
      await insertPackage(db, host.id, 'pkg:deb/debian/openssl@3.0.2');
      await relist(db, host.id);
      expect(await verdict(db, policy.id)).toMatchObject({
        actions: ['none'],
        items: ['open: not_checked'],
      });
    }));

  it('keeps a ticket open when a claim is withdrawn on the same version', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      await track(db, policy.id);
      await db`update software_cves set withdrawn_at = ${later(1)}`;
      await relist(db, host.id);
      expect(await verdict(db, policy.id)).toMatchObject({
        actions: ['none'],
        items: ['withdrawn_claim: claim_withdrawn'],
      });
    }));

  it('keeps a ticket open when a filter, a rule or a rating takes its finding out', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01', { path: '/srv/app/lib' });
      await track(db, policy.id);
      const change = (input: object) =>
        call(db, admin, 'policy_upsert', { name: 'Northwind Ledger', ...input });
      const expectKept = async (reason: string) => {
        await relist(db, host.id);
        expect(await verdict(db, policy.id)).toEqual({
          actions: ['none'],
          items: [reason],
          creates: 0,
        });
      };
      await change({ min_severity: 'critical' });
      await expectKept('filtered_by_policy: below_min_severity');
      await change({ min_severity: 'medium', exclude_path_globs: ['*/app/*'] });
      await expectKept('filtered_by_policy: excluded_path');
      await change({ exclude_path_globs: [] });
      await db`update cloud_resource_metadata set excluded = true`;
      await expectKept('filtered_by_policy: excluded_resource');
      await db`update cloud_resource_metadata set excluded = false, environment = 'sandbox'`;
      await expectKept('filtered_by_policy: sandbox');
      await db`update cloud_resource_metadata set environment = 'production'`;
      await db`update cloud_resource_software set excluded_by_path = true`;
      await expectKept('filtered_by_policy: excluded_path');
      await db`update cloud_resource_software set excluded_by_path = false`;
      await db`update software_cves set fixed_version = null`;
      await expectKept('filtered_by_policy: no_fix_available');
      await db`update software_cves set fixed_version = '3.0.9'`;
      await db`update cloud_resource_metadata set owner_team = 'payments', resource_group = 'core'`;
      await expectKept('moved: group_changed');
      await db`update software_cves set severity = 'critical'`;
      await expectKept('moved: group_changed');
    }));

  it('keeps a finding on its ticket when a review rates it lower, and closes nothing', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db, { allow_lower_only_writeback: true });
      const host = await affectedHost(db, 'app-01');
      const [linkId] = await track(db, policy.id);
      const [rating] = await db<{ id: string }[]>`
        insert into cve_exploitability_ratings
          (cve_id, rating, lower_only_target_severity, rationale, review_by, baseline_exposure,
           baseline_kev)
        values (${CVE}, 'p2_not_exploitable', 'low', 'The feature is off.', ${later(24 * 90)},
                'private', 'unknown')
        returning id`;
      await db`
        insert into cve_exploitability_rating_exposures (rating_id, cloud_resource_id, exposure)
        values (${rating!.id}, ${host.id}, 'private')`;
      const { plan } = await draft(db, policy.id, later(1));
      expect(plan.creates).toEqual([]);
      expect(plan.tickets).toMatchObject([
        {
          link: { id: linkId },
          action: 'none',
          tracked: [{ after: { original_severity: 'high', state_reason: 'not_exploitable' } }],
        },
      ]);
      expect(plan.tickets[0]!.tracked[0]!.after.effective_severity).not.toBe('high');
    }));

  it('counts a retired resource as done, and a deleted row as unknown', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      await track(db, policy.id);
      await db`update cloud_resources set posture_attrs = '{"panoptes_retired":true}'`;
      expect(await verdict(db, policy.id)).toMatchObject({
        actions: ['close'],
        items: ['resource_retired: resource_retired'],
      });
      await db`update ticketing_sync_items set cloud_resource_id = null`;
      expect(await verdict(db, policy.id)).toMatchObject({
        actions: ['none'],
        items: ['open: not_confirmed'],
      });
      expect(host.id).toBeTruthy();
    }));

  it('tracks one vulnerability once, whichever of its ids a source reports', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const advisory = 'GHSA-2345-6789-cfgh';
      const host = await affectedHost(db, 'app-01');
      await insertClaim(db, host.software, host.accountId, advisory, {
        severity: 'high',
        fixedVersion: '3.0.9',
        firstSeenAt: daysAgo(4),
      });
      await db`
        insert into intel_items (key, identifiers, title, severity, review_state)
        values (${advisory}, ${db.json([advisory, CVE])}, 'Example', 'high', 'matched')`;
      expect((await draft(db, policy.id)).finding_count).toBe(1);
      await track(db, policy.id);
      // The source now reports it under the advisory only.
      await db`update software_cves set withdrawn_at = ${later(1)} where vuln_id = ${CVE}`;
      await relist(db, host.id);
      expect(await verdict(db, policy.id)).toEqual({
        actions: ['none'],
        items: ['open: affected'],
        creates: 0,
      });
    }));

  it('honours a VEX statement only when the policy says so and nothing contradicts it', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, policy } = await setUp(db);
      await affectedHost(db, 'app-01');
      const state = (status: string) => db`
        insert into vex_statements
          (format, document_id, author, issued_at, vuln_id, product_id, status, justification,
           impact_statement)
        values ('openvex', ${`doc-${status}`}, 'Acme Cloud', ${NOW}, ${CVE.toLowerCase()},
                'pkg:deb/debian/openssl', ${status},
                ${status === 'not_affected' ? 'vulnerable_code_not_present' : null}, null)`;
      await state('not_affected');
      expect((await draft(db, policy.id)).work.creates).toHaveLength(1);
      await call(db, admin, 'policy_upsert', {
        name: 'Northwind Ledger',
        honor_vex_not_affected: true,
      });
      expect((await draft(db, policy.id)).skipped).toEqual({ vex_not_affected: 1 });
      await state('under_investigation');
      expect((await draft(db, policy.id)).work.creates).toHaveLength(1);
    }));

  it('honours a VEX statement only for the product it names', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { policy } = await setUp(db, { honor_vex_not_affected: true });
      const purl = 'pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-12';
      const host = await affectedHost(db, 'app-01', { purl });
      const cleared = async (product: string, status = 'not_affected') => {
        await owner`delete from vex_statements`;
        await db`
          insert into vex_statements
            (format, document_id, author, issued_at, vuln_id, product_id, status, justification)
          values ('openvex', 'doc-1', 'Acme Cloud', ${NOW}, ${CVE}, ${product}, ${status},
                  'vulnerable_code_not_present')`;
        return (await draft(db, policy.id)).skipped.vex_not_affected === 1;
      };
      for (const product of [
        'pkg:deb/debian/openssl',
        'pkg:deb/Debian/OpenSSL@3.0.1',
        'pkg:deb/debian/openssl@3.0.1?arch=amd64',
        host.uid,
      ]) {
        expect(await cleared(product), product).toBe(true);
      }
      for (const product of [
        'pkg:oci/northwind-app@sha256:00',
        'pkg:deb/debian/openssl@3.0.2',
        'pkg:deb/debian/openssl?arch=arm64',
        'pkg:deb/ubuntu/openssl',
        'pkg:deb/debian/openssl@3.0.1#engines/afalg',
        'openssl',
      ]) {
        expect(await cleared(product), product).toBe(false);
      }
    }));
});

describe('settling a ticket by hand', () => {
  it('lets an administrator name the ticket or say there is none, and nobody else', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, policy } = await setUp(db);
      await affectedHost(db, 'app-01');
      await affectedHost(db, 'app-02', { group: 'core' });
      const [first, second] = await track(db, policy.id);
      const resolve = (issue_key: string | null, actor: Actor = admin, link_id = first) =>
        call(db, actor, 'link_resolve', { link_id, issue_key });
      await expectCode(resolve('SEC-200'), 'conflict');
      await db`
        update ticketing_sync_links set state = 'create_unknown', external_issue_key = null
        where id = ${first!}`;
      await expectCode(resolve('SEC-200', reader), 'forbidden');
      await expectCode(resolve('not a key'), 'invalid_input');
      await expectCode(resolve(null, admin, randomUUID()), 'not_found');
      const [taken] = await db<{ key: string }[]>`
        select external_issue_key as key from ticketing_sync_links where id = ${second!}`;
      await expectCode(resolve(taken!.key), 'conflict');

      await db`update ticketing_sync_policies
        set lease_id = gen_random_uuid(), lease_expires_at = ${later(1)}`;
      await expectCode(resolve('SEC-200'), 'conflict');
      await db`update ticketing_sync_policies set lease_expires_at = ${daysAgo(1)}`;

      // The key is not trusted yet: a run has to see the marker label first.
      expect(await resolve('SEC-200')).toMatchObject({
        state: 'create_unknown',
        external_issue_key: 'SEC-200',
      });
      expect((await draft(db, policy.id)).work.creates).toEqual([]);
      expect(await resolve(null)).toMatchObject({
        state: 'create_failed',
        external_issue_key: null,
      });
      const { work } = await draft(db, policy.id);
      expect(work.creates).toMatchObject([{ work: { link: { id: first } } }]);
      expect(work.creates[0]!.marker).toBe(
        ticketMarker(policy.id, work.creates[0]!.work.group_key, 1)
      );
    }));

  it('settles a ticket on another site than the sink points at now', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, sinkId, policy } = await setUp(db);
      await affectedHost(db, 'app-01');
      const [linkId] = await track(db, policy.id);
      const site = 'https://northwind.atlassian.net';
      const sites = async () => {
        const { items } = (await call(db, reader, 'links_list')) as {
          items: { site_url: string; sink_site_url: string | null }[];
        };
        return items.map((row) => [row.site_url, row.sink_site_url]);
      };
      const resolve = () =>
        call(db, admin, 'link_resolve', { link_id: linkId, issue_key: 'SEC-200' });
      expect(await sites()).toEqual([[SITE, SITE]]);
      await expectCode(resolve(), 'conflict');
      await db`update alert_sinks set target_config = target_config || ${db.json({ site_url: site })}
        where id = ${sinkId}`;
      expect(await sites()).toEqual([[SITE, site]]);
      expect(await resolve()).toMatchObject({
        site_url: site,
        state: 'create_unknown',
        external_issue_key: 'SEC-200',
      });
      await expectCode(
        call(db, admin, 'link_resolve', { link_id: linkId, issue_key: null }, NOW).then(resolve),
        'conflict'
      );
    }));

  it('keeps an exception until its date, and still closes a fixed ticket under it', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, policy } = await setUp(db);
      const host = await affectedHost(db, 'app-01');
      const [linkId] = await track(db, policy.id);
      const set = (input: object, actor: Actor = admin) =>
        call(db, actor, 'link_exception_set', { link_id: linkId, ...input });
      await expectCode(set({ excepted: true }, reader), 'forbidden');
      await expectCode(set({ excepted: false, note: 'x' }), 'invalid_input');
      await expectCode(set({ excepted: true, until: daysAgo(1).toISOString() }), 'invalid_input');
      expect(
        await set({ excepted: true, until: later(48).toISOString(), note: 'Vendor fix in Q1' })
      ).toMatchObject({ exception_until: later(48), exception_note: { text: 'Vendor fix in Q1' } });
      const excepted = async (now: Date) =>
        (await draft(db, policy.id, now)).plan.tickets[0]!.link.excepted;
      expect([await excepted(later(47)), await excepted(later(49))]).toEqual([true, false]);

      await db`update cloud_resource_software set removed_at = ${later(1)}`;
      await relist(db, host.id);
      expect((await verdict(db, policy.id)).actions).toEqual(['close']);
      expect(await set({ excepted: false })).toMatchObject({
        excepted_at: null,
        exception_until: null,
      });
    }));
});

describe('reading runs, tickets and findings', () => {
  it('pages each list, and reads a repeated preview from the run that stored it', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      for (const group of ['edge', 'core', 'batch']) {
        await affectedHost(db, `app-${group}`, { group });
      }
      const [link] = await track(db, policy.id);
      type Page = { items: Record<string, unknown>[]; next_cursor: string | null };
      const all = async (name: string, input: object) => {
        const seen: Record<string, unknown>[] = [];
        let cursor: string | null = null;
        do {
          const page = (await call(db, reader, name, {
            ...input,
            limit: 1,
            ...(cursor === null ? {} : { cursor }),
          })) as Page;
          expect(page.items.length).toBeLessThanOrEqual(1);
          seen.push(...page.items);
          cursor = page.next_cursor;
        } while (cursor !== null);
        return seen;
      };
      expect(new Set((await all('links_list', {})).map((row) => row.id)).size).toBe(3);
      expect(await all('links_list', { state: 'missing' })).toEqual([]);
      expect(new Set((await all('items_list', {})).map((row) => row.id)).size).toBe(3);
      expect(await all('items_list', { link_id: link })).toMatchObject([
        { package_name: { untrusted: true, text: 'openssl' }, first_detected: '2026-12-01' },
      ]);

      const hash = 'a'.repeat(64);
      const [stored] = await db<{ id: string }[]>`
        insert into ticketing_sync_runs (policy_id, mode, status, config_hash, field_check,
          plan_hash, summary, started_at, finished_at)
        values (${policy.id}, 'preview', 'ok', ${hash}, 'ok', ${hash}, 'First.', ${daysAgo(1)},
                ${daysAgo(1)}) returning id`;
      const [repeat] = await db<{ id: string }[]>`
        insert into ticketing_sync_runs (policy_id, mode, status, config_hash, field_check,
          plan_hash, plan_run_id, summary, started_at, finished_at)
        values (${policy.id}, 'preview', 'ok', ${hash}, 'ok', ${hash}, ${stored!.id}, 'Same.',
                ${NOW}, ${NOW}) returning id`;
      await db`
        insert into ticketing_sync_run_actions (run_id, position, action, outcome, group_label,
          part_index, detail)
        select ${stored!.id}, n, 'create', 'planned', 'edge', 1, '{"severity":"high"}'
        from generate_series(1, 3) n`;
      expect((await all('runs_list', { policy_id: policy.id })).map((row) => row.id)).toEqual([
        repeat!.id,
        stored!.id,
      ]);
      expect((await all('run_get', { run_id: repeat!.id })).map((row) => row.position)).toEqual([
        1, 2, 3,
      ]);
      await expectCode(call(db, reader, 'run_get', { run_id: randomUUID() }), 'not_found');
    }));

  it('answers any cursor with a page or invalid_input', () =>
    withRuntimeTestDb(async (db) => {
      const { policy } = await setUp(db);
      const [run] = await db<{ id: string }[]>`
        insert into ticketing_sync_runs (policy_id, mode, status, config_hash, field_check,
          plan_hash, summary, started_at, finished_at)
        values (${policy.id}, 'preview', 'ok', ${'a'.repeat(64)}, 'ok', ${'a'.repeat(64)}, 'Run.',
                ${NOW}, ${NOW}) returning id`;
      for (const cursor of adversarialCursors()) {
        for (const [name, input] of [
          ['links_list', {}],
          ['items_list', {}],
          ['runs_list', {}],
          ['run_get', { run_id: run!.id }],
        ] as const) {
          const outcome = await call(db, reader, name, { ...input, cursor }).then(
            () => 'page',
            (error: { code?: string }) => error.code
          );
          expect(['page', 'invalid_input'], `${name} ${JSON.stringify(cursor)}`).toContain(outcome);
        }
      }
    }));
});
