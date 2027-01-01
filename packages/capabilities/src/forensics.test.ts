import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { fleetInventoryCapabilities } from './fleet-inventory.js';
import {
  casesAssetHoldPlace,
  casesAssetHoldRelease,
  casesAssetHoldsList,
  casesContainmentPlanGet,
  casesContainmentStepComplete,
  casesContainmentStepUpsert,
  casesPreservationList,
  casesPreservationUpsert,
  forensicsCapabilities,
} from './forensics.js';
import { invokeWith } from './invoke.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';
import { processWorkflow } from './workflow.js';

const ALL = [...forensicsCapabilities, ...fleetInventoryCapabilities] as const;
const NOW = new Date('2026-12-28T12:00:00.000Z');
const HOUR = 3600_000;

const call = <T = unknown>(db: Sql, actor: Actor, name: string, input: unknown, now = NOW) =>
  invokeWith(ALL, ctxFor(db, actor, now), name, input) as Promise<T>;

async function openCase(db: Sql) {
  const adminId = await insertAccount(db, { role: 'admin', email: 'lead@example.test' });
  const memberId = await insertAccount(db, { role: 'member', email: 'analyst@example.test' });
  const [row] = await db<{ id: string }[]>`
    insert into cases (title, severity, status, written_by_kind)
    values ('Northwind Ledger host review', 'high', 'open', 'system')
    returning id`;
  return {
    caseId: row!.id,
    adminId,
    memberId,
    admin: { kind: 'account', id: adminId, scopes: ['admin', 'triage', 'read'] } as Actor,
    member: { kind: 'account', id: memberId, scopes: ['triage', 'read'] } as Actor,
  };
}

/** Three groups of one team, and hosts another team owns, with calls to hold them and simulate a window. */
async function ledgerFleet(db: Sql) {
  const { caseId, member } = await openCase(db);
  const [acct] = await db<{ id: string }[]>`
    insert into cloud_accounts (provider, account_key, display_name, environment, enabled)
    values ('gcp', 'acme-prod', 'Acme Cloud', 'production', true) returning id`;
  await db`
    insert into rollout_profiles (group_key, owner_team, update_mechanism, unit_duration_minutes)
    values ('ledger-api', 'platform-eng', 'cos_inplace_reboot', 10),
           ('ledger-batch', 'platform-eng', 'cos_inplace_reboot', 10),
           ('ledger-web', 'platform-eng', 'cos_inplace_reboot', 10)`;
  return {
    addHost: async (uid: string) => {
      const [host] = await db<{ id: string }[]>`
        insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name)
        values (${acct!.id}::uuid, 'gcp', 'vm_instance', ${uid}, ${uid}) returning id`;
      await db`
        insert into cloud_resource_metadata (cloud_resource_id, cloud_project, owner_team, resource_group)
        values (${host!.id}::uuid, 'acme-prod', 'data-eng', 'ledger-api')`;
      return host!.id;
    },
    hold: (input: object) =>
      call(db, member, 'cases.asset_hold_place', {
        case_id: caseId,
        reason: 'Disk capture in progress',
        ...input,
      }),
    simulate: async (owner_team?: string) => {
      const sim = await call<{
        held_resources_count: number;
        held_groups: { text: string }[];
        scenarios: { unpatched_groups: string[] }[];
      }>(db, member, 'inventory.maintenance_window_simulate', { window_minutes: [60], owner_team });
      return {
        held: sim.held_resources_count,
        groups: sim.held_groups.map((g) => g.text),
        unpatched: sim.scenarios[0]!.unpatched_groups,
      };
    },
  };
}

describe('forensic evidence preservation, asset maintenance holds, and ordered containment', () => {
  it('enforces MCP boundaries, retention countdowns, fleet hold surfacing, closed-case release, and dependency-ordered containment', () =>
    withRuntimeTestDb(async (db) => {
      // Read capabilities exposed over MCP; all mutations excluded.
      expect(exposedOverMcp(casesPreservationList)).toBe(true);
      expect(exposedOverMcp(casesAssetHoldsList)).toBe(true);
      expect(exposedOverMcp(casesContainmentPlanGet)).toBe(true);
      expect(exposedOverMcp(casesPreservationUpsert)).toBe(false);
      expect(exposedOverMcp(casesAssetHoldPlace)).toBe(false);
      expect(exposedOverMcp(casesAssetHoldRelease)).toBe(false);
      expect(exposedOverMcp(casesContainmentStepUpsert)).toBe(false);
      expect(exposedOverMcp(casesContainmentStepComplete)).toBe(false);

      const adminId = await insertAccount(db, { role: 'admin', email: 'ir-admin@example.test' });
      const memberId = await insertAccount(db, {
        role: 'member',
        email: 'ir-analyst@example.test',
      });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'triage', 'read'] };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['triage', 'read'] };
      const reader = tokenActor(randomUUID(), ['read']);

      const [c1] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, written_by_kind)
        values ('Northwind edge compromise', 'critical', 'open', 'system')
        returning id`;
      const [c2] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, written_by_kind)
        values ('Secondary review', 'high', 'open', 'system')
        returning id`;

      const [acct] = await db<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, enabled)
        values ('gcp', 'acme-prod', 'Acme Prod', 'production', true)
        returning id`;
      const [res] = await db<{ id: string }[]>`
        insert into cloud_resources (
          cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure
        )
        values (
          ${acct!.id}::uuid, 'gcp', 'vm_instance',
          '//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-01',
          'app-01', 'us-central1-a', 'public'
        )
        returning id`;
      await db`
        insert into cloud_resource_metadata (
          cloud_resource_id, cloud_project, trust_level, owner_team, resource_group, environment, patch_status
        )
        values (
          ${res!.id}::uuid, 'acme-prod', 'tl1', 'platform-eng', 'app-fleet-cos', 'production', 'outdated'
        )`;

      // 1. Evidence preservation rejects extreme future date 9999-12-31, tracks 48h urgent expiry.
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'cases.preservation_upsert', {
          case_id: c1!.id,
          source_kind: 'cdn_logs',
          source_ref: 'edge-cdn:northwind-live',
          retention_expires_at: '9999-12-31T00:00:00.000Z',
        }),
        'invalid_input'
      );

      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.preservation_upsert',
        {
          case_id: c1!.id,
          source_kind: 'cloud_audit_logs',
          source_ref: 'acme-prod:audit-14d',
          window_start: '2026-12-15T00:00:00.000Z',
          window_end: '2026-12-28T00:00:00.000Z',
          retention_expires_at: '2026-12-29T12:00:00.000Z',
          status: 'requested',
        }
      );
      const presList = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'cases.preservation_list',
        { case_id: c1!.id }
      )) as {
        expiring_soon_count: number;
        items: { expiring_soon: boolean; hours_until_expiry: number }[];
      };
      expect(presList.expiring_soon_count).toBe(1);
      expect(presList.items[0]?.expiring_soon).toBe(true);
      expect(presList.items[0]?.hours_until_expiry).toBe(24);

      // 2. Two cases holding the same resource must NOT double-count held_resources in fleet_patch_status
      //    and must surface on maintenance_window_simulate.
      const hold1 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.asset_hold_place',
        {
          case_id: c1!.id,
          cloud_resource_id: res!.id,
          hold_kind: 'no_reboot',
          reason: 'Preserve volatile memory and host disk before scheduled reboot',
        }
      )) as { id: string; resource_group: { text: string } | null };
      expect(hold1.resource_group?.text).toBe('app-fleet-cos');

      await invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'cases.asset_hold_place', {
        case_id: c2!.id,
        resource_uid:
          '//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-01',
        hold_kind: 'snapshot_required',
        reason: 'Wait for disk snapshot verification',
      });

      const patchStatus = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'inventory.fleet_patch_status',
        { cloud_project: 'acme-prod' }
      )) as { held_resources: number; total_resources: number };
      expect(patchStatus.total_resources).toBe(1);
      expect(patchStatus.held_resources).toBe(1);

      await invokeWith(
        ALL,
        { ...ctxFor(db, admin), now: () => NOW },
        'inventory.rollout_profile_upsert',
        {
          group_key: 'app-fleet-cos',
          owner_team: 'platform-eng',
          trust_level: 'tl1',
          update_mechanism: 'cos_inplace_reboot',
          requires_maintenance_window: true,
          unit_count: 4,
          parallelism_limit: 2,
          unit_duration_minutes: 15,
          prep_overhead_minutes: 10,
          open_patchable_cves: 12,
        }
      );
      const sim = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'inventory.maintenance_window_simulate',
        { window_minutes: [60], owner_team: 'platform-eng' }
      )) as {
        held_resources_count: number;
        held_resource_uids: { untrusted: true; text: string }[];
        held_groups: { untrusted: true; text: string }[];
      };
      expect(sim.held_resources_count).toBe(1);
      expect(sim.held_resource_uids[0]?.untrusted).toBe(true);
      expect(sim.held_groups.map((g) => g.text)).toEqual(['app-fleet-cos']);

      // 3. Ordered credential containment blocks out-of-order completion for non-admin,
      //    and allows explicit admin override or ordered completion.
      const step1 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_upsert',
        {
          case_id: c1!.id,
          step_order: 1,
          phase: 'preserve_evidence',
          title: 'Snapshot host disks and archive audit logs',
        }
      )) as { id: string };
      const step2 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_upsert',
        {
          case_id: c1!.id,
          step_order: 2,
          phase: 'revoke_root_identity',
          title: 'Block compromised node certificate at Vault PKI',
          target_ref: 'cert:app-01-node',
          credential_expires_at: '2031-01-01T00:00:00.000Z',
          depends_on_step_id: step1.id,
        }
      )) as { id: string };
      const step3 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_upsert',
        {
          case_id: c1!.id,
          step_order: 3,
          phase: 'revoke_derived_tokens',
          title: 'Revoke short-lived Vault session tokens',
          depends_on_step_id: step2.id,
        }
      )) as { id: string };

      // Completing step 2 while step 1 is pending is refused without override.
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_complete',
          {
            id: step2.id,
          }
        ),
        'conflict'
      );
      // Non-admin cannot override dependency ordering.
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_complete',
          {
            id: step2.id,
            override_reason: 'Attempted non-admin override',
          }
        ),
        'forbidden'
      );
      // Completing in order succeeds cleanly.
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_complete',
        {
          id: step1.id,
          completion_note: 'Disk snapshots READY',
        }
      );
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_complete',
        {
          id: step2.id,
          completion_note: 'Certificate CRL published',
        }
      );
      const plan = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'cases.containment_plan_get',
        { case_id: c1!.id }
      )) as {
        ready_step_ids: string[];
        blocked_step_ids: string[];
        phase_order_warnings: string[];
      };
      expect(plan.ready_step_ids).toEqual([step3.id]);
      expect(plan.blocked_step_ids).toEqual([]);
      expect(plan.phase_order_warnings).toEqual([]);

      // 4. Closing a case blocks new holds, yet STILL allows releasing an existing hold!
      await db`update cases set status = 'closed' where id = ${c1!.id}::uuid`;
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'cases.asset_hold_place', {
          case_id: c1!.id,
          resource_uid: 'other-uid',
          reason: 'Should be blocked on closed case',
        }),
        'conflict'
      );
      const released = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.asset_hold_release',
        {
          id: hold1.id,
          release_reason: 'Evidence exported and verified; safe for scheduled reboot',
        }
      )) as { released_at: Date | null };
      expect(released.released_at).not.toBeNull();
    }));

  it('blocks skip bypasses, finalized-step edits, cycle dependencies, token un-verify, cross-account hold bleed, and concurrent deadlocks', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin', email: 'sec-admin@example.test' });
      const memberId = await insertAccount(db, {
        role: 'member',
        email: 'sec-member@example.test',
      });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'triage', 'read'] };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['triage', 'read'] };
      const triageToken = tokenActor(randomUUID(), ['triage', 'read']);

      const [c1] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, written_by_kind)
        values ('Concurrency and edge case verification', 'critical', 'open', 'system')
        returning id`;

      // 1. Preservation: verified item cannot be downgraded by an API token; past-expiry item can
      // move to expired or verified; passing null clears optional fields while omitting preserves them.
      const expiresSoon = new Date(NOW.getTime() + 2 * 3600_000).toISOString();
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.preservation_upsert',
        {
          case_id: c1!.id,
          source_kind: 'cdn_logs',
          source_ref: 'edge-cluster-a',
          retention_expires_at: expiresSoon,
          status: 'verified',
          archive_ref: 'gs://forensics-archive/edge-a.tar.gz',
          notes: 'Initial archive',
        }
      );
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, triageToken), now: () => NOW },
          'cases.preservation_upsert',
          {
            case_id: c1!.id,
            source_kind: 'cdn_logs',
            source_ref: 'edge-cluster-a',
            retention_expires_at: expiresSoon,
            status: 'preserved',
          }
        ),
        'forbidden'
      );
      const cleared = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.preservation_upsert',
        {
          case_id: c1!.id,
          source_kind: 'cdn_logs',
          source_ref: 'edge-cluster-a',
          retention_expires_at: expiresSoon,
          status: 'verified',
          notes: null,
        }
      )) as { archive_ref: { text: string } | null; notes: { text: string } | null };
      expect(cleared.archive_ref?.text).toBe('gs://forensics-archive/edge-a.tar.gz');
      expect(cleared.notes).toBeNull();

      // Transition a past-due requested preservation to expired after retention_expires_at passes.
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.preservation_upsert',
        {
          case_id: c1!.id,
          source_kind: 'idp_logs',
          source_ref: 'tenant-auth-logs',
          retention_expires_at: expiresSoon,
          status: 'requested',
        }
      );
      const afterExpiry = new Date(NOW.getTime() + 4 * 3600_000);
      const markedExpired = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => afterExpiry },
        'cases.preservation_upsert',
        {
          case_id: c1!.id,
          source_kind: 'idp_logs',
          source_ref: 'tenant-auth-logs',
          retention_expires_at: expiresSoon,
          status: 'expired',
        }
      )) as { status: string };
      expect(markedExpired.status).toBe('expired');

      // 2. Cross-account identical resource_uid isolation + maintenance-window simulation exclusion + expired hold replacement.
      const [acctA] = await db<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, enabled)
        values ('gcp', 'proj-alpha', 'Alpha', 'production', true) returning id`;
      const [acctB] = await db<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, enabled)
        values ('gcp', 'proj-beta', 'Beta', 'production', true) returning id`;
      const [resA] = await db<{ id: string }[]>`
        insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name, exposure)
        values (${acctA!.id}::uuid, 'gcp', 'vm_instance', 'shared-app-01', 'app-01', 'public') returning id`;
      const [resB] = await db<{ id: string }[]>`
        insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name, exposure)
        values (${acctB!.id}::uuid, 'gcp', 'vm_instance', 'shared-app-01', 'app-01', 'public') returning id`;
      await db`
        insert into cloud_resource_metadata (cloud_resource_id, cloud_project, trust_level, owner_team, resource_group, environment, patch_status)
        values
          (${resA!.id}::uuid, 'proj-alpha', 'tl1', 'team-alpha', 'grp-alpha', 'production', 'outdated'),
          (${resB!.id}::uuid, 'proj-beta', 'tl1', 'team-beta', 'grp-beta', 'production', 'outdated')`;
      await db`
        insert into rollout_profiles (
          group_key, owner_team, trust_level, update_mechanism, requires_maintenance_window,
          impact_scope, unit_count, parallelism_limit, unit_duration_minutes, prep_overhead_minutes,
          open_patchable_cves, active
        )
        values
          ('grp-alpha', 'team-alpha', 'tl1', 'cos_inplace_reboot', true, 'site_serving_degraded', 2, 2, 15, 5, 4, true),
          ('grp-beta', 'team-beta', 'tl1', 'cos_inplace_reboot', true, 'site_serving_degraded', 2, 2, 15, 5, 2, true)`;

      const shortExpiry = new Date(NOW.getTime() + 3600_000).toISOString();
      await invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'cases.asset_hold_place', {
        case_id: c1!.id,
        cloud_resource_id: resA!.id,
        hold_kind: 'no_reboot',
        reason: 'Alpha host under forensic capture',
        expires_at: shortExpiry,
      });
      const alphaStatus = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'inventory.fleet_patch_status',
        { cloud_project: 'proj-alpha' }
      )) as { held_resources: number };
      const betaStatus = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'inventory.fleet_patch_status',
        { cloud_project: 'proj-beta' }
      )) as { held_resources: number };
      expect(alphaStatus.held_resources).toBe(1);
      expect(betaStatus.held_resources).toBe(0);

      // Held group grp-alpha is withheld from fitting even in a 120-minute window; grp-beta still fits.
      const sim = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'inventory.maintenance_window_simulate',
        { window_minutes: [120] }
      )) as {
        held_resources_count: number;
        held_groups: { text: string }[];
        scenarios: { services_fit: number; total_services: number; unpatched_groups: string[] }[];
      };
      expect(sim.held_resources_count).toBe(1);
      expect(sim.held_groups.map((g) => g.text)).toEqual(['grp-alpha']);
      expect(sim.scenarios[0]).toMatchObject({
        services_fit: 1,
        total_services: 2,
        unpatched_groups: ['grp-alpha'],
      });

      // After shortExpiry passes, placing a replacement hold supersedes the expired row cleanly.
      const replacement = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => afterExpiry },
        'cases.asset_hold_place',
        {
          case_id: c1!.id,
          cloud_resource_id: resA!.id,
          hold_kind: 'no_reboot',
          reason: 'Extended forensic hold after initial expiry',
          expires_at: new Date(afterExpiry.getTime() + 24 * 3600_000).toISOString(),
        }
      )) as { id: string; released_at: Date | null };
      expect(replacement.released_at).toBeNull();

      // 3. Containment: past credential_expires_at allowed; cycle rejected; non-admin skip rejected;
      // skipped prerequisite still requires admin override; finalized step cannot be overwritten.
      const s1 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_upsert',
        {
          case_id: c1!.id,
          step_order: 1,
          phase: 'preserve_evidence',
          title: 'Catalog expired token before rotation',
          credential_expires_at: new Date(NOW.getTime() - 3600_000).toISOString(),
        }
      )) as { id: string };
      const s2 = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.containment_step_upsert',
        {
          case_id: c1!.id,
          step_order: 2,
          phase: 'revoke_root_identity',
          title: 'Revoke compromised root cert',
          depends_on_step_id: s1.id,
        }
      )) as { id: string };
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_upsert',
          {
            case_id: c1!.id,
            step_order: 1,
            phase: 'preserve_evidence',
            title: 'Cycle back to s2',
            depends_on_step_id: s2.id,
          }
        ),
        'invalid_input'
      );
      // Non-admin cannot skip step 1 (with or without override_reason).
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_complete',
          {
            id: s1.id,
            status: 'skipped',
          }
        ),
        'conflict'
      );
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_complete',
          {
            id: s1.id,
            status: 'skipped',
            override_reason: 'Non-admin attempt to skip prerequisite',
          }
        ),
        'forbidden'
      );
      // Admin skips s1; s2 remains blocked until admin supplies override_reason.
      await invokeWith(
        ALL,
        { ...ctxFor(db, admin), now: () => NOW },
        'cases.containment_step_complete',
        {
          id: s1.id,
          status: 'skipped',
          override_reason: 'Immutable archive already captured by upstream collector',
        }
      );
      await expectCode(
        invokeWith(
          ALL,
          { ...ctxFor(db, member), now: () => NOW },
          'cases.containment_step_complete',
          {
            id: s2.id,
            status: 'completed',
          }
        ),
        'conflict'
      );
      // Finalized step s1 cannot be mutated by upsert.
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, admin), now: () => NOW }, 'cases.containment_step_upsert', {
          case_id: c1!.id,
          step_order: 1,
          phase: 'verify',
          title: 'Rewrite completed audit record',
        }),
        'conflict'
      );

      // 4. Multi-connection concurrency: simultaneous containment upserts/completions and hold
      // releases on the same case must serialize on the parent case lock with zero 40P01 deadlocks.
      const concurrentSteps = await Promise.all(
        Array.from({ length: 6 }, (_, i) =>
          invokeWith(
            ALL,
            { ...ctxFor(db, admin), now: () => NOW },
            'cases.containment_step_upsert',
            {
              case_id: c1!.id,
              step_order: 10 + i,
              phase: 'verify',
              title: `Concurrent verification step ${i}`,
            }
          )
        )
      );
      const stepIds = (concurrentSteps as { id: string }[]).map((s) => s.id);
      const settled = await Promise.allSettled([
        ...stepIds.map((id) =>
          invokeWith(
            ALL,
            { ...ctxFor(db, admin), now: () => NOW },
            'cases.containment_step_complete',
            {
              id,
              status: 'completed',
            }
          )
        ),
        ...stepIds.map((id, i) =>
          invokeWith(
            ALL,
            { ...ctxFor(db, admin), now: () => NOW },
            'cases.containment_step_upsert',
            {
              case_id: c1!.id,
              step_order: 20 + i,
              phase: 'verify',
              title: `Parallel upsert ${i} for ${id.slice(0, 8)}`,
            }
          )
        ),
        invokeWith(
          ALL,
          { ...ctxFor(db, admin), now: () => afterExpiry },
          'cases.asset_hold_release',
          {
            id: replacement.id,
            release_reason: 'Concurrent hold release check',
          }
        ),
      ]);
      const unexpectedFailures = settled.filter((r) => r.status === 'rejected');
      expect(unexpectedFailures).toEqual([]);
    }));

  it('keeps a held group out of the window when owner_team is set and the resource is not tagged with it', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member } = await openCase(db);
      const [acct] = await db<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, enabled)
        values ('gcp', 'acme-prod', 'Acme Cloud', 'production', true) returning id`;
      const [other] = await db<{ id: string }[]>`
        insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name)
        values (${acct!.id}::uuid, 'gcp', 'vm_instance', 'ledger-api-01', 'ledger-api-01')
        returning id`;
      await db`
        insert into cloud_resource_metadata (cloud_resource_id, cloud_project, owner_team, resource_group)
        values (${other!.id}::uuid, 'acme-prod', 'data-eng', 'ledger-api')`;
      await db`
        insert into rollout_profiles (group_key, owner_team, update_mechanism, unit_duration_minutes)
        values ('ledger-web', 'platform-eng', 'cos_inplace_reboot', 10),
               ('ledger-api', 'platform-eng', 'cos_inplace_reboot', 10),
               ('ledger-batch', 'platform-eng', 'cos_inplace_reboot', 10),
               ('billing', 'data-eng', 'cos_inplace_reboot', 10)`;
      // One host the inventory does not know, one tagged with another team, one in another team's group.
      for (const hold of [
        { resource_uid: 'ledger-web-01', resource_group: 'ledger-web' },
        { cloud_resource_id: other!.id },
        { resource_uid: 'billing-01', resource_group: 'billing' },
      ])
        await call(db, member, 'cases.asset_hold_place', {
          case_id: caseId,
          reason: 'Disk capture in progress',
          ...hold,
        });

      const sim = await call<{
        held_resources_count: number;
        held_resource_uids: { text: string }[];
        held_groups: { text: string }[];
        scenarios: { services_fit: number; total_services: number; unpatched_groups: string[] }[];
      }>(db, member, 'inventory.maintenance_window_simulate', {
        window_minutes: [60],
        owner_team: 'platform-eng',
      });
      expect(sim.scenarios[0]).toMatchObject({
        services_fit: 1,
        total_services: 3,
        unpatched_groups: ['ledger-api', 'ledger-web'],
      });
      expect(sim.held_groups.map((g) => g.text)).toEqual(['ledger-api', 'ledger-web']);
      expect(sim.held_resource_uids.map((u) => u.text)).toEqual(['ledger-api-01', 'ledger-web-01']);
      expect(sim.held_resources_count).toBe(2);

      // fleet_patch_status counts held resources among the resources it counts, filter or not.
      const status = (input: object) =>
        call<{ held_resources: number; total_resources: number }>(
          db,
          member,
          'inventory.fleet_patch_status',
          input
        );
      expect(await status({})).toMatchObject({ held_resources: 1, total_resources: 1 });
      expect(await status({ owner_team: 'data-eng' })).toMatchObject({
        held_resources: 1,
        total_resources: 1,
      });
      expect(await status({ owner_team: 'platform-eng' })).toMatchObject({
        held_resources: 0,
        total_resources: 0,
      });
    }));

  it('holds the group a held host moved to as well as the one its hold recorded', () =>
    withRuntimeTestDb(async (db) => {
      const { addHost, hold, simulate } = await ledgerFleet(db);
      const host = await addHost('ledger-api-01');
      await hold({ cloud_resource_id: host });
      await db`
        update cloud_resource_metadata set resource_group = 'ledger-batch'
        where cloud_resource_id = ${host}::uuid`;
      const both = ['ledger-api', 'ledger-batch'];
      expect(await simulate()).toEqual({ held: 1, groups: both, unpatched: both });
      expect(await simulate('platform-eng')).toEqual({ held: 1, groups: both, unpatched: both });
    }));

  it('keeps a hold whose group name differs from inventory, with or without owner_team', () =>
    withRuntimeTestDb(async (db) => {
      const { addHost, hold, simulate } = await ledgerFleet(db);
      await hold({
        cloud_resource_id: await addHost('ledger-api-01'),
        resource_group: 'Ledger API hosts',
      });
      const held = {
        held: 1,
        groups: ['Ledger API hosts', 'ledger-api'],
        unpatched: ['ledger-api'],
      };
      expect(await simulate('platform-eng')).toEqual(held);
      expect(await simulate()).toEqual(held);
    }));

  it('counts every active hold the filters match, not only the returned page', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member } = await openCase(db);
      const at = (hours: number) => new Date(NOW.getTime() + hours * HOUR);
      const place = (uid: string, now: Date, expires_at?: string) =>
        call<{ id: string }>(
          db,
          member,
          'cases.asset_hold_place',
          { case_id: caseId, resource_uid: uid, reason: 'Disk capture in progress', expires_at },
          now
        );
      await place('ledger-01', at(-9));
      await place('ledger-02', at(-8));
      await place('ledger-03', at(-7));
      await place('ledger-04', at(-3), at(-1).toISOString());
      const released = await place('ledger-05', at(-2));
      await call(db, member, 'cases.asset_hold_release', {
        id: released.id,
        release_reason: 'Evidence exported',
      });

      const list = async (input: object) => {
        const page = await call<{
          active_count: number;
          items: { resource_uid: { text: string } }[];
        }>(db, member, 'cases.asset_holds_list', input);
        return [page.active_count, page.items.map((item) => item.resource_uid.text)];
      };
      expect(await list({ limit: 1 })).toEqual([3, ['ledger-03']]);
      expect(await list({ limit: 1, active_only: false })).toEqual([3, ['ledger-05']]);
      expect(await list({ limit: 1, case_id: caseId })).toEqual([3, ['ledger-03']]);
      expect(await list({ resource_uid: 'ledger-02' })).toEqual([1, ['ledger-02']]);
      expect(await list({ resource_uid: 'ledger-04', active_only: false })).toEqual([
        0,
        ['ledger-04'],
      ]);
      expect(await list({ hold_kind: 'no_delete' })).toEqual([0, []]);
    }));

  it('keeps the stored status and verifier when a preservation update omits status', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member, memberId, admin } = await openCase(db);
      const token = tokenActor(randomUUID(), ['triage', 'read']);
      const item = {
        case_id: caseId,
        source_kind: 'cdn_logs',
        source_ref: 'edge.example.com',
        retention_expires_at: new Date(NOW.getTime() + 48 * HOUR).toISOString(),
      };
      type Saved = { status: string; verified_by: string | null; verified_at: Date | null };
      expect(await call<Saved>(db, member, 'cases.preservation_upsert', item)).toMatchObject({
        status: 'requested',
        verified_by: null,
      });
      expect(
        await call<Saved>(db, token, 'cases.preservation_upsert', { ...item, status: 'preserved' })
      ).toMatchObject({ status: 'preserved' });
      expect(
        await call<Saved>(db, token, 'cases.preservation_upsert', { ...item, notes: 'Copied' })
      ).toMatchObject({ status: 'preserved', verified_by: null });

      await call(db, member, 'cases.preservation_upsert', { ...item, status: 'verified' });
      const later = new Date(NOW.getTime() + HOUR);
      expect(
        await call<Saved>(
          db,
          admin,
          'cases.preservation_upsert',
          { ...item, notes: 'Second copy' },
          later
        )
      ).toMatchObject({ status: 'verified', verified_by: memberId, verified_at: NOW });

      // Keeping the verifier must not let a token rewrite what that person verified.
      await expectCode(
        call(db, token, 'cases.preservation_upsert', { ...item, archive_ref: 'gs://other/copy' }),
        'forbidden'
      );
      expect(
        await call<Saved>(db, member, 'cases.preservation_upsert', { ...item, status: 'requested' })
      ).toMatchObject({ status: 'requested', verified_by: null, verified_at: null });
    }));

  it('refuses to change verified evidence unless someone states its status again', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member, memberId, admin } = await openCase(db);
      const item = {
        case_id: caseId,
        source_kind: 'cdn_logs',
        source_ref: 'edge.example.com',
        retention_expires_at: new Date(NOW.getTime() + 48 * HOUR).toISOString(),
      };
      const evidence = {
        archive_ref: 'gs://acme-evidence/edge.tar.gz',
        sha256_digest: 'a'.repeat(64),
        window_start: new Date(NOW.getTime() - 4 * HOUR).toISOString(),
        window_end: new Date(NOW.getTime() - 2 * HOUR).toISOString(),
      };
      const save = (actor: Actor, change: object, now = NOW) =>
        call<{ status: string; verified_by: string | null; verified_at: Date | null }>(
          db,
          actor,
          'cases.preservation_upsert',
          { ...item, ...change },
          now
        );
      await save(member, { ...evidence, status: 'verified' });
      const stored = await db`select * from case_evidence_preservations`;
      const later = new Date(NOW.getTime() + HOUR);

      for (const change of [
        { archive_ref: 'gs://acme-evidence/other.tar.gz' },
        { archive_ref: null },
        { sha256_digest: 'b'.repeat(64) },
        { sha256_digest: null },
        { window_start: new Date(NOW.getTime() - 3 * HOUR).toISOString() },
        { window_end: null },
      ])
        await expectCode(save(admin, change, later), 'conflict');
      expect(await db`select * from case_evidence_preservations`).toEqual(stored);

      // The same values and a new deadline are not a change to what was verified.
      const deadline = new Date(NOW.getTime() + 72 * HOUR).toISOString();
      expect(
        await save(admin, { ...evidence, retention_expires_at: deadline }, later)
      ).toMatchObject({ status: 'verified', verified_by: memberId, verified_at: NOW });

      const adminId = admin.kind === 'account' ? admin.id : '';
      expect(
        await save(admin, { sha256_digest: 'b'.repeat(64), status: 'verified' }, later)
      ).toMatchObject({ verified_by: adminId, verified_at: later });
      expect(
        await save(member, { sha256_digest: 'c'.repeat(64), status: 'preserved' }, later)
      ).toMatchObject({ status: 'preserved', verified_by: null, verified_at: null });
    }));

  it('keeps omitted containment fields and refuses a non-administrator prerequisite change', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member, admin } = await openCase(db);
      type Step = {
        id: string;
        title: { text: string };
        target_ref: { text: string } | null;
        credential_expires_at: Date | null;
        depends_on_step_id: string | null;
      };
      const upsert = (actor: Actor, step: object) =>
        call<Step>(db, actor, 'cases.containment_step_upsert', { case_id: caseId, ...step });
      const first = await upsert(member, {
        step_order: 1,
        phase: 'preserve_evidence',
        title: 'Snapshot disks',
      });
      const other = await upsert(member, {
        step_order: 2,
        phase: 'preserve_evidence',
        title: 'Export audit logs',
      });
      const root = { step_order: 3, phase: 'revoke_root_identity', title: 'Revoke node cert' };
      const second = await upsert(member, {
        ...root,
        target_ref: 'cert:ledger-01',
        credential_expires_at: '2027-06-01T00:00:00.000Z',
        depends_on_step_id: first.id,
      });

      // Fixing a title keeps the prerequisite, so the step still cannot be completed early.
      const retitled = await upsert(member, { ...root, title: 'Revoke node certificate' });
      await expectCode(
        call(db, member, 'cases.containment_step_complete', { id: second.id }),
        'conflict'
      );
      expect(retitled).toMatchObject({
        id: second.id,
        title: { text: 'Revoke node certificate' },
        target_ref: { text: 'cert:ledger-01' },
        credential_expires_at: new Date('2027-06-01T00:00:00.000Z'),
        depends_on_step_id: first.id,
      });

      // Neither can the prerequisite be removed or swapped, while restating it changes nothing.
      await expectCode(upsert(member, { ...root, depends_on_step_id: null }), 'conflict');
      await expectCode(upsert(member, { ...root, depends_on_step_id: other.id }), 'conflict');
      await upsert(member, { ...root, depends_on_step_id: first.id });
      expect(await upsert(admin, { ...root, depends_on_step_id: other.id })).toMatchObject({
        depends_on_step_id: other.id,
      });

      // A skipped prerequisite is not complete either. A completed one no longer gates anything.
      await call(db, admin, 'cases.containment_step_complete', {
        id: other.id,
        status: 'skipped',
        override_reason: 'Logs already archived',
      });
      await expectCode(upsert(member, { ...root, depends_on_step_id: null }), 'conflict');
      await call(db, member, 'cases.containment_step_complete', { id: first.id });
      await upsert(admin, { ...root, depends_on_step_id: first.id });
      expect(
        await upsert(member, {
          ...root,
          target_ref: null,
          credential_expires_at: null,
          depends_on_step_id: null,
        })
      ).toMatchObject({ target_ref: null, credential_expires_at: null, depends_on_step_id: null });
    }));

  it('counts every expiring preservation item and lists open requests before finished ones', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member } = await openCase(db);
      const add = (ref: string, status: string, hours: number) => db`
        insert into case_evidence_preservations
          (case_id, source_kind, source_ref, retention_expires_at, status, created_at)
        values (${caseId}::uuid, 'other', ${ref}, ${new Date(NOW.getTime() + hours * HOUR)},
                ${status}, ${new Date(NOW.getTime() - 90 * 24 * HOUR)})`;
      await add('finished-old', 'preserved', -48);
      await add('finished-older', 'expired', -72);
      await add('open-first', 'requested', 10);
      await add('open-second', 'requested', 71);
      // Two minutes past the 72 hour line: rounding to a tenth of an hour must not count it.
      await add('open-later', 'requested', 72 + 2 / 60);
      type List = {
        expiring_soon_count: number;
        items: { source_ref: { text: string }; expiring_soon: boolean }[];
      };
      const list = (input: object) =>
        call<List>(db, member, 'cases.preservation_list', { case_id: caseId, ...input });

      const page = await list({ limit: 1 });
      expect([page.expiring_soon_count, page.items.map((i) => i.source_ref.text)]).toEqual([
        2,
        ['open-first'],
      ]);

      const all = await list({});
      expect(all.items.map((i) => [i.source_ref.text, i.expiring_soon])).toEqual([
        ['open-first', true],
        ['open-second', true],
        ['open-later', false],
        ['finished-older', false],
        ['finished-old', false],
      ]);
      expect(all.expiring_soon_count).toBe(2);
      expect((await list({ status: 'preserved' })).expiring_soon_count).toBe(0);
      expect((await list({ expiring_within_hours: 24 })).expiring_soon_count).toBe(1);
    }));

  it('reminds each open case once about evidence that its source is about to delete', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, member } = await openCase(db);
      const at = (hours: number) => new Date(NOW.getTime() + hours * HOUR);
      const track = (ref: string, hours: number, more: object = {}) =>
        call(db, member, 'cases.preservation_upsert', {
          case_id: caseId,
          source_kind: 'cdn_logs',
          source_ref: ref,
          retention_expires_at: at(hours).toISOString(),
          ...more,
        });
      const reminders = async () => ({
        notes: (
          await db<{ author_kind: string; body: string }[]>`
            select author_kind, body from case_notes where case_id = ${caseId}::uuid
            order by created_at, id`
        ).map(({ author_kind, body }) => [
          author_kind,
          ...['edge\n eu', 'edge us', 'kept-elsewhere', 'later'].filter((ref) =>
            body.includes(ref.replace(/\s+/, ' '))
          ),
        ]),
        notices: (
          await db<{ total: number }[]>`
            select count(*)::int as total from inbox_notices
            where kind = 'workflow' and subject = 'case' and subject_id = ${caseId}::uuid
              and severity = 'high'`
        )[0]!.total,
      });

      await track('edge\n eu', 71);
      await track('edge us', 10);
      await track('kept-elsewhere', 10, { status: 'preserved', archive_ref: 'archive/ledger-1' });
      await track('later', 90);
      await processWorkflow(db, NOW);
      const first = [['system', 'edge\n eu', 'edge us']];
      expect(await reminders()).toEqual({ notes: first, notices: 1 });
      await processWorkflow(db, at(1));
      expect(await reminders()).toEqual({ notes: first, notices: 1 });

      // The next item enters the three days. A new deadline needs a new reminder too.
      await track('edge us', 40);
      await processWorkflow(db, at(20));
      const second = [...first, ['system', 'edge us', 'later']];
      expect(await reminders()).toEqual({ notes: second, notices: 2 });

      // Nothing can be saved after the deadline, and a closed case is finished.
      await track('edge us', 42);
      await processWorkflow(db, at(43));
      await track('edge us', 60);
      await db`update cases set status = 'closed', closed_at = ${NOW} where id = ${caseId}::uuid`;
      await processWorkflow(db, at(44));
      expect(await reminders()).toEqual({ notes: second, notices: 2 });
    }));

  it('still sends the reminder when the case cannot hold another note', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId } = await openCase(db);
      await db`
        insert into case_notes (case_id, author_kind, body)
        select ${caseId}::uuid, 'system', 'Synthetic note' from generate_series(1, 1000)`;
      await db`
        insert into case_evidence_preservations
          (case_id, source_kind, source_ref, retention_expires_at, created_at)
        select ${caseId}::uuid, 'other', 'item ' || n, ${new Date(NOW.getTime() + HOUR)},
               ${new Date(NOW.getTime() - HOUR)} from generate_series(1, 30) n`;
      await processWorkflow(db, NOW);
      const [sent] = await db`
        select count(*)::int as notices from inbox_notices
        where kind = 'workflow' and subject_id = ${caseId}::uuid`;
      expect(sent).toEqual({ notices: 1 });
    }));
});
