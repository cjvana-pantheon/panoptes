import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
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

const ALL = [...forensicsCapabilities, ...fleetInventoryCapabilities] as const;
const NOW = new Date('2026-12-28T12:00:00.000Z');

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
});
