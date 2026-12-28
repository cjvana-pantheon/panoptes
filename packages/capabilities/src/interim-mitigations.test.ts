import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { endpointCredentialCapabilities } from './endpoint-credentials.js';
import { forensicsCapabilities } from './forensics.js';
import {
  interimMitigationCapabilities,
  mitigationsList,
  mitigationsRetire,
  mitigationsUpsert,
  mitigationsVerify,
  workflowSlaDigest,
} from './interim-mitigations.js';
import { invokeWith } from './invoke.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const ALL = [
  ...interimMitigationCapabilities,
  ...forensicsCapabilities,
  ...endpointCredentialCapabilities,
] as const;
const NOW = new Date('2026-12-28T12:00:00.000Z');

describe('time-bounded non-remediating interim mitigations and workflow SLA digest', () => {
  it('enforces 90-day expiry bound, verification, retirement, and aggregates all urgent deadlines in workflow.sla_digest', () =>
    withRuntimeTestDb(async (db) => {
      expect(exposedOverMcp(mitigationsList)).toBe(true);
      expect(exposedOverMcp(workflowSlaDigest)).toBe(true);
      expect(exposedOverMcp(mitigationsUpsert)).toBe(false);
      expect(exposedOverMcp(mitigationsVerify)).toBe(false);
      expect(exposedOverMcp(mitigationsRetire)).toBe(false);

      const memberId = await insertAccount(db, {
        role: 'member',
        email: 'mit-analyst@example.test',
      });
      const member: Actor = { kind: 'account', id: memberId, scopes: ['triage', 'run', 'read'] };
      const reader = tokenActor(randomUUID(), ['read']);

      // High default deadline is 30 days from opened_at -> opened 28 days ago is due in 2 days (due_3d).
      const [caseRow] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, written_by_kind, opened_at)
        values (
          'Northwind kernel mitigation',
          'high',
          'open',
          'system',
          ${new Date(NOW.getTime() - 28 * 24 * 60 * 60 * 1000)}
        )
        returning id`;

      // Rejects orphan mitigations with no CVE/case/finding link and rejects > 90 day expiry.
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'mitigations.upsert', {
          control_kind: 'waf_rule',
          engine: 'cloudflare',
          rule_ref: 'waf-rules#700',
          scope: 'edge:all-sites',
          expires_at: '2027-01-10T00:00:00.000Z',
        }),
        'invalid_input'
      );
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, member), now: () => NOW }, 'mitigations.upsert', {
          control_kind: 'waf_rule',
          engine: 'cloudflare',
          rule_ref: 'waf-rules#700',
          scope: 'edge:all-sites',
          cve_id: 'CVE-2026-90001',
          expires_at: '2027-06-01T00:00:00.000Z',
        }),
        'invalid_input'
      );

      // Create and verify a temporary mitigation (never closes the underlying case).
      const created = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'mitigations.upsert',
        {
          control_kind: 'seccomp_profile',
          engine: 'linux_seccomp',
          rule_ref: 'seccomp-profile#101',
          scope: 'fleet:app-nodes',
          cve_id: 'CVE-2026-90001',
          case_id: caseRow!.id,
          mode: 'dry_run',
          remediation_status: 'fix_in_progress',
          remediation_ref: 'os-upgrade:cos-125-19000-100-20',
          expires_at: '2027-01-05T12:00:00.000Z',
        }
      )) as { id: string; mode: string; remediation_status: string };
      expect(created.mode).toBe('dry_run');

      const verified = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'mitigations.verify',
        {
          id: created.id,
          mode: 'enforcing',
          verification_evidence: 'Verified EPERM on blocked syscall across 14 spot-checked hosts.',
        }
      )) as { mode: string; verified_at: Date | null };
      expect(verified.mode).toBe('enforcing');
      expect(verified.verified_at).not.toBeNull();

      // Add an expiring forensic preservation and an overdue endpoint credential case.
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'cases.preservation_upsert',
        {
          case_id: caseRow!.id,
          source_kind: 'cdn_logs',
          source_ref: 'fastly:edge-14d',
          retention_expires_at: '2026-12-29T18:00:00.000Z',
        }
      );
      await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'endpointcreds.events_ingest',
        {
          source: 'edr:northwind',
          events: [
            {
              event_id: 'digest-ev-1',
              event_kind: 'created',
              machine_key: 'laptop-99',
              path: '~/.ssh/id_ed25519',
              observed_at: '2026-12-01T00:00:00.000Z',
            },
          ],
        }
      );

      const digest = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'workflow.sla_digest',
        {}
      )) as {
        counts: {
          tickets_due_3d: number;
          preservations_expiring_72h: number;
          mitigations_unfixed_expiring_14d: number;
          endpoint_creds_overdue: number;
        };
      };
      expect(digest.counts).toMatchObject({
        tickets_due_3d: 1,
        preservations_expiring_72h: 1,
        mitigations_unfixed_expiring_14d: 1,
        endpoint_creds_overdue: 1,
      });

      // Retiring after real fix verification clears it from unfixed expiring count.
      const retired = (await invokeWith(
        ALL,
        { ...ctxFor(db, member), now: () => NOW },
        'mitigations.retire',
        {
          id: created.id,
          remediation_status: 'fix_verified',
          remediation_ref: 'os-upgrade:cos-125-19000-100-20-complete',
        }
      )) as { mode: string; remediation_status: string; retired_at: Date | null };
      expect(retired.mode).toBe('retired');
      expect(retired.remediation_status).toBe('fix_verified');
      expect(retired.retired_at).not.toBeNull();

      const afterRetire = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'workflow.sla_digest',
        {}
      )) as { counts: { mitigations_unfixed_expiring_14d: number } };
      expect(afterRetire.counts.mitigations_unfixed_expiring_14d).toBe(0);
    }));

  it('clears stale verification on material edit, blocks verifying expired or retired mitigations, and scopes sla_digest by owner_account_id', () =>
    withRuntimeTestDb(async (db) => {
      const aliceId = await insertAccount(db, { role: 'member', email: 'alice-mit@example.test' });
      const bobId = await insertAccount(db, { role: 'member', email: 'bob-mit@example.test' });
      const alice: Actor = { kind: 'account', id: aliceId, scopes: ['triage', 'run', 'read'] };
      const bob: Actor = { kind: 'account', id: bobId, scopes: ['triage', 'run', 'read'] };
      const reader = tokenActor(randomUUID(), ['read']);

      const [aliceCase] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, assignee_account_id, written_by_kind, opened_at)
        values ('Alice edge incident', 'high', 'open', ${aliceId}::uuid, 'system', ${new Date(NOW.getTime() - 28 * 24 * 60 * 60 * 1000)})
        returning id`;
      const [bobCase] = await db<{ id: string }[]>`
        insert into cases (title, severity, status, assignee_account_id, written_by_kind, opened_at)
        values ('Bob edge incident', 'high', 'open', ${bobId}::uuid, 'system', ${new Date(NOW.getTime() - 25 * 24 * 60 * 60 * 1000)})
        returning id`;

      const shortExpiry = new Date(NOW.getTime() + 5 * 24 * 60 * 60 * 1000).toISOString();
      const mitAlice = (await invokeWith(
        ALL,
        { ...ctxFor(db, alice), now: () => NOW },
        'mitigations.upsert',
        {
          control_kind: 'waf_rule',
          engine: 'cloudflare',
          rule_ref: 'waf-rules#100',
          scope: 'edge:northwind',
          cve_id: 'CVE-2026-90002',
          case_id: aliceCase!.id,
          mode: 'enforcing',
          expires_at: shortExpiry,
        }
      )) as { id: string };

      await invokeWith(ALL, { ...ctxFor(db, alice), now: () => NOW }, 'mitigations.verify', {
        id: mitAlice.id,
        mode: 'enforcing',
        verification_evidence: 'Confirmed HTTP 403 block on staging probe.',
      });

      // Material change (rule_ref changed) clears stale verification evidence.
      const edited = (await invokeWith(
        ALL,
        { ...ctxFor(db, alice), now: () => NOW },
        'mitigations.upsert',
        {
          id: mitAlice.id,
          control_kind: 'waf_rule',
          engine: 'cloudflare',
          rule_ref: 'waf-rules#101',
          scope: 'edge:northwind',
          cve_id: 'CVE-2026-90002',
          case_id: aliceCase!.id,
          mode: 'enforcing',
          expires_at: shortExpiry,
        }
      )) as { verified_at: Date | null; verification_evidence: unknown };
      expect(edited.verified_at).toBeNull();
      expect(edited.verification_evidence).toBeNull();

      // Verifying an expired mitigation fails with 409 conflict and mitigations.list flags expired: true.
      const pastExpiry = new Date(NOW.getTime() + 6 * 24 * 60 * 60 * 1000);
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, alice), now: () => pastExpiry }, 'mitigations.verify', {
          id: mitAlice.id,
          mode: 'enforcing',
          verification_evidence: 'Attempted verification after expiry',
        }),
        'conflict'
      );
      const listExpired = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => pastExpiry },
        'mitigations.list',
        { cve_id: 'CVE-2026-90002' }
      )) as { expired_count: number; items: { expired: boolean; expiring_soon: boolean }[] };
      expect(listExpired.expired_count).toBe(1);
      expect(listExpired.items[0]).toMatchObject({ expired: true, expiring_soon: false });

      // Retiring blocks both further upsert and verify.
      await invokeWith(ALL, { ...ctxFor(db, alice), now: () => NOW }, 'mitigations.retire', {
        id: mitAlice.id,
      });
      await expectCode(
        invokeWith(ALL, { ...ctxFor(db, alice), now: () => NOW }, 'mitigations.upsert', {
          id: mitAlice.id,
          control_kind: 'waf_rule',
          engine: 'cloudflare',
          rule_ref: 'waf-rules#102',
          scope: 'edge:northwind',
          cve_id: 'CVE-2026-90002',
          case_id: aliceCase!.id,
          mode: 'enforcing',
          expires_at: shortExpiry,
        }),
        'conflict'
      );

      // Owner scoping in workflow.sla_digest isolates Alice's and Bob's tickets, preservations, and mitigations.
      await invokeWith(ALL, { ...ctxFor(db, alice), now: () => NOW }, 'cases.preservation_upsert', {
        case_id: aliceCase!.id,
        source_kind: 'cdn_logs',
        source_ref: 'alice-cdn-logs',
        retention_expires_at: '2026-12-29T18:00:00.000Z',
      });
      await invokeWith(ALL, { ...ctxFor(db, bob), now: () => NOW }, 'cases.preservation_upsert', {
        case_id: bobCase!.id,
        source_kind: 'idp_logs',
        source_ref: 'bob-idp-logs',
        retention_expires_at: '2026-12-29T20:00:00.000Z',
      });
      await invokeWith(ALL, { ...ctxFor(db, bob), now: () => NOW }, 'mitigations.upsert', {
        control_kind: 'rate_limit',
        engine: 'fastly',
        rule_ref: 'edge-rl#9',
        scope: 'edge:bob',
        cve_id: 'CVE-2026-90003',
        case_id: bobCase!.id,
        mode: 'enforcing',
        expires_at: shortExpiry,
      });

      const aliceDigest = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'workflow.sla_digest',
        { owner_account_id: aliceId }
      )) as {
        scope: { owner_account_id: string | null; endpoint_creds_org_wide: boolean };
        counts: {
          tickets_due_3d: number;
          tickets_due_3d_to_7d: number;
          preservations_expiring_72h: number;
          mitigations_unfixed_expiring_14d: number;
        };
      };
      expect(aliceDigest.scope).toMatchObject({
        owner_account_id: aliceId,
        endpoint_creds_org_wide: true,
      });
      expect(aliceDigest.counts).toMatchObject({
        tickets_due_3d: 1,
        tickets_due_3d_to_7d: 0,
        preservations_expiring_72h: 1,
        mitigations_unfixed_expiring_14d: 0,
      });

      const bobDigest = (await invokeWith(
        ALL,
        { ...ctxFor(db, reader), now: () => NOW },
        'workflow.sla_digest',
        { owner_account_id: bobId }
      )) as {
        counts: {
          tickets_due_3d: number;
          tickets_due_3d_to_7d: number;
          preservations_expiring_72h: number;
          mitigations_unfixed_expiring_14d: number;
        };
      };
      expect(bobDigest.counts).toMatchObject({
        tickets_due_3d: 0,
        tickets_due_3d_to_7d: 1,
        preservations_expiring_72h: 1,
        mitigations_unfixed_expiring_14d: 1,
      });
    }));
});
