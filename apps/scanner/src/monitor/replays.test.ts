// End-to-end replays from monitor collector rows through ingestEvents into the desk's built-in
// detection engine: verifies that mapped events satisfy eventInputSchema, ingest cleanly, and fire
// (or stay silent on) real platform rules such as invitation_volume and member_changes.

import {
  ensureDetectionRows,
  evaluateNewEvents,
  eventInputSchema,
  ingestEvents,
} from '@panoptes/capabilities';
import type { EventInput } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { logEvents, stateChanges } from './map.js';

const MINUTE = 60_000;
const U1 = '11111111-1111-4111-8111-111111111111';
const U2 = '22222222-2222-4222-8222-222222222222';
const ORG = '33333333-3333-4333-8333-333333333333';
const PROJECT = '44444444-4444-4444-8444-444444444444';
const NOW = new Date('2026-12-10T12:00:00.000Z');
const CTX = { source: 'monitor-staging', now: NOW };
const uuid = (n: number) => `a0000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

async function evaluateMapped(db: Sql, ruleKey: string, events: readonly EventInput[]) {
  const parsed = events.map((event) => eventInputSchema.parse(event));
  await db.begin(async (tx) => {
    await ensureDetectionRows(tx);
    await tx`
      update detections
      set enabled = true, enabled_at = ${NOW}::timestamptz - interval '1 day'
      where key = ${ruleKey}`;
    await ingestEvents(tx, parsed);
  });
  await evaluateNewEvents({ db, now: () => NOW });
  return db<
    {
      detection: string;
      actor_kind: string | null;
      actor_id: string | null;
      subject_key: string | null;
    }[]
  >`
    select d.key as detection, a.actor_kind, a.actor_id, a.subject_key
    from alerts a join detections d on d.id = a.detection_id
    order by d.key, a.actor_id, a.subject_key`;
}

describe('monitor replays through built-in detections', () => {
  it('fires invitation_volume when an account creates ten invitations in an hour, and stays silent for nine', () =>
    withRuntimeTestDb(async (app) => {
      const makeInvites = (count: number) =>
        Array.from({ length: count }, (_, i) => ({
          id: uuid(100 + i),
          organization_id: ORG,
          role: 'member',
          status: 'pending',
          invited_by: U1,
          created_at: new Date(NOW.getTime() - (20 - i) * MINUTE),
          expires_at: new Date(NOW.getTime() + 86_400_000),
          accepted_at: null,
        }));

      const quiet = stateChanges(CTX, 'organization_invites', new Map(), makeInvites(9), true);
      expect(quiet.events).toHaveLength(9);
      expect(await evaluateMapped(app, 'invitation_volume', quiet.events)).toEqual([]);

      // Adding the 10th invitation pushes the hour total to 10 and fires invitation_volume.
      const tenth = stateChanges(CTX, 'organization_invites', quiet.upserts, makeInvites(10), true);
      expect(tenth.events).toHaveLength(1);
      const alerts = await evaluateMapped(app, 'invitation_volume', tenth.events);
      expect(alerts).toEqual([
        { detection: 'invitation_volume', actor_kind: 'user', actor_id: U1, subject_key: null },
      ]);
    }));

  it('fires member_changes when an account adds six project members in 20 minutes', () =>
    withRuntimeTestDb(async (app) => {
      const rows = Array.from({ length: 6 }, (_, i) => ({
        id: uuid(200 + i),
        project_id: PROJECT,
        user_id: uuid(300 + i),
        role: 'editor',
        added_by: U2,
        created_at: new Date(NOW.getTime() - (10 - i) * MINUTE),
        updated_at: new Date(NOW.getTime() - (10 - i) * MINUTE),
        expires_at: null,
      }));
      const mapped = stateChanges(CTX, 'project_members', new Map(), rows, true);
      expect(mapped.events).toHaveLength(6);
      const alerts = await evaluateMapped(app, 'member_changes', mapped.events);
      expect(alerts).toEqual([
        { detection: 'member_changes', actor_kind: 'user', actor_id: U2, subject_key: null },
      ]);
    }));

  it('fires share_token_probing at 10 misses with null client_address, and stays silent at 9', () =>
    withRuntimeTestDb(async (app) => {
      const makeRows = (start: number, count: number) =>
        Array.from({ length: count }, (_, i) => ({
          id: uuid(400 + start + i),
          occurred_at: new Date(NOW.getTime() - (20 - start - i) * 15_000),
          share_family: 'budget',
          outcome: 'miss',
          token_hash_prefix: '0123456789ab',
          client_address: null,
        }));
      const quiet = logEvents(CTX, 'share_lookup_events', makeRows(0, 9));
      expect(await evaluateMapped(app, 'share_token_probing', quiet.events)).toEqual([]);

      const tenth = logEvents(CTX, 'share_lookup_events', makeRows(9, 1));
      const alerts = await evaluateMapped(app, 'share_token_probing', tenth.events);
      expect(alerts).toEqual([
        {
          detection: 'share_token_probing',
          actor_kind: null,
          actor_id: null,
          subject_key: 'share_family:budget',
        },
      ]);
    }));

  it('fires webhook_failure_burst at 5 failed/replayed Stripe deliveries, and stays silent at 4', () =>
    withRuntimeTestDb(async (app) => {
      const makeRows = (start: number, count: number) =>
        Array.from({ length: count }, (_, i) => ({
          provider: 'stripe',
          event_id: `evt_${String(start + i)}`,
          event_type: 'invoice.paid',
          status: i % 2 === 0 ? 'failed' : 'processed',
          attempts: i % 2 === 0 ? 1 : 3,
          received_at: new Date(NOW.getTime() - (10 - start - i) * MINUTE),
          processed_at: null,
          updated_at: new Date(NOW.getTime() - (10 - start - i) * MINUTE),
        }));
      const quiet = logEvents(CTX, 'webhook_receipts', makeRows(0, 4));
      expect(await evaluateMapped(app, 'webhook_failure_burst', quiet.events)).toEqual([]);

      const fifth = logEvents(CTX, 'webhook_receipts', makeRows(4, 1));
      const alerts = await evaluateMapped(app, 'webhook_failure_burst', fifth.events);
      expect(alerts).toEqual([
        {
          detection: 'webhook_failure_burst',
          actor_kind: null,
          actor_id: null,
          subject_key: 'webhook_provider:stripe',
        },
      ]);
    }));

  it('fires cron_job_modified and live_catalog_posture_drift from state-diffed catalog views', () =>
    withRuntimeTestDb(async (app) => {
      const cron = stateChanges(
        CTX,
        'cron_jobs',
        new Map(),
        [
          {
            jobid: '7',
            jobname: 'rogue_job',
            schedule: '* * * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ],
        true
      );
      expect(await evaluateMapped(app, 'cron_job_modified', cron.events)).toEqual([
        {
          detection: 'cron_job_modified',
          actor_kind: null,
          actor_id: null,
          subject_key: 'cron_job:rogue_job',
        },
      ]);

      const rls = stateChanges(
        CTX,
        'catalog_rls_status',
        new Map(),
        [
          {
            table_schema: 'public',
            table_name: 'billing_secrets',
            rls_enabled: false,
            rls_forced: false,
            policy_count: 0,
          },
        ],
        true
      );
      const definer = stateChanges(
        CTX,
        'catalog_definer_functions',
        new Map(),
        [
          {
            function_schema: 'public',
            function_name: 'admin_helper',
            identity_args: 'p_id uuid',
            has_search_path: false,
            anon_execute: false,
            authenticated_execute: true,
            public_execute: false,
          },
        ],
        true
      );
      const driftAlerts = await evaluateMapped(app, 'live_catalog_posture_drift', [
        ...rls.events,
        ...definer.events,
      ]);
      expect(driftAlerts).toEqual([
        {
          detection: 'cron_job_modified',
          actor_kind: null,
          actor_id: null,
          subject_key: 'cron_job:rogue_job',
        },
        {
          detection: 'live_catalog_posture_drift',
          actor_kind: null,
          actor_id: null,
          subject_key: 'db_function:public.admin_helper(p_id uuid)',
        },
        {
          detection: 'live_catalog_posture_drift',
          actor_kind: null,
          actor_id: null,
          subject_key: 'db_table:public.billing_secrets',
        },
      ]);
    }));

  it('fires agent_key_anomaly_burst at 15 denied/failed key_used events and ignores HTTP 200', () =>
    withRuntimeTestDb(async (app) => {
      const keyId = uuid(999);
      const makeReq = (n: number, status: number) => ({
        id: uuid(600 + n),
        agent_credential_id: keyId,
        user_id: U1,
        organization_id: ORG,
        project_id: PROJECT,
        op: 'shows.write',
        http_status: status,
        error_kind: status >= 400 ? 'forbidden' : null,
        dry_run: null,
        surface: 'mcp',
        created_at: new Date(NOW.getTime() - (20 - n) * 15_000),
      });
      const quiet = logEvents(CTX, 'agent_requests', [
        ...Array.from({ length: 14 }, (_, i) => makeReq(i, 403)),
        ...Array.from({ length: 10 }, (_, i) => makeReq(50 + i, 200)),
      ]);
      expect(await evaluateMapped(app, 'agent_key_anomaly_burst', quiet.events)).toEqual([]);

      const fifteenth = logEvents(CTX, 'agent_requests', [makeReq(14, 500)]);
      expect(await evaluateMapped(app, 'agent_key_anomaly_burst', fifteenth.events)).toEqual([
        {
          detection: 'agent_key_anomaly_burst',
          actor_kind: 'api_key',
          actor_id: keyId,
          subject_key: null,
        },
      ]);
    }));
});
