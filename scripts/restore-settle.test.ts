import { cp, mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MIGRATIONS_DIR, migrate, withEmptyTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { settle } from './restore.mjs';

it('ends in-flight work in an archive from before the fleet inventory, and in a current one', () =>
  withEmptyTestDb(async (owner) => {
    const older = await mkdtemp(join(tmpdir(), 'desk-restore-'));
    try {
      for (const name of await readdir(MIGRATIONS_DIR)) {
        if (name.endsWith('.sql') && name < '0084_') {
          await cp(join(MIGRATIONS_DIR, name), join(older, name));
        }
      }
      await migrate(owner, older);
    } finally {
      await rm(older, { recursive: true, force: true });
    }
    expect(await owner`select to_regclass('public.rescan_requests') as found`).toEqual([
      { found: null },
    ]);
    await owner`insert into jobs (kind, state, claimed_by, claimed_at, heartbeat_at)
      values ('detections.evaluate', 'claimed', 'system/old-worker', now(), now())`;
    await owner.unsafe(settle).simple();
    expect(await owner`select state from jobs`).toEqual([{ state: 'queued' }]);

    await migrate(owner);
    await owner`insert into rescan_requests
      (trigger_source, resource_group, status, requested_by_kind)
      values ('manual', 'edge', 'running', 'system'), ('manual', 'core', 'queued', 'system')`;
    await owner`insert into provider_feeds
      (source, provider, label, configured, created_at, next_attempt_at, lease_id,
       inventory_lease_id, inventory_next_at, inventory_retry_at)
      values ('provider-gcp-0123456789abcdef', 'gcp', 'Prod', true, now(), now(),
              gen_random_uuid(), gen_random_uuid(), now(), now())`;
    await owner.unsafe(settle).simple();
    expect(
      await owner`select resource_group, status, completed_at is not null as ended, reason
        from rescan_requests order by 1`
    ).toEqual([
      { resource_group: 'core', status: 'queued', ended: false, reason: null },
      {
        resource_group: 'edge',
        status: 'failed',
        ended: true,
        reason: 'Interrupted: the installation was restored from a backup.',
      },
    ]);
    expect(
      await owner`select configured, lease_id, inventory_lease_id, inventory_next_at,
          inventory_retry_at from provider_feeds`
    ).toEqual([
      {
        configured: false,
        lease_id: null,
        inventory_lease_id: null,
        inventory_next_at: null,
        inventory_retry_at: null,
      },
    ]);

    const [policy] = await owner<{ id: string }[]>`
      insert into ticketing_sync_policies
        (name, project_key, enabled, mode, approved_config_hash, approved_at, lease_id,
         lease_expires_at, next_run_at, jira_accounts)
      values ('Northwind Ledger', 'SEC', true, 'live', ${'a'.repeat(64)}, now(),
              gen_random_uuid(), now(), now(), '{"account-1":"2026-01-01T00:00:00Z"}')
      returning id`;
    for (const [index, state] of ['creating', 'open'].entries()) {
      await owner`insert into ticketing_sync_links
        (policy_id, group_key, group_label, marker, site_url, project_key, external_issue_key,
         state, original_severity, last_synced_at)
        values (${policy!.id}, ${String(index).repeat(64)}, 'edge',
                ${`panoptes-${String(index).repeat(24)}`}, 'https://acme.atlassian.net', 'SEC',
                ${state === 'open' ? 'SEC-100' : null}, ${state}, 'high', now())`;
    }
    await owner.unsafe(settle).simple();
    expect(
      await owner`select enabled, mode, approved_config_hash, approved_at, lease_id,
          lease_expires_at, next_run_at,
          (jira_accounts->>'account-1')::timestamptz > now() - interval '1 hour' as known_until_now
          from ticketing_sync_policies`
    ).toEqual([
      {
        enabled: false,
        mode: 'preview',
        approved_config_hash: null,
        approved_at: null,
        lease_id: null,
        lease_expires_at: null,
        next_run_at: null,
        known_until_now: true,
      },
    ]);
    expect(
      await owner`select state, last_synced_at from ticketing_sync_links order by group_key`
    ).toEqual([
      { state: 'create_unknown', last_synced_at: null },
      { state: 'open', last_synced_at: null },
    ]);
  }));

it('reconciles interrupted red-team model bounds without double-charging a workflow', () =>
  withEmptyTestDb(async (owner) => {
    await migrate(owner);
    const [engagement] = await owner<{ id: string }[]>`
      insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
      values ('Synthetic restore', 'Example', 'gray_box', 'example.test') returning id`;
    const [workflow] = await owner<{ id: string }[]>`
      insert into redteam_workflows (engagement_id, name, mode, environment, spent_micros)
      values (${engagement!.id}, 'Restore workflow', 'internal', 'local', 300) returning id`;
    const runs: Record<string, string> = {};
    for (const [role, bound] of [
      ['recon', 100],
      ['hunt', 50],
      ['verify', 75],
    ] as const) {
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, role, state, budget_bound_micros, billed_micros, started_at)
        values (${workflow!.id}, ${role}, 'running', ${bound}, ${bound}, now() - interval '1 hour')
        returning id`;
      runs[role] = run!.id;
    }
    for (const [role, state, cost] of [
      ['recon', 'reserved', null],
      ['verify', 'settled', 25],
    ] as const) {
      await owner`
        insert into model_calls
          (profile, purpose, router, requested_models, provider, state, reserved_micros,
           cost_micros, cost_source, actor_kind, reserved_at, finished_at)
        values ('investigation', ${`redteam:${runs[role]}`}, 'pinned', array['ollama/llama3.2'],
          'ollama', ${state}, ${role === 'recon' ? 100 : 75}, ${cost},
          ${cost === null ? null : 'bound'}, 'system', now() - interval '1 hour',
          ${state === 'settled' ? new Date() : null})`;
    }
    await owner.unsafe(settle).simple();
    expect(
      await owner`select role, state, billed_micros from redteam_agent_runs
        where workflow_id = ${workflow!.id} order by role`
    ).toEqual([
      { role: 'hunt', state: 'failed', billed_micros: '0' },
      { role: 'recon', state: 'failed', billed_micros: '100' },
      { role: 'verify', state: 'failed', billed_micros: '25' },
    ]);
    expect(
      await owner`select spent_micros from redteam_workflows where id = ${workflow!.id}`
    ).toEqual([{ spent_micros: '200' }]);
    expect(
      await owner`select state, cost_micros from model_calls
        where purpose = ${`redteam:${runs.recon}`}`
    ).toEqual([{ state: 'settled', cost_micros: 100 }]);
  }));

it('preserves large aggregate charges during restore without charging twice', () =>
  withEmptyTestDb(async (owner) => {
    await migrate(owner);
    const [engagement] = await owner<{ id: string }[]>`
      insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
      values ('Synthetic large restore', 'Example', 'gray_box', 'example.test') returning id`;
    const [workflow] = await owner<{ id: string }[]>`
      insert into redteam_workflows (engagement_id, name, mode, environment, spent_micros)
      values (${engagement!.id}, 'Large restore workflow', 'internal', 'local', 200) returning id`;
    const [run] = await owner<{ id: string }[]>`
      insert into redteam_agent_runs
        (workflow_id, role, state, budget_bound_micros, billed_micros, started_at)
      values (${workflow!.id}, 'recon', 'running', 100, 100, now() - interval '1 hour') returning id`;
    await owner`
      insert into model_calls
        (profile, purpose, router, requested_models, provider, state, reserved_micros,
         cost_micros, cost_source, actor_kind, reserved_at, finished_at)
      values ('investigation', ${`redteam:${run!.id}`}, 'pinned', array['ollama/llama3.2'],
        'ollama', 'settled', 100, 2000000000, 'reported', 'system', now() - interval '1 hour', now())`;
    await owner.unsafe(settle).simple();
    await owner.unsafe(settle).simple();
    expect(
      await owner`select state, billed_micros from redteam_agent_runs where id = ${run!.id}`
    ).toEqual([{ state: 'failed', billed_micros: '2000000000' }]);
    expect(
      await owner`select spent_micros from redteam_workflows where id = ${workflow!.id}`
    ).toEqual([{ spent_micros: '2000000100' }]);
    expect(
      await owner`select state, cost_micros from model_calls where purpose = ${`redteam:${run!.id}`}`
    ).toEqual([{ state: 'settled', cost_micros: 2_000_000_000 }]);
  }));
