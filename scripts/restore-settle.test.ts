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
  }));
