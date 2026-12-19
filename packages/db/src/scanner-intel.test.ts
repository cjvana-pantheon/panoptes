import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { withEmptyTestDb, withRuntimeTestDb } from './testing.js';

const STEP = '0059_scanner_intel_supply_images.sql';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-scanner-intel-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe('intel, supply and image storage', () => {
  it('enforces table constraints, grants narrow deletion, and enriches pending event addresses', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('lantern/shop', '/srv/git/shop.git', ${['main']})
        returning id`;
      const [item] = await app<{ id: string }[]>`
        insert into intel_items (key, title, review_state)
        values ('GHSA-1111-2222-3333', 'Sample flaw', 'matched')
        returning id`;
      await app`
        insert into intel_matches (repo_id, intel_item_id, ecosystem, package, state)
        values (${repo!.id}, ${item!.id}, 'npm', 'left-pad', 'open')`;
      await app`
        insert into intel_signals (cve, kev, exploit_sources)
        values ('CVE-2026-0001', true, ${['exploit_db', 'nuclei_templates']}::text[])`;
      await expect(
        app`insert into intel_signals (cve, exploit_sources)
          values ('CVE-2026-0002', ${['unknown_source']}::text[])`
      ).rejects.toMatchObject({ code: '23514' });

      // Refreshable tables permit DELETE for panoptes_app; cached history tables do not.
      await app`insert into eol_cycles (product, cycle) values ('nodejs', '20')`;
      await app`delete from eol_cycles where product = 'nodejs'`;
      await app`delete from intel_matches where repo_id = ${repo!.id}`;
      await app`
        insert into image_refs (reference, checked_at, outcome, digest)
        values ('docker.io/library/node:20', now(), 'ok', ${'sha256:' + 'a'.repeat(64)})`;
      await app`delete from image_refs where reference = 'docker.io/library/node:20'`;

      for (const table of [
        'intel_items',
        'intel_signals',
        'registry_versions',
        'supply_seen',
        'release_notes',
        'image_digests',
      ]) {
        await expect(app`delete from ${app(table)} where false`, table).rejects.toMatchObject({
          code: '42501',
        });
      }

      // Address refresh tables allow panoptes_app replace and enrich_event_addresses fills pending rows.
      await app`insert into address_ranges (first_ip, last_ip, country, asn, asn_name)
        values ('192.0.2.0', '192.0.2.255', 'US', 64512, 'Example Net')`;
      await app`insert into address_list_entries (source, network, list)
        values ('tor_exit', '192.0.2.10/32', 'tor_exit')`;
      await app`insert into address_sources (source, last_run_at, last_outcome, last_ok_at)
        values ('iptoasn', now(), 'ok', now())`;
      await app`insert into events (ingest_key, source, actor_kind, at, action, outcome, ip)
        values ('e-pending', 'app', 'user', now(), 'sign_in', 'success', '192.0.2.10')`;
      await app`insert into events (ingest_key, source, actor_kind, at, action, outcome, ip, ip_truncated_at)
        values ('e-cut', 'app', 'user', now(), 'sign_in', 'success', '192.0.2.0/24', now())`;
      const [enriched] = await app<{ enriched: number; not_enrichable: number }[]>`
        select * from enrich_event_addresses(100)`;
      expect(enriched).toEqual({ enriched: 1, not_enrichable: 1 });
      const [event] = await app<
        {
          country: string | null;
          asn: number | null;
          asn_name: string | null;
          address_lists: string[];
          intel_at: Date | null;
        }[]
      >`select country, asn, asn_name, address_lists, intel_at from events where ingest_key = 'e-pending'`;
      expect(event).toMatchObject({
        country: 'US',
        asn: 64512,
        asn_name: 'Example Net',
        address_lists: ['tor_exit'],
      });
      expect(event?.intel_at).toBeInstanceOf(Date);
      await app`delete from address_ranges`;
      await app`delete from address_list_entries where source = 'tor_exit'`;

      // Removing a watched repository cascades cleanly through intel_matches and supply_seen.
      await app`
        insert into intel_matches (repo_id, intel_item_id, ecosystem, package, state)
        values (${repo!.id}, ${item!.id}, 'npm', 'left-pad', 'open')`;
      await app`
        insert into supply_seen (repo_id, ecosystem, package, version, first_seen_at)
        values (${repo!.id}, 'npm', 'left-pad', '1.3.0', now())`;
      await app`delete from repos where id = ${repo!.id}`;
      expect(await app`select 1 from intel_matches where repo_id = ${repo!.id}`).toEqual([]);
      expect(await app`select 1 from supply_seen where repo_id = ${repo!.id}`).toEqual([]);
    }));

  it('upgrades atomically from 0057 and rolls back cleanly if a later step fails', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (directory) => {
        for (const name of await readdir(MIGRATIONS_DIR))
          if (name.endsWith('.sql') && name < '0059_')
            await writeFile(join(directory, name), await readFile(join(MIGRATIONS_DIR, name)));
        await migrate(owner, directory);

        await writeFile(join(directory, STEP), await readFile(join(MIGRATIONS_DIR, STEP)));
        const bad = join(directory, '0060_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, directory)).rejects.toThrow(
          'Failed to apply 0060_rollback_test.sql'
        );
        expect(await owner`select to_regclass('public.intel_items') as t`).toEqual([{ t: null }]);
        await rm(bad);

        expect(await migrate(owner, directory)).toEqual([STEP]);
        expect(await migrate(owner, directory)).toEqual([]);
      });
    }));
});
