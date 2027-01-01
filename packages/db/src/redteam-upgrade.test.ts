import { copyFile, mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { withEmptyTestDb } from './testing.js';

it('upgrades the already-shipped nightly migration prefix without rewriting its history', () =>
  withEmptyTestDb(async (owner) => {
    const directory = await mkdtemp(join(tmpdir(), 'panoptes-redteam-upgrade-'));
    try {
      const names = (await readdir(MIGRATIONS_DIR)).filter((name) => name.endsWith('.sql')).sort();
      const boundary = names.indexOf('0101_internal_red_team.sql');
      expect(boundary).toBeGreaterThan(0);
      const installed = names.slice(0, boundary);
      expect(installed.at(-1)).toBe('0100_network_flow_and_vault_sources.sql');
      await Promise.all(
        installed.map((name) => copyFile(join(MIGRATIONS_DIR, name), join(directory, name)))
      );
      expect(await migrate(owner, directory)).toEqual(installed);
      const before =
        await owner`select name, sha256, applied_at from schema_migrations order by name`;
      await owner`insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
        values ('Northwind Ledger upgrade', 'Acme Cloud', 'gray_box', 'example.test')`;
      expect(await migrate(owner)).toEqual(names.slice(boundary));
      expect(
        await owner`select name, sha256, applied_at from schema_migrations order by name limit ${boundary}`
      ).toEqual(before);
      expect(await owner`select title from pentest_engagements`).toEqual([
        { title: 'Northwind Ledger upgrade' },
      ]);
      expect(await owner`select to_regclass('public.redteam_workflows')::text as relation`).toEqual(
        [{ relation: 'redteam_workflows' }]
      );
      expect(await migrate(owner)).toEqual([]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }));

it('removes legacy authorization fragments on upgrade and refuses new fragment previews', () =>
  withEmptyTestDb(async (owner) => {
    const directory = await mkdtemp(join(tmpdir(), 'panoptes-principal-preview-upgrade-'));
    try {
      const names = (await readdir(MIGRATIONS_DIR)).filter((name) => name.endsWith('.sql')).sort();
      const boundary = names.indexOf('0107_redteam_principal_previews.sql');
      expect(boundary).toBeGreaterThan(0);
      await Promise.all(
        names
          .slice(0, boundary)
          .map((name) => copyFile(join(MIGRATIONS_DIR, name), join(directory, name)))
      );
      await migrate(owner, directory);
      const [engagement] = await owner<{ id: string }[]>`insert into pentest_engagements
        (title,vendor_or_team,methodology,scope_summary)
        values ('Northwind Ledger preview upgrade','Acme Cloud','gray_box','example.test') returning id`;
      const [workflow] = await owner<{ id: string }[]>`insert into redteam_workflows
        (engagement_id,name,mode,environment)
        values (${engagement!.id},'Synthetic preview upgrade','internal','local') returning id`;
      await owner`insert into redteam_principals
        (workflow_id,name,role,tenant,authorization_iv,authorization_ciphertext,
         authorization_auth_tag,authorization_masked,authorization_fingerprint)
        values (${workflow!.id},'synthetic-principal','user','northwind',
          decode(repeat('00',12),'hex'),decode('01','hex'),decode(repeat('00',16),'hex'),
          '****ab',repeat('a',64))`;
      expect(await migrate(owner)).toEqual(names.slice(boundary));
      expect(await owner`select authorization_masked from redteam_principals`).toEqual([
        { authorization_masked: 'Configured' },
      ]);
      await expect(
        owner`update redteam_principals set authorization_masked='****ab'`
      ).rejects.toMatchObject({ code: '23514' });
      expect(
        await owner`select octet_length(authorization_ciphertext) as size from redteam_principals`
      ).toEqual([{ size: 1 }]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }));
