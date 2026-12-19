// Domains for the website check: which names domains.add takes (a host name only, never an address
// or a name for local use), that adding one queues its first check on scan_jobs and adding it again
// queues no second, what domains.list reads back, that domains.remove retires the asset and keeps
// its findings, accountOnly enforcement, and how scans.launch queues surface, hosts, discovery,
// activity and catalog jobs.

import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { isCheckableDomain } from './domains.js';
import { fileFinding, invoke } from './index.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000d2', ['read']);
const RUNNER = tokenActor('00000000-0000-4000-8000-0000000000d3', ['run']);

describe('domain names', () => {
  it('takes host names and refuses addresses, schemes, paths and local names', () => {
    for (const name of ['example.com', 'www.example.com', 'a-b.co.uk', 'x1.example.org']) {
      expect({ name, ok: isCheckableDomain(name) }).toEqual({ name, ok: true });
    }
    for (const name of [
      '',
      'acme',
      '127.0.0.1',
      '10.0.0.222',
      '::1',
      '[::1]',
      'https://example.com',
      'example.com/path',
      'example.com:443',
      'user@example.com',
      'localhost',
      'app.localhost',
      'nas.local',
      'router.home.arpa',
      'svc.internal',
      'site.test',
      'site.example',
      '-bad.example.org',
      'bad-.example.org',
      'a..b.org',
      'xn--.org',
      `${'a'.repeat(64)}.org`,
      'EXAMPLE.COM',
    ]) {
      expect({ name, ok: isCheckableDomain(name) }).toEqual({ name, ok: false });
    }
  });
});

describe('domains.add, domains.list and domains.remove', () => {
  it('adds a domain once as a signed-in admin, queues its check, lists it with its findings, and removes it', () =>
    withRuntimeTestDb(async (db, owner) => {
      const adminActor: Actor = {
        kind: 'account',
        id: await insertAccount(owner),
        scopes: ['admin'],
      };
      const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: adminActor.id });
      const admin = ctxFor(db, adminActor);
      // Tokens cannot add or remove watched domains (accountOnly).
      await expectCode(
        invoke(ctxFor(db, adminToken), 'domains.add', { name: 'example.org' }),
        'forbidden'
      );

      const added = z
        .object({ name: z.string(), created: z.boolean(), check_job: z.guid() })
        .parse(await invoke(admin, 'domains.add', { name: ' Example.ORG ' }));
      expect(added).toMatchObject({ name: 'example.org', created: true });
      const again = z
        .object({ created: z.boolean(), check_job: z.guid() })
        .parse(await invoke(admin, 'domains.add', { name: 'example.org' }));
      expect(again.created).toBe(false);
      // The first check is still queued, so adding again names it instead of queuing a second.
      expect(again.check_job).toBe(added.check_job);
      const jobs = await db<{ kind: string; payload: unknown }[]>`
        select kind, payload from scan_jobs`;
      expect(jobs).toEqual([{ kind: 'surface.check', payload: { domain: 'example.org' } }]);

      for (const name of ['127.0.0.1', 'https://example.org', 'nas.local']) {
        await expectCode(invoke(admin, 'domains.add', { name }), 'invalid_input');
      }
      await expectCode(invoke(ctxFor(db, READER), 'domains.add', { name: 'b.org' }), 'forbidden');
      await expectCode(invoke(ctxFor(db, RUNNER), 'domains.add', { name: 'b.org' }), 'forbidden');

      // A finding on the domain's asset is counted on the list, by severity.
      await db`insert into assets (kind, key, name) values ('domain', 'domain:example.org', 'example.org')`;
      await db.begin((tx) =>
        fileFinding(tx, NOW, {
          source: 'posture',
          rule_id: 'surface:hsts-missing',
          asset_key: 'domain:example.org',
          title: 'No Strict-Transport-Security header',
          severity: 'medium',
          anchor: 'example.org',
        })
      );
      const listed = z
        .object({
          items: z.array(
            z.object({ name: z.string(), open_findings: z.record(z.string(), z.number()) })
          ),
        })
        .parse(await invoke(ctxFor(db, READER), 'domains.list', {}));
      expect(listed.items).toEqual([
        expect.objectContaining({ name: 'example.org', open_findings: { medium: 1 } }),
      ]);

      await expectCode(
        invoke(ctxFor(db, READER), 'domains.remove', { name: 'example.org' }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, adminToken), 'domains.remove', { name: 'example.org' }),
        'forbidden'
      );
      await invoke(admin, 'domains.remove', { name: 'example.org' });
      await expectCode(invoke(admin, 'domains.remove', { name: 'example.org' }), 'not_found');
      const asset = await db<{ retired: boolean; findings: number }[]>`
        select a.retired_at is not null as retired,
               (select count(*)::int from findings f where f.asset_id = a.id) as findings
        from assets a where a.key = 'domain:example.org'`;
      expect(asset).toEqual([{ retired: true, findings: 1 }]);
    }));
});

describe('scans.launch kinds surface, hosts, discovery, activity and catalog', () => {
  it('queues each kind with validation and names domains in scans.list', () =>
    withRuntimeTestDb(async (db, owner) => {
      const adminActor: Actor = {
        kind: 'account',
        id: await insertAccount(owner),
        scopes: ['admin'],
      };
      const admin = ctxFor(db, adminActor);
      await invoke(admin, 'repos.add', { name: 'one', url: 'https://git.example.test/repos/one' });
      await invoke(admin, 'repos.add', {
        name: 'two',
        url: 'https://git.example.test/repos/two',
        branches: ['main'],
      });
      await db`insert into domains (name, added_by_kind) values ('a.org', 'system'), ('b.org', 'system')`;
      const kinds = (launched: unknown) =>
        z
          .object({ jobs: z.array(z.object({ kind: z.string() })) })
          .parse(launched)
          .jobs.map((job) => job.kind);

      expect(kinds(await invoke(admin, 'scans.launch', { kind: 'surface' }))).toEqual([
        'surface.check',
        'surface.check',
      ]);
      expect(
        kinds(await invoke(admin, 'scans.launch', { kind: 'surface', domain: 'a.org' }))
      ).toEqual(['surface.check']);
      expect(kinds(await invoke(admin, 'scans.launch', { kind: 'hosts' }))).toEqual([
        'hosts.resolve',
      ]);
      expect(kinds(await invoke(admin, 'scans.launch', { kind: 'discovery' }))).toEqual([
        'repos.discover',
      ]);
      expect(kinds(await invoke(admin, 'scans.launch', { kind: 'activity' }))).toEqual([
        'monitor.collect',
      ]);
      expect(kinds(await invoke(admin, 'scans.launch', { kind: 'catalog' }))).toEqual([
        'monitor.catalog',
      ]);

      await expectCode(
        invoke(admin, 'scans.launch', { kind: 'surface', domain: 'c.org' }),
        'not_found'
      );
      await expectCode(
        invoke(admin, 'scans.launch', { kind: 'inventory', domain: 'a.org' }),
        'invalid_input'
      );
      for (const kind of ['surface', 'hosts', 'discovery', 'activity', 'catalog'] as const) {
        await expectCode(invoke(admin, 'scans.launch', { kind, repo: 'one' }), 'invalid_input');
      }

      // all with no repository named includes every domain; naming a repository skips domains.
      const all = kinds(await invoke(admin, 'scans.launch', { kind: 'all' }));
      expect(all.filter((kind) => kind === 'surface.check')).toHaveLength(2);
      const one = kinds(await invoke(admin, 'scans.launch', { kind: 'all', repo: 'two' }));
      expect(one.filter((kind) => kind === 'surface.check')).toHaveLength(0);

      // scans.list names each website check's domain.
      const listed = z
        .object({ items: z.array(z.object({ kind: z.string(), domain: z.string().nullable() })) })
        .parse(await invoke(ctxFor(db, READER, NOW), 'scans.list', { kind: 'surface.check' }));
      expect(new Set(listed.items.map((item) => item.domain))).toEqual(new Set(['a.org', 'b.org']));
    }));
});
