import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { fileFinding } from './findings.js';
import { invoke } from './index.js';
import { childAsset, repositoryAsset } from './intake.js';
import { NOW, ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000c1', ['read']);
const TRIAGER = tokenActor('00000000-0000-4000-8000-0000000000c2', ['triage']);

describe('images.list', () => {
  it('lists resolved image references, digest inspection state and open finding counts', () =>
    withRuntimeTestDb(async (app) => {
      const digest = `sha256:${'a'.repeat(64)}`;
      await app`
        insert into image_refs (reference, checked_at, outcome, not_run_class, digest)
        values ('docker.io/library/node:20', ${NOW}, 'ok', null, ${digest}),
               ('private.example/app:1', ${NOW}, 'not_run', 'not_allowed', null)`;
      await app`
        insert into image_digests
          (digest, reference, read_at, outcome, os_id, os_version, ecosystem, layers, bytes, packages)
        values (${digest}, 'docker.io/library/node:20', ${NOW}, 'ok', 'debian', '12', 'Debian:12',
          3, 123456, ${app.json([{ name: 'libssl3', version: '3.0.14', source: 'openssl', sourceVersion: '3.0.14' }])}::jsonb)`;
      await app.begin(async (tx) => {
        const parent = await repositoryAsset(tx, 'lantern/shop', NOW);
        const child = await childAsset(
          tx,
          parent,
          {
            kind: 'container_image',
            key: 'image:lantern/shop#docker.io/library/node:20',
            name: 'docker.io/library/node:20',
          },
          NOW
        );
        await fileFinding(
          tx,
          NOW,
          {
            source: 'intel',
            rule_id: 'DEBIAN-CVE-2026-0001',
            asset_key: child.key,
            severity: 'high',
            title: 'openssl affected',
            anchor: 'Debian:12/openssl@3.0.14',
          },
          true
        );
      });

      const pageSchema = z.object({
        items: z.array(
          z.object({
            reference: z.object({ untrusted: z.literal(true), text: z.string() }),
            outcome: z.string(),
            not_run_class: z.string().nullable(),
            os_id: z.object({ untrusted: z.literal(true), text: z.string() }).nullable(),
            packages_count: z.int(),
            open_findings: z.int(),
          })
        ),
        next_cursor: z.string().nullable(),
      });

      const all = pageSchema.parse(await invoke(ctxFor(app, READER), 'images.list', {}));
      expect(all.items).toHaveLength(2);
      expect(all.items[0]).toMatchObject({
        reference: { untrusted: true, text: 'docker.io/library/node:20' },
        outcome: 'ok',
        os_id: { untrusted: true, text: 'debian' },
        packages_count: 1,
        open_findings: 1,
      });
      expect(all.items[1]).toMatchObject({
        reference: { untrusted: true, text: 'private.example/app:1' },
        outcome: 'not_run',
        not_run_class: 'not_allowed',
        packages_count: 0,
        open_findings: 0,
      });

      const byRepo = pageSchema.parse(
        await invoke(ctxFor(app, READER), 'images.list', { repo: 'lantern/shop' })
      );
      expect(byRepo.items.map((item) => item.reference.text)).toEqual([
        'docker.io/library/node:20',
      ]);

      await expectCode(invoke(ctxFor(app, TRIAGER), 'images.list', {}), 'forbidden');
    }));

  it('matches tag-and-digest pinned references to their container_image asset without cross-digest leakage', () =>
    withRuntimeTestDb(async (app) => {
      const digestA = `sha256:${'a'.repeat(64)}`;
      const digestB = `sha256:${'b'.repeat(64)}`;
      const refA = `docker.io/library/app:1@${digestA}`;
      const refB = `docker.io/library/app:1@${digestB}`;
      await app`
        insert into image_refs (reference, checked_at, outcome, not_run_class, digest)
        values (${refA}, ${NOW}, 'ok', null, ${digestA}),
               (${refB}, ${NOW}, 'ok', null, ${digestB})`;
      await app`
        insert into image_digests
          (digest, reference, read_at, outcome, os_id, os_version, ecosystem, layers, bytes, packages)
        values (${digestA}, ${refA}, ${NOW}, 'ok', 'debian', '12', 'Debian:12', 1, 100, '[]'::jsonb),
               (${digestB}, ${refB}, ${NOW}, 'ok', 'debian', '12', 'Debian:12', 1, 100, '[]'::jsonb)`;
      await app.begin(async (tx) => {
        const parent = await repositoryAsset(tx, 'lantern/shop', NOW);
        const child = await childAsset(
          tx,
          parent,
          {
            kind: 'container_image',
            key: 'image:lantern/shop#docker.io/library/app:1',
            name: 'docker.io/library/app:1',
          },
          NOW
        );
        await fileFinding(
          tx,
          NOW,
          {
            source: 'intel',
            rule_id: 'DEBIAN-CVE-2026-0001',
            asset_key: child.key,
            severity: 'high',
            title: 'openssl affected',
            anchor: 'Debian:12/openssl@3.0.14',
            location: {
              image: 'docker.io/library/app:1',
              digest: digestA,
              files: ['main:Dockerfile'],
            },
          },
          true
        );
      });
      const pageSchema = z.object({
        items: z.array(
          z.object({
            reference: z.object({ untrusted: z.literal(true), text: z.string() }),
            open_findings: z.int(),
          })
        ),
      });
      const byRepo = pageSchema.parse(
        await invoke(ctxFor(app, READER), 'images.list', { repo: 'lantern/shop' })
      );
      expect(byRepo.items).toEqual([
        { reference: { untrusted: true, text: refA }, open_findings: 1 },
        { reference: { untrusted: true, text: refB }, open_findings: 0 },
      ]);
    }));

  it('paginates images.list cleanly with 400-character references sharing a prefix', () =>
    withRuntimeTestDb(async (app) => {
      const base = 'registry.example.test/' + 'segment/'.repeat(45);
      const ref1 = (base + 'image-one:1').slice(0, 400);
      const ref2 = (base + 'image-two:2').slice(0, 400);
      const ref3 = (base + 'image-three:3').slice(0, 400);
      await app`
        insert into image_refs (reference, checked_at, outcome, not_run_class, digest)
        values (${ref1}, ${NOW}, 'not_run', 'not_allowed', null),
               (${ref2}, ${NOW}, 'not_run', 'not_allowed', null),
               (${ref3}, ${NOW}, 'not_run', 'not_allowed', null)`;
      const pageSchema = z.object({
        items: z.array(z.object({ reference: z.object({ text: z.string() }) })),
        next_cursor: z.string().nullable(),
      });
      const seen: string[] = [];
      let cursor: string | undefined;
      for (;;) {
        const page = pageSchema.parse(
          await invoke(ctxFor(app, READER), 'images.list', {
            limit: 1,
            ...(cursor === undefined ? {} : { cursor }),
          })
        );
        for (const item of page.items) seen.push(item.reference.text);
        if (page.next_cursor === null) break;
        expect(page.next_cursor.length).toBeLessThanOrEqual(512);
        cursor = page.next_cursor;
      }
      expect(seen.sort()).toEqual([ref1, ref2, ref3].sort());
    }));
});
