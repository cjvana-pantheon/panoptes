import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { invoke } from './index.js';
import { NOW, ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000b1', ['read']);
const TRIAGER = tokenActor('00000000-0000-4000-8000-0000000000b2', ['triage']);

describe('supply.list', () => {
  it('lists cached registry metadata with filters, pagination and untrusted text markers', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('lantern/shop', '/srv/git/shop.git', ${['main']}) returning id`;
      await app`
        insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path)
        values (${repo!.id}, 'main', ${'a'.repeat(40)}, 'npm', 'dependency', 'old-pkg', '1.0.0', 'pnpm-lock.yaml'),
               (${repo!.id}, 'main', ${'a'.repeat(40)}, 'cargo', 'dependency', 'serde', '1.0.200', 'Cargo.lock')`;
      await app`
        insert into registry_versions
          (ecosystem, package, version, checked_at, outcome, deprecated, yanked, licence, publisher)
        values
          ('cargo', 'serde', '1.0.200', ${NOW}, 'ok', null, true, 'MIT', 'dtolnay'),
          ('npm', 'old-pkg', '1.0.0', ${NOW}, 'ok', 'use new-pkg', false, 'MIT', 'alice'),
          ('pypi', 'requests', '2.31.0', ${NOW}, 'ok', null, false, 'Apache-2.0', null)`;

      const pageSchema = z.object({
        items: z.array(
          z.object({
            ecosystem: z.string(),
            package: z.object({ untrusted: z.literal(true), text: z.string() }),
            version: z.object({ untrusted: z.literal(true), text: z.string() }),
            deprecated: z.object({ untrusted: z.literal(true), text: z.string() }).nullable(),
            yanked: z.boolean(),
          })
        ),
        next_cursor: z.string().nullable(),
      });

      const first = pageSchema.parse(
        await invoke(ctxFor(app, READER), 'supply.list', { limit: 2 })
      );
      expect(first.items.map((item) => item.package.text)).toEqual(['serde', 'old-pkg']);
      expect(first.next_cursor).not.toBeNull();
      const second = pageSchema.parse(
        await invoke(ctxFor(app, READER), 'supply.list', {
          limit: 2,
          cursor: first.next_cursor ?? undefined,
        })
      );
      expect(second.items.map((item) => item.package.text)).toEqual(['requests']);
      expect(second.next_cursor).toBeNull();

      const flagged = pageSchema.parse(
        await invoke(ctxFor(app, READER), 'supply.list', {
          repo: 'lantern/shop',
          flagged_only: true,
        })
      );
      expect(flagged.items.map((item) => item.package.text)).toEqual(['serde', 'old-pkg']);
      expect(flagged.items[1]?.deprecated).toEqual({ untrusted: true, text: 'use new-pkg' });

      await expectCode(invoke(ctxFor(app, TRIAGER), 'supply.list', {}), 'forbidden');
    }));

  it('paginates supply.list cleanly with long package and version names sharing prefixes', () =>
    withRuntimeTestDb(async (app) => {
      const longPkg = 'pkg-'.repeat(110); // 440 chars
      const longVer = '1.0.0-alpha.'.repeat(35); // 420 chars
      await app`
        insert into registry_versions
          (ecosystem, package, version, checked_at, outcome, deprecated, yanked, licence, publisher)
        values
          ('npm', ${longPkg + 'a'}, ${longVer + '1'}, ${NOW}, 'ok', null, false, 'MIT', null),
          ('npm', ${longPkg + 'b'}, ${longVer + '2'}, ${NOW}, 'ok', null, false, 'MIT', null),
          ('npm', ${longPkg + 'c'}, ${longVer + '3'}, ${NOW}, 'ok', null, false, 'MIT', null)`;
      const pageSchema = z.object({
        items: z.array(
          z.object({
            package: z.object({ text: z.string() }),
            version: z.object({ text: z.string() }),
          })
        ),
        next_cursor: z.string().nullable(),
      });
      const seen: string[] = [];
      let cursor: string | undefined;
      for (;;) {
        const page = pageSchema.parse(
          await invoke(ctxFor(app, READER), 'supply.list', {
            limit: 1,
            ...(cursor === undefined ? {} : { cursor }),
          })
        );
        for (const item of page.items) seen.push(`${item.package.text}@${item.version.text}`);
        if (page.next_cursor === null) break;
        expect(page.next_cursor.length).toBeLessThanOrEqual(512);
        cursor = page.next_cursor;
      }
      expect(seen.sort()).toEqual(
        [`${longPkg}a@${longVer}1`, `${longPkg}b@${longVer}2`, `${longPkg}c@${longVer}3`].sort()
      );
    }));
});
