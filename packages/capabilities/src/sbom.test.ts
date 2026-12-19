// sbom.export: a CycloneDX 1.7 JSON document of what one branch's last inventory sync holds, each
// component with its package URL and scope (required for what ships, excluded for development
// only), returned whole as outside text. Real Postgres.

import { withTestDb } from '@panoptes/db';
import type { Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { invoke } from './index.js';
import { ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000f7', ['read']);
const TRIAGER = tokenActor('00000000-0000-4000-8000-0000000000f8', ['triage']);

async function seed(db: Sql): Promise<void> {
  const repos = await db<{ id: string }[]>`
    insert into repos (name, url, branches, enabled)
    values ('repo1', 'https://github.com/example/repo1.git', array['main', 'staging'], true)
    returning id`;
  const repoId = repos[0]?.id ?? '';
  const rows: [string, string, string, string, string, string, string][] = [
    ['main', 'npm', 'dependency', '@scope/pkg', '1.2.3', 'prod', 'pnpm-lock.yaml'],
    ['main', 'npm', 'dependency', 'left-pad', '1.3.0', 'dev', 'pnpm-lock.yaml'],
    ['main', 'cargo', 'dependency', 'serde', '1.0.200', 'unknown', 'Cargo.lock'],
    [
      'main',
      'github_actions',
      'action',
      'actions/checkout',
      'v6.0.1',
      'unknown',
      '.github/workflows/ci.yml',
    ],
    ['main', 'docker', 'image', 'node', '24-slim', 'unknown', 'Dockerfile'],
    ['main', 'runtime', 'runtime', 'node', '24', 'unknown', '.nvmrc'],
    ['staging', 'npm', 'dependency', 'other', '9.9.9', 'prod', 'pnpm-lock.yaml'],
  ];
  for (const [branch, ecosystem, kind, pkg, version, scope, source] of rows) {
    await db`
      insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version,
                                   source_path, attrs, synced_at, scope)
      values (${repoId}, ${branch}, 'c0ffee', ${ecosystem}, ${kind}, ${pkg}, ${version}, ${source},
              '{}'::jsonb, now(), ${scope})`;
  }
}

const outputSchema = z.object({
  repo: z.string(),
  branch: z.string(),
  commit: z.string().nullable(),
  spec_version: z.literal('1.7'),
  components: z.number(),
  document: z.object({ untrusted: z.literal(true), text: z.string() }),
});

const documentSchema = z.object({
  $schema: z.string(),
  bomFormat: z.literal('CycloneDX'),
  specVersion: z.literal('1.7'),
  serialNumber: z.string().regex(/^urn:uuid:[0-9a-f-]{36}$/),
  version: z.literal(1),
  metadata: z.object({
    timestamp: z.string(),
    component: z.object({ type: z.literal('application'), name: z.string(), version: z.string() }),
  }),
  components: z.array(
    z.object({
      type: z.string(),
      'bom-ref': z.string(),
      name: z.string(),
      version: z.string(),
      purl: z.string().optional(),
      scope: z.enum(['required', 'optional', 'excluded']).optional(),
    })
  ),
});

describe('sbom.export', () => {
  it('exports one branch as CycloneDX 1.7 with package URLs and scopes', () =>
    withTestDb(async (db) => {
      await seed(db);
      const out = outputSchema.parse(
        await invoke(ctxFor(db, READER), 'sbom.export', { repo: 'repo1', branch: 'main' })
      );
      expect([out.repo, out.branch, out.commit, out.components]).toEqual([
        'repo1',
        'main',
        'c0ffee',
        5,
      ]);
      const bom = documentSchema.parse(JSON.parse(out.document.text));
      expect(bom.$schema).toBe('http://cyclonedx.org/schema/bom-1.7.schema.json');
      expect(bom.metadata.component).toMatchObject({ name: 'repo1', version: 'c0ffee' });
      expect(bom.components.map((c) => [c.type, c.name, c.purl ?? null, c.scope ?? null])).toEqual([
        ['library', '@scope/pkg', 'pkg:npm/%40scope/pkg@1.2.3', 'required'],
        ['library', 'actions/checkout', 'pkg:github/actions/checkout@v6.0.1', null],
        ['library', 'left-pad', 'pkg:npm/left-pad@1.3.0', 'excluded'],
        ['container', 'node', 'pkg:docker/node@24-slim', null],
        ['library', 'serde', 'pkg:cargo/serde@1.0.200', null],
      ]);
      expect(new Set(bom.components.map((c) => c['bom-ref'])).size).toBe(5);
    }));

  it("carries each package's licence as its registry named it, where one was read", () =>
    withTestDb(async (db) => {
      await seed(db);
      await db`
        insert into registry_versions (ecosystem, package, version, checked_at, outcome, licence)
        values ('cargo', 'serde', '1.0.200', now(), 'ok', 'MIT OR Apache-2.0'),
               ('npm', '@scope/pkg', '1.2.3', now(), 'ok', 'Apache Software License'),
               ('npm', 'left-pad', '1.3.0', now(), 'not_run', null)`;
      const out = outputSchema.parse(
        await invoke(ctxFor(db, READER), 'sbom.export', { repo: 'repo1', branch: 'main' })
      );
      const bom = z
        .object({
          components: z.array(
            z.object({ name: z.string(), licenses: z.array(z.unknown()).optional() })
          ),
        })
        .parse(JSON.parse(out.document.text));
      expect(bom.components.map((c) => [c.name, c.licenses ?? null])).toEqual([
        ['@scope/pkg', [{ license: { name: 'Apache Software License' } }]],
        ['actions/checkout', null],
        ['left-pad', null],
        ['node', null],
        ['serde', [{ expression: 'MIT OR Apache-2.0' }]],
      ]);
    }));

  it('needs the read scope and a branch that was synced', () =>
    withTestDb(async (db) => {
      await seed(db);
      await expectCode(
        invoke(ctxFor(db, TRIAGER), 'sbom.export', { repo: 'repo1', branch: 'main' }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, READER), 'sbom.export', { repo: 'repo1', branch: 'other' }),
        'not_found'
      );
      await expectCode(
        invoke(ctxFor(db, READER), 'sbom.export', { repo: 'nope', branch: 'main' }),
        'not_found'
      );
    }));
});
