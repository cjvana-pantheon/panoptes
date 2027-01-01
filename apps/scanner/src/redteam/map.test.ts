import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import type { Job } from '@panoptes/core';
import type { FetchedBranch } from '../inventory/git.js';
import type { JobContext } from '../loop.js';
import { importOpenApiDocuments, queueAutomaticWork, redteamMap } from './map.js';
import { importOpenApiSurface, MAX_OPENAPI_SURFACES } from '../dogfood/surface.js';

const COMMIT_A = 'a'.repeat(40);
const COMMIT_B = 'b'.repeat(40);
const COMMIT_C = 'c'.repeat(40);

function mapJob(workflowId: string): Job {
  return {
    payload: { text: JSON.stringify({ workflow_id: workflowId }) },
  } as unknown as Job;
}

function mapContext(db: Sql): JobContext {
  return { db, signal: new AbortController().signal, heartbeat: () => Promise.resolve() };
}

function fakeFetch(commit: string): FetchedBranch {
  const body = JSON.stringify({
    openapi: '3.0.0',
    info: { title: 'Northwind Ledger', version: '1.0.0' },
    servers: [{ url: 'https://example.test' }],
    paths: {
      '/old-source': {
        get: { responses: { '200': { description: 'Synthetic old source' } } },
      },
    },
  });
  const data = Buffer.from(body);
  const oid = '1'.repeat(40);
  return {
    commit,
    files: [{ path: 'openapi.json', oid, size: data.byteLength }],
    read: () => Promise.resolve(data),
    readBlobs: async (_oids, _maxBytes, onBlob) => {
      await onBlob(oid, data);
    },
    checkout: () => Promise.resolve(),
    cleanup: () => Promise.resolve(),
  };
}

async function seedSourceWorkflow(owner: Sql) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic stale map', 'Example', 'gray_box', 'example.test') returning id`;
  await owner`
    insert into repos (name, url, branches, enabled)
    values ('demo/api-service', 'https://example.test/repo', array['main'], true)`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, source_repo, source_branch, source_commit,
       write_acknowledged, execution_mode, auto_advance, stage)
    values (${engagement!.id}, 'Stale map', 'internal', 'local', 'demo/api-service', 'main',
      ${COMMIT_A}, true, 'scans', false, 'mapping') returning id`;
  return workflow!.id;
}

describe('red-team deterministic source mapping', () => {
  it('bounds OpenAPI expansion before operation input allocation', () => {
    let allocations = 0;
    const operation = {
      get requestBody() {
        allocations += 1;
        return { content: { 'application/json': { schema: { type: 'string' } } } };
      },
    };
    const result = importOpenApiSurface(
      {
        openapi: '3.0.0',
        servers: Array.from({ length: 100 }, (_, i) => ({ url: `https://host-${i}.example.test` })),
        paths: { '/first': { get: operation }, '/second': { get: operation } },
      },
      [],
      { maxSurfaces: 3 }
    );
    expect(result.surfaces).toHaveLength(3);
    expect(allocations).toBe(1);
    expect(result.stats.truncated).toBe(true);
  });

  it('bounds nested OpenAPI metadata before copying it across servers', () => {
    let schemas = 0;
    const parameters = Array.from({ length: 1000 }, (_, index) => ({
      name: `field-${index}`,
      in: 'header',
      get schema() {
        schemas += 1;
        return { type: 'string' };
      },
    }));
    Object.defineProperty(parameters, 100, {
      get() {
        throw new Error('parameter budget bypassed');
      },
    });
    const tags = Array.from({ length: 1000 }, (_, index) => `tag-${index}`);
    Object.defineProperty(tags, 40, {
      get() {
        throw new Error('tag budget bypassed');
      },
    });
    const document = {
      openapi: '3.0.0',
      servers: [{ url: 'https://first.example.test' }, { url: 'https://second.example.test' }],
      security: Array.from({ length: 1000 }, (_, index) => ({ [`scheme-${index}`]: [] })),
      paths: { '/bounded': { get: { parameters, tags } } },
    };
    const result = importOpenApiSurface(document, [], {
      maxInputs: 100,
      maxTags: 40,
      maxSchemes: 40,
    });
    expect(result.surfaces).toHaveLength(2);
    expect(schemas).toBe(100);
    for (const entry of result.surfaces) {
      expect(entry.inputs).toHaveLength(100);
      expect(entry.tags).toHaveLength(40);
      expect(entry.securitySchemes).toHaveLength(40);
    }
    expect(result.stats.truncated).toBe(true);
    const generic = importOpenApiSurface(
      {
        openapi: '3.0.0',
        paths: {
          '/full': {
            get: {
              parameters: Array.from({ length: 150 }, (_, index) => ({
                name: `field-${index}`,
                in: 'query',
              })),
              tags: Array.from({ length: 50 }, (_, index) => `tag-${index}`),
            },
          },
        },
      },
      []
    );
    expect(generic.surfaces[0]?.inputs).toHaveLength(150);
    expect(generic.surfaces[0]?.tags).toHaveLength(51);
    expect(generic.stats.truncated).toBe(false);
  });

  it('bounds OpenAPI body fields, required arrays and overlong locations honestly', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-map-nested-'));
    try {
      const properties = Object.fromEntries(
        Array.from({ length: 150 }, (_, index) => [`body-${index}`, { type: 'string' }])
      );
      await writeFile(
        join(directory, 'openapi.json'),
        JSON.stringify({
          openapi: '3.0.0',
          paths: {
            '/body': {
              post: {
                summary: 'Synthetic report note. '.repeat(300),
                requestBody: {
                  content: {
                    'application/json': {
                      schema: { type: 'object', properties, required: Object.keys(properties) },
                    },
                  },
                },
              },
            },
            [`/${'x'.repeat(2500)}`]: { get: {} },
          },
        })
      );
      const result = await importOpenApiDocuments(
        directory,
        '00000000-0000-4000-8000-000000000001',
        null,
        new Date().toISOString()
      );
      expect(result.entries).toHaveLength(1);
      expect(result.entries[0]?.value.params).toHaveLength(100);
      expect(String(result.entries[0]?.value.note)).toHaveLength(4000);
      expect(result.truncated).toBe(true);
      expect(result.skipped).toBeGreaterThan(0);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('applies one OpenAPI expansion cap across source documents', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-map-bound-'));
    try {
      const paths = Object.fromEntries(
        Array.from({ length: MAX_OPENAPI_SURFACES + 1 }, (_, i) => [`/route-${i}`, { get: {} }])
      );
      await writeFile(join(directory, 'openapi.json'), JSON.stringify({ openapi: '3.0.0', paths }));
      const result = await importOpenApiDocuments(
        directory,
        '00000000-0000-4000-8000-000000000001',
        null,
        new Date().toISOString()
      );
      expect(result.entries).toHaveLength(MAX_OPENAPI_SURFACES);
      expect(result.truncated).toBe(true);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('imports a synthetic OpenAPI route without executing repository code', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-map-'));
    try {
      await writeFile(
        join(directory, 'openapi.json'),
        JSON.stringify({
          openapi: '3.0.0',
          info: { title: 'Northwind Ledger', version: '1.0.0' },
          servers: [{ url: 'https://example.test' }],
          paths: {
            '/invoices/{id}': {
              get: {
                operationId: 'getInvoice',
                parameters: [
                  { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
                ],
                responses: { '200': { description: 'Synthetic invoice' } },
              },
            },
          },
        })
      );
      const result = await importOpenApiDocuments(
        directory,
        '00000000-0000-4000-8000-000000000001',
        'https://example.test',
        new Date().toISOString()
      );
      expect(
        result.entries.some(
          (entry) =>
            entry.value.kind === 'route' && String(entry.value.location).includes('/invoices/{id}')
        )
      ).toBe(true);
      expect(result.skipped).toBe(0);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('preserves declared OpenAPI protocols across workflow base URLs', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-map-protocol-'));
    const document = (server: string) =>
      JSON.stringify({
        openapi: '3.0.0',
        info: { title: 'Northwind Ledger', version: '1.0.0' },
        servers: [{ url: server }],
        paths: {
          '/invoices/{id}': {
            get: {
              operationId: 'getInvoice',
              responses: { '200': { description: 'Synthetic invoice' } },
            },
          },
        },
      });
    try {
      await writeFile(join(directory, 'openapi.json'), document('http://example.test'));
      const http = await importOpenApiDocuments(
        directory,
        '00000000-0000-4000-8000-000000000001',
        'https://workflow.example',
        new Date().toISOString()
      );
      expect(http.entries.find((entry) => entry.value.kind === 'route')?.value.location).toBe(
        'http://example.test/invoices/{id}'
      );
      await writeFile(join(directory, 'openapi.json'), document('https://example.test:443'));
      const https = await importOpenApiDocuments(
        directory,
        '00000000-0000-4000-8000-000000000002',
        'http://workflow.example',
        new Date().toISOString()
      );
      expect(https.entries.find((entry) => entry.value.kind === 'route')?.value.location).toBe(
        'https://example.test/invoices/{id}'
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('publishes collected source entries and provenance together', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      await owner`
        update redteam_workflows set execution_mode = 'agents', auto_advance = true
        where id = ${workflowId}`;
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-publish-'));
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: () => Promise.resolve(fakeFetch(COMMIT_A)),
        });
        expect(await handler(mapJob(workflowId), mapContext(scanner))).toMatchObject({
          mapped: 1,
          agent: true,
        });
        expect(await scanner`select kind from scan_jobs`).toEqual([{ kind: 'redteam.agent' }]);
        expect(
          await scanner`select source_commit, stage from redteam_workflows where id = ${workflowId}`
        ).toEqual([{ source_commit: COMMIT_A, stage: 'planned' }]);
        const surfaces = await scanner<{ location: string }[]>`
          select location from redteam_surfaces where workflow_id = ${workflowId}`;
        expect(surfaces).toHaveLength(1);
        expect(surfaces[0]?.location).toContain('/old-source');
        expect(
          await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
        ).toHaveLength(1);
        expect(
          await scanner`select id from redteam_checks where workflow_id = ${workflowId}`
        ).not.toEqual([]);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('publishes no mapped state after the job is cancelled during cleanup', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-cancel-'));
      const controller = new AbortController();
      const source = fakeFetch(COMMIT_A);
      source.cleanup = () => {
        controller.abort();
        return Promise.resolve();
      };
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: () => Promise.resolve(source),
        });
        await expect(
          handler(mapJob(workflowId), { ...mapContext(scanner), signal: controller.signal })
        ).rejects.toThrow();
        expect(
          await scanner`select id from redteam_surfaces where workflow_id = ${workflowId}`
        ).toHaveLength(0);
        expect(
          await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
        ).toHaveLength(0);
        expect(await scanner`select id from scan_jobs`).toHaveLength(0);
        expect(await scanner`select stage from redteam_workflows where id = ${workflowId}`).toEqual(
          [{ stage: 'mapping' }]
        );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not publish a stale source snapshot after a newer pin', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-stale-'));
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: async () => {
            await owner`
              update redteam_workflows set source_commit = ${COMMIT_B}, summary = 'newer pin'
              where id = ${workflowId}`;
            return fakeFetch(COMMIT_A);
          },
        });
        expect(await handler(mapJob(workflowId), mapContext(scanner))).toMatchObject({
          mapped: 0,
          reason: 'obsolete',
        });
        expect(
          await scanner`select source_commit, stage, summary from redteam_workflows where id = ${workflowId}`
        ).toEqual([{ source_commit: COMMIT_B, stage: 'mapping', summary: 'newer pin' }]);
        expect(
          await scanner`select id from redteam_surfaces where workflow_id = ${workflowId}`
        ).toEqual([]);
        expect(
          await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
        ).toEqual([]);
        expect(
          await scanner`select id from redteam_checks where workflow_id = ${workflowId}`
        ).toEqual([]);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not publish after the watched repository changes', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-repo-stale-'));
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: async () => {
            await owner`
              update repos set url = 'https://example.test/changed', branches = array['main', 'staging']
              where name = 'demo/api-service'`;
            return fakeFetch(COMMIT_A);
          },
        });
        expect(await handler(mapJob(workflowId), mapContext(scanner))).toMatchObject({
          mapped: 0,
          reason: 'obsolete',
        });
        expect(
          await scanner`select source_commit, stage from redteam_workflows where id = ${workflowId}`
        ).toEqual([{ source_commit: COMMIT_A, stage: 'mapping' }]);
        expect(
          await scanner`select id from redteam_surfaces where workflow_id = ${workflowId}`
        ).toEqual([]);
        expect(
          await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
        ).toEqual([]);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not publish after the watched repository is removed', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-repo-removed-'));
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: async () => {
            await owner`delete from repos where name = 'demo/api-service'`;
            return fakeFetch(COMMIT_A);
          },
        });
        expect(await handler(mapJob(workflowId), mapContext(scanner))).toMatchObject({
          mapped: 0,
          reason: 'obsolete',
        });
        expect(
          await scanner`select source_commit, stage from redteam_workflows where id = ${workflowId}`
        ).toEqual([{ source_commit: COMMIT_A, stage: 'mapping' }]);
        expect(
          await scanner`select id from redteam_surfaces where workflow_id = ${workflowId}`
        ).toEqual([]);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not let a stale pin-mismatch failure overwrite a newer workflow', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedSourceWorkflow(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-map-stale-failure-'));
      try {
        const handler = redteamMap({
          scratchDir: directory,
          fetchBranch: async () => {
            await owner`
              update redteam_workflows set source_commit = ${COMMIT_B}, summary = 'newer pin'
              where id = ${workflowId}`;
            return fakeFetch(COMMIT_C);
          },
        });
        expect(await handler(mapJob(workflowId), mapContext(scanner))).toMatchObject({
          mapped: 0,
          reason: 'obsolete',
        });
        expect(
          await scanner`select source_commit, stage, summary from redteam_workflows where id = ${workflowId}`
        ).toEqual([{ source_commit: COMMIT_B, stage: 'mapping', summary: 'newer pin' }]);
        expect(
          await scanner`select id from redteam_surfaces where workflow_id = ${workflowId}`
        ).toEqual([]);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('rolls back an agent run when job enqueue fails and recovers on retry', () =>
    withScannerTestDb(async (scanner, owner) => {
      const [engagement] = await owner<{ id: string }[]>`
        insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
        values ('Synthetic map queue', 'Example', 'gray_box', 'example.test') returning id`;
      const [workflow] = await owner<{ id: string }[]>`
        insert into redteam_workflows
          (engagement_id, name, mode, environment, execution_mode)
        values (${engagement!.id}, 'Map queue', 'internal', 'local', 'agents') returning id`;
      const workflowId = workflow!.id;
      const at = new Date('2026-12-05T12:00:00.000Z');
      await owner`
        create function fail_redteam_agent_enqueue() returns trigger language plpgsql as $$
        begin
          if new.kind = 'redteam.agent' then
            raise exception 'synthetic enqueue failure';
          end if;
          return new;
        end $$`;
      await owner`
        create trigger fail_redteam_agent_enqueue before insert on scan_jobs
        for each row execute function fail_redteam_agent_enqueue()`;
      await expect(queueAutomaticWork(owner, workflowId, 'agents', at)).rejects.toThrow(
        'synthetic enqueue failure'
      );
      expect(
        await owner`select id from redteam_agent_runs where workflow_id = ${workflowId}`
      ).toEqual([]);
      await owner`drop trigger fail_redteam_agent_enqueue on scan_jobs`;
      await owner`drop function fail_redteam_agent_enqueue()`;
      expect(await queueAutomaticWork(owner, workflowId, 'agents', at)).toEqual({
        test: false,
        agent: true,
      });
      const [run] = await scanner<{ id: string }[]>`
        select id from redteam_agent_runs where workflow_id = ${workflowId}`;
      expect(run).toBeDefined();
      expect(
        await owner`select id from scan_jobs where dedupe_key = ${`redteam:agent:${run!.id}`}`
      ).toHaveLength(1);
      expect(await queueAutomaticWork(owner, workflowId, 'agents', at)).toEqual({
        test: false,
        agent: false,
      });
      expect(
        await owner`select id from redteam_agent_runs where workflow_id = ${workflowId}`
      ).toHaveLength(1);
    }));
});
