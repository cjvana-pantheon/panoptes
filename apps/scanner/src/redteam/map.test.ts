import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { withScannerTestDb } from '@panoptes/db';
import { importOpenApiDocuments, queueAutomaticWork } from './map.js';

describe('red-team deterministic source mapping', () => {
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
