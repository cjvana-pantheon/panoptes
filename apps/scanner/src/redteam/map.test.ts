import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { importOpenApiDocuments } from './map.js';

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
});
