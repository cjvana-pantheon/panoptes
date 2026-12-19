import { readFileSync } from 'node:fs';
import {
  mcpToolName,
  mcpTools,
  permitsOperation,
  registry,
  scopesForRole,
} from '@panoptes/capabilities';
import { ACCOUNT_ROLES, serviceScopes } from '@panoptes/core';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { inputJsonSchema } from '../apps/api/src/request.js';
import { checkFile, outputSchema, referenceFiles } from './reference.js';

const read = (file: string) => readFileSync(new URL('../docs/' + file, import.meta.url), 'utf8');
const guide = read('operations.md');
const json = read('operations.json');
const { capabilities } = z
  .strictObject({
    version: z.literal(1),
    semantics: z.record(z.string(), z.string()),
    capabilities: z.array(z.record(z.string(), z.unknown())),
  })
  .parse(JSON.parse(json));

it('reproduces both published files byte for byte', async () => {
  for (const [file, expected] of Object.entries(await referenceFiles())) {
    await checkFile(file, expected);
  }
});

it('rejects a one-byte difference and a missing file without replacing published content', async () => {
  await expect(checkFile('operations.md', guide.slice(0, -1))).rejects.toThrow('docs:generate');
  await expect(checkFile('missing.reference', '')).rejects.toThrow('docs:generate');
  expect(read('operations.md') === guide).toBe(true);
});

it('lists every registered operation once in order with only public metadata and wire schemas', () => {
  expect(capabilities.map(({ name }) => name)).toEqual(registry.map((entry) => entry.name).sort());
  for (const entry of registry) {
    const name = mcpToolName(entry);
    const mcp = mcpTools.get(name) === entry;
    const roles = ACCOUNT_ROLES.filter((role) =>
      permitsOperation({ kind: 'account', id: '', scopes: scopesForRole(role) }, entry)
    );
    expect(
      capabilities.find((item) => item.name === entry.name),
      entry.name
    ).toEqual({
      name: entry.name,
      title: entry.title,
      description: entry.description,
      scope: entry.scope,
      write: entry.write,
      account_only: entry.accountOnly === true,
      roles,
      mcp,
      mcp_name: mcp ? name : null,
      input_schema: inputJsonSchema(entry),
      output_schema: outputSchema(entry.output),
    });
  }
});

it('matches the human tables to the same operations, access limits and MCP names', () => {
  const rows = guide
    .split('\n')
    .filter((line) => line.startsWith('| `'))
    .map((line) =>
      line
        .split('|')
        .slice(1, -1)
        .map((cell) => cell.trim().replace(/^`|`$/g, ''))
    );
  const operationRows = rows.filter(([name]) => name?.includes('.'));
  expect(operationRows).toEqual(
    capabilities.map((c) => [
      c.name,
      c.title,
      c.scope,
      c.write ? 'Yes' : 'No',
      c.account_only ? 'Yes' : 'No',
      c.mcp_name ?? 'None',
    ])
  );
  for (const scope of new Set(registry.map((c) => c.scope))) {
    const roles = ACCOUNT_ROLES.filter((role) =>
      permitsOperation(
        { kind: 'account', id: '', scopes: scopesForRole(role) },
        { name: '', scope }
      )
    );
    expect(rows).toContainEqual([
      scope,
      roles.join(', '),
      serviceScopes.some((s) => s === scope) ? 'Yes' : 'No',
    ]);
  }
  for (const area of new Set(registry.map(({ name }) => name.slice(0, name.indexOf('.'))))) {
    expect(guide).toContain(`](#${area.replaceAll('_', '-')})`);
    expect(guide.toLowerCase()).toContain(`\n## ${area.replaceAll('_', ' ')}\n`);
  }
});

it('preserves required and nullable dates as ISO strings inside the successful result', () => {
  const date = { type: 'string', format: 'date-time' };
  expect(capabilities.find((c) => c.name === 'accounts.create')?.output_schema).toMatchObject({
    properties: {
      created_at: date,
      disabled_at: { anyOf: [date, { type: 'null' }] },
    },
  });
  expect(outputSchema(z.object({ history: z.array(z.date()).optional() }))).toMatchObject({
    properties: { history: { type: 'array', items: date } },
  });
});

it('refuses to replace other unrepresentable outputs with a permissive schema', () => {
  expect(() => outputSchema(z.object({ value: z.bigint() }))).toThrow();
  expect(() => outputSchema(z.map(z.string(), z.number()))).toThrow();
});

it('omits internal fields, credential values, local paths and example records', () => {
  const reference = guide + json;
  expect(/"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(json)).toBe(false);
  expect(/panoptes_[a-zA-Z0-9]{8}_[a-zA-Z0-9]{32}|pansl_[a-zA-Z0-9]{32}/.test(reference)).toBe(
    false
  );
  expect(
    /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(reference)
  ).toBe(false);
  expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(reference)).toBe(false);
});
