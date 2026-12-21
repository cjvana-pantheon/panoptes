import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  extractArchitectureSnapshot,
  extractSqlTablesRls,
  isNoiseOutboundDomain,
  isSensitiveEnvVarName,
} from './extract.js';

async function withTempRepo(
  files: Record<string, string>,
  run: (dir: string) => Promise<void>
): Promise<void> {
  const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-arch-extract-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      await mkdir(path.dirname(full), { recursive: true });
      await writeFile(full, content, 'utf8');
    }
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

describe('Living Architecture static snapshot extractor', () => {
  it('extracts routes, SQL tables & RLS across ordered migrations, outbound domains, MCP tools, and sensitive env names', async () => {
    await withTempRepo(
      {
        'src/routes/api.ts': `
import express from 'express';
const app = express();
const requireAuth = (req, res, next) => next();

app.get('/api/orders', requireAuth, (req, res) => {
  res.json({ ok: true });
});

app.post('/api/webhooks/inbound', (req, res) => {
  res.json({ ok: true });
});
`,
        'migrations/0001_base.sql': `
-- Comment mentioning CREATE TABLE fake_comment_table (id int);
CREATE TABLE public.orders (
  id uuid primary key
);
CREATE TABLE billing_events (
  id uuid primary key
);
CREATE TEMP TABLE scratch_calc (id int);
CREATE TABLE deprecated_cache (id int);
`,
        'migrations/0002_rls.sql': `
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_select ON public.orders FOR SELECT USING (true);
CREATE POLICY orders_insert ON orders FOR INSERT WITH CHECK (true);
CREATE POLICY billing_select ON billing_events FOR SELECT USING (true);
DROP TABLE deprecated_cache;
`,
        'migrations/0003_adjust.sql': `
DROP POLICY orders_insert ON orders;
CREATE OR REPLACE FUNCTION noop() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  -- Dollar-quoted function body must never create phantom tables:
  -- CREATE TABLE phantom_fn_table (id int);
  PERFORM 1;
END;
$$;
`,
        'src/integrations/billing.ts': `
// Docs comment https://ignored-comment.example.io should be skipped
const STRIPE = 'https://api.stripe.com/v1/charges';
const SLACK = 'https://hooks.slack.com/services/T00/B00/XXX';
const NOISE_LOCAL = 'https://localhost:8080/health';
const NOISE_EX = 'https://api.example.com/v1';
const NOISE_W3 = 'https://www.w3.org/2000/svg';
const NOISE_SCHEMA = 'https://json-schema.org/draft/2020-12/schema';
const NOISE_OOXML = 'https://schemas.openxmlformats.org/spreadsheetml/2006/main';
const NOISE_GH_DOCS = 'https://github.com/docs/security';

const apiKey = process.env.STRIPE_API_KEY || 'never-recorded-fallback-literal';
const dbUrl = Deno.env.get('DATABASE_URL');
const nodeEnv = process.env.NODE_ENV;
const authorName = process.env.AUTHOR_NAME;
export { STRIPE, SLACK, NOISE_LOCAL, NOISE_EX, NOISE_W3, NOISE_SCHEMA, NOISE_OOXML, NOISE_GH_DOCS, apiKey, dbUrl, nodeEnv, authorName };
`,
        'src/integrations/worker.py': `
import os
# Comment URL https://commented-python.org/api
WEBHOOK_SECRET = os.environ['STRIPE_WEBHOOK_SECRET']
PORT = os.getenv('PORT')
`,
        'src/native/auth.rs': `
fn load() {
  let _ = std::env::var("JWT_SIGNING_KEY");
  let _ = std::env::var("RUST_LOG");
}
`,
        'src/mcp/server.ts': `
server.registerTool('read_audit_log', { readOnlyHint: true }, async () => ({}));
server.tool('delete_tenant', { destructiveHint: true }, async () => ({}));
export const capWrite = defineCapability({
  name: 'billing.refund',
  write: true,
  handler: async () => ({}),
});
export const capRead = defineCapability({
  name: 'billing.status',
  write: false,
  handler: async () => ({}),
});
export const capAdminOnly = defineCapability({
  name: 'tokens.create',
  write: true,
  mcp: false,
  handler: async () => ({}),
});
`,
        'src/mcp/tools.py': `
@mcp.tool(readOnlyHint=True)
def list_deployments():
    return []

@mcp.tool()
async def deploy_cluster():
    return {}
`,
        'src/__tests__/fixture.test.ts': `
const TEST_URL = 'https://evil-test-only.corp.io/leak';
const TEST_KEY = process.env.TEST_ONLY_SECRET_KEY;
server.registerTool('test_only_tool', { write: true }, async () => ({}));
`,
      },
      async (dir) => {
        const snap = await extractArchitectureSnapshot(dir);

        // Routes
        expect(snap.routes).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              method: 'GET',
              path: '/api/orders',
              file: 'src/routes/api.ts',
              auth_guarded: true,
            }),
            expect.objectContaining({
              method: 'POST',
              path: '/api/webhooks/inbound',
              file: 'src/routes/api.ts',
              auth_guarded: false,
            }),
          ])
        );

        // SQL tables + RLS across all migrations
        expect(snap.tables_rls).toEqual([
          {
            table_name: 'billing_events',
            file: 'migrations/0001_base.sql',
            rls_enabled: false,
            policy_count: 1,
          },
          {
            table_name: 'orders',
            file: 'migrations/0001_base.sql',
            rls_enabled: true,
            policy_count: 1,
          },
        ]);

        // Outbound domains (noise, comments, and tests filtered out)
        expect(snap.outbound_domains.map((d) => d.domain)).toEqual([
          'api.stripe.com',
          'hooks.slack.com',
        ]);

        // MCP tools (includes registerTool, server.tool, defineCapability, @mcp.tool; excludes mcp: false & tests)
        expect(snap.mcp_tools).toEqual([
          expect.objectContaining({ name: 'billing.refund', write_capable: true }),
          expect.objectContaining({ name: 'billing.status', write_capable: false }),
          expect.objectContaining({ name: 'delete_tenant', write_capable: true }),
          expect.objectContaining({ name: 'deploy_cluster', write_capable: true }),
          expect.objectContaining({ name: 'list_deployments', write_capable: false }),
          expect.objectContaining({ name: 'read_audit_log', write_capable: false }),
        ]);

        // Sensitive env vars: NAMES ONLY, never values, tests & benign env vars excluded
        expect(snap.env_secrets.map((e) => e.name)).toEqual([
          'DATABASE_URL',
          'JWT_SIGNING_KEY',
          'STRIPE_API_KEY',
          'STRIPE_WEBHOOK_SECRET',
        ]);
        expect(JSON.stringify(snap)).not.toContain('never-recorded-fallback-literal');

        // Hash & summary
        expect(snap.snapshot_hash).toMatch(/^[0-9a-f]{64}$/);
        expect(snap.summary).toMatchObject({
          routes_total: 2,
          routes_auth_guarded: 1,
          routes_unauthenticated: 1,
          tables_total: 2,
          tables_rls_enabled: 1,
          tables_without_rls: 1,
          outbound_domains_total: 2,
          mcp_tools_total: 6,
          mcp_tools_write_capable: 3,
          env_secrets_total: 4,
          truncated: false,
        });
      }
    );
  });

  it('tracks RLS disablement and table renames accurately across ordered SQL migrations', () => {
    const tables = extractSqlTablesRls([
      {
        path: 'migrations/0001.sql',
        content:
          'CREATE TABLE public.accounts (id uuid); ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;',
      },
      {
        path: 'migrations/0002.sql',
        content: 'ALTER TABLE public.accounts DISABLE ROW LEVEL SECURITY;',
      },
      {
        path: 'migrations/0003.sql',
        content: 'CREATE TABLE old_audit (id int); ALTER TABLE old_audit RENAME TO audit_entries;',
      },
    ]);
    expect(tables).toEqual([
      { table_name: 'accounts', file: 'migrations/0001.sql', rls_enabled: false, policy_count: 0 },
      {
        table_name: 'audit_entries',
        file: 'migrations/0003.sql',
        rls_enabled: false,
        policy_count: 0,
      },
    ]);
  });

  it('ignores symlinks pointing outside the repository and enforces bounded maxFiles', async () => {
    const outsideDir = await mkdtemp(path.join(tmpdir(), 'panoptes-outside-'));
    try {
      const outsideSecretFile = path.join(outsideDir, 'outside.ts');
      await writeFile(
        outsideSecretFile,
        `const LEAK = 'https://leaked-via-symlink.io/v1'; const S = process.env.SYMLINK_ESCAPE_SECRET;`,
        'utf8'
      );

      await withTempRepo(
        {
          'src/a.ts': `export const a = process.env.AUTH_SECRET;`,
          'src/b.ts': `export const b = process.env.WEBHOOK_TOKEN;`,
          'src/c.ts': `export const c = process.env.SIGNING_KEY;`,
        },
        async (repoDir) => {
          await symlink(outsideSecretFile, path.join(repoDir, 'src', 'escape.ts'));
          await symlink(outsideDir, path.join(repoDir, 'src', 'escape-dir'));

          const full = await extractArchitectureSnapshot(repoDir);
          expect(full.outbound_domains).toEqual([]);
          expect(full.env_secrets.map((e) => e.name)).toEqual([
            'AUTH_SECRET',
            'SIGNING_KEY',
            'WEBHOOK_TOKEN',
          ]);
          expect(full.files_skipped).toBeGreaterThanOrEqual(2);

          const bounded = await extractArchitectureSnapshot(repoDir, { maxFiles: 2 });
          expect(bounded.truncated).toBe(true);
          expect(bounded.files_scanned).toBe(2);
        }
      );
    } finally {
      await rm(outsideDir, { recursive: true, force: true });
    }
  });

  it('filters noise domains and non-sensitive env var names reliably', () => {
    expect(isNoiseOutboundDomain('localhost')).toBe(true);
    expect(isNoiseOutboundDomain('example.com')).toBe(true);
    expect(isNoiseOutboundDomain('sub.example.com')).toBe(true);
    expect(isNoiseOutboundDomain('w3.org')).toBe(true);
    expect(isNoiseOutboundDomain('json-schema.org')).toBe(true);
    expect(isNoiseOutboundDomain('schemas.openxmlformats.org')).toBe(true);
    expect(isNoiseOutboundDomain('github.com', '/docs/api')).toBe(true);
    expect(isNoiseOutboundDomain('api.github.com', '/repos/org/app')).toBe(false);
    expect(isNoiseOutboundDomain('api.stripe.com', '/v1/charges')).toBe(false);

    expect(isSensitiveEnvVarName('OPENAI_API_KEY')).toBe(true);
    expect(isSensitiveEnvVarName('DATABASE_URL')).toBe(true);
    expect(isSensitiveEnvVarName('WEBHOOK_SIGNING_SECRET')).toBe(true);
    expect(isSensitiveEnvVarName('AUTH_TOKEN')).toBe(true);
    expect(isSensitiveEnvVarName('DB_PASSWORD')).toBe(true);
    expect(isSensitiveEnvVarName('NODE_ENV')).toBe(false);
    expect(isSensitiveEnvVarName('AUTHOR_NAME')).toBe(false);
    expect(isSensitiveEnvVarName('PORT')).toBe(false);
  });
});
