import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { readReportContainer } from '@panoptes/core';
import {
  inspectDocument,
  reportInput,
} from '../../../../packages/capabilities/src/intake-document.js';
import { describe, expect, it } from 'vitest';
import { scanTree } from '../code/scan.js';
import {
  AUTH_PARITY_RULE_IDS,
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  authParityToSarif,
  extractProxyRules,
  extractRoutes,
  scanAuthParity,
  scanAuthParityFiles,
} from './index.js';

describe('auth-parity route-outlier scanner', () => {
  describe('Hono, Express, and Fastify sibling outliers + zero false positives on public routes', () => {
    it('catches missing-auth admin export outlier in Hono while ignoring health, login, and @public routes', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/admin.ts',
          content: [
            "import { Hono } from 'hono';",
            "import { requireAdmin } from '../middleware/auth';",
            '',
            "const admin = new Hono().basePath('/api/admin');",
            '',
            "admin.get('/users', requireAdmin, async (c) => c.json({ ok: true }));",
            "admin.post('/users', requireAdmin, async (c) => c.json({ ok: true }));",
            "admin.get('/roles', requireAdmin, async (c) => c.json({ ok: true }));",
            "admin.get('/audit', requireAdmin, async (c) => c.json({ ok: true }));",
            "admin.delete('/keys/:keyId', requireAdmin, async (c) => c.json({ ok: true }));",
            '',
            '// Missing requireAdmin on sensitive export endpoint!',
            "admin.get('/export', async (c) => {",
            '  const rows = await db.query("SELECT * FROM users");',
            '  return c.json(rows);',
            '});',
            '',
            '// @public',
            "admin.get('/banner', async (c) => c.json({ message: 'Northwind Ledger' }));",
            '',
            '// panoptes-auth: public',
            "admin.get('/changelog', async (c) => c.json({ version: '1.0.0' }));",
            '',
            "admin.get('/health', async (c) => c.json({ status: 'ok' }));",
            "admin.get('/healthz', async (c) => c.json({ status: 'ok' }));",
            "admin.get('/readyz', async (c) => c.json({ status: 'ok' }));",
            "admin.get('/metrics', async (c) => c.text('up 1'));",
            "admin.post('/login', async (c) => c.json({ ok: true }));",
            "admin.post('/signin', async (c) => c.json({ ok: true }));",
            "admin.post('/logout', async (c) => c.json({ ok: true }));",
            "admin.get('/callback', async (c) => c.json({ ok: true }));",
            "admin.get('/oauth/start', async (c) => c.json({ ok: true }));",
            "admin.get('/oidc/callback', async (c) => c.json({ ok: true }));",
            "admin.post('/webhook/events', async (c) => c.json({ ok: true }));",
            "admin.get('/public/info', async (c) => c.json({ ok: true }));",
            "admin.get('/.well-known/jwks.json', async (c) => c.json({ keys: [] }));",
            '',
            'export default admin;',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      const hit = report.findings[0];
      expect(hit).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        cwe: 'CWE-862',
        file: 'src/routes/admin.ts',
        line: 13,
        method: 'GET',
        routePath: '/api/admin/export',
        framework: 'hono',
      });
      expect(hit?.message).toContain('5 of 6 routes under /api/admin/*');
      expect(hit?.message).toContain('requireAdmin');
      expect(hit?.message).toContain('GET /api/admin/export at src/routes/admin.ts:13');
      expect(hit?.peerEvidence.length).toBe(5);
      expect(report.markdownSummary).toContain('/api/admin');
      expect(report.markdownSummary).toContain('auth-parity-sibling-outlier');
    });

    it('propagates cross-file Express router mounts and middleware while catching unmounted outlier', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/app.ts',
          content: [
            "import express from 'express';",
            "import { requireAuth } from './middleware/auth';",
            "import billingRouter from './routes/billing';",
            "import leakRouter from './routes/billing-export';",
            '',
            'const app = express();',
            "app.use('/api/v1/billing', requireAuth, billingRouter);",
            '// Forgot requireAuth when mounting leakRouter!',
            "app.use('/api/v1/billing', leakRouter);",
            'export default app;',
          ].join('\n'),
        },
        {
          path: 'src/routes/billing.ts',
          content: [
            "import { Router } from 'express';",
            'const router = Router();',
            "router.get('/plans', async (_req, res) => res.json([]));",
            "router.get('/invoices', async (_req, res) => res.json([]));",
            "router.post('/subscriptions', async (_req, res) => res.json({ ok: true }));",
            'export default router;',
          ].join('\n'),
        },
        {
          path: 'src/routes/billing-export.ts',
          content: [
            "import { Router } from 'express';",
            'const router = Router();',
            "router.get('/csv-dump', async (_req, res) => res.send('id,amount'));",
            'export default router;',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        file: 'src/routes/billing-export.ts',
        routePath: '/api/v1/billing/csv-dump',
        framework: 'express',
      });
      expect(report.findings[0]?.message).toContain('3 of 4 routes under /api/v1/billing/*');
    });

    it('detects Fastify preHandler and fastify.route outliers while ignoring HTTP client calls', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/ops.ts',
          content: [
            "import type { FastifyInstance } from 'fastify';",
            "import { requireOps } from '../auth';",
            '',
            'export async function opsRoutes(fastify: FastifyInstance) {',
            "  fastify.get('/api/ops/nodes', { preHandler: [requireOps] }, async () => ({ ok: true }));",
            "  fastify.post('/api/ops/restart', { preHandler: requireOps }, async () => ({ ok: true }));",
            '  fastify.route({',
            "    method: 'GET',",
            "    url: '/api/ops/config',",
            '    preHandler: requireOps,',
            '    handler: async () => ({ ok: true }),',
            '  });',
            '  fastify.route({',
            "    method: 'POST',",
            "    url: '/api/ops/snapshot',",
            '    handler: async () => ({ ok: true }),',
            '  });',
            '  // Non-router client calls must NOT be parsed as routes.',
            "  await axios.get('/api/ops/external', { headers: { accept: 'application/json' } });",
            "  cache.delete('/api/ops/temp');",
            '}',
          ].join('\n'),
        },
      ]);

      expect(report.routes).toHaveLength(4);
      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        method: 'POST',
        routePath: '/api/ops/snapshot',
        framework: 'fastify',
      });
    });

    it('recognizes handler-body auth checks like c.get("user"), access.actor, and jwtVerify', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/projects.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/projects/list', async (c) => {",
            "  const user = c.get('user');",
            '  return c.json({ user });',
            '});',
            "app.get('/api/projects/summary', async (c) => {",
            '  const actor = access.actor;',
            '  return c.json({ actor });',
            '});',
            "app.post('/api/projects/create', async (c) => {",
            '  await jwtVerify(c.req.header("authorization") ?? "");',
            '  return c.json({ ok: true });',
            '});',
            "app.delete('/api/projects/purge', async (c) => c.json({ purged: true }));",
            'export default app;',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        method: 'DELETE',
        routePath: '/api/projects/purge',
      });
    });
  });

  describe('role-downgrade outlier detection', () => {
    it('flags a route using only requireAuth when 3 of 4 admin siblings enforce requireAdmin', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/admin.ts',
          content: [
            "import { Router } from 'express';",
            "import { requireAdmin, requireAuth } from '../middleware/auth';",
            'const router = Router();',
            '',
            "router.get('/api/admin/users', requireAuth, requireAdmin, async (_req, res) => res.json([]));",
            "router.post('/api/admin/roles', requireAuth, requireAdmin, async (_req, res) => res.json({ ok: true }));",
            "router.patch('/api/admin/settings', requireAdmin, async (_req, res) => res.json({ ok: true }));",
            "router.delete('/api/admin/audit', requireAuth, async (_req, res) => res.json({ ok: true }));",
            '',
            '// Self-service /me route with basic requireAuth must NOT false-positive.',
            "router.get('/api/admin/me', requireAuth, async (_req, res) => res.json({ ok: true }));",
            'export default router;',
          ].join('\n'),
        },
      ]);

      const roleFindings = report.findings.filter(
        (f) => f.ruleId === 'auth-parity-role-downgrade-outlier'
      );
      const siblingFindings = report.findings.filter(
        (f) => f.ruleId === 'auth-parity-sibling-outlier'
      );
      expect(siblingFindings).toHaveLength(0);
      expect(roleFindings).toHaveLength(1);
      expect(roleFindings[0]).toMatchObject({
        ruleId: 'auth-parity-role-downgrade-outlier',
        severity: 'high',
        cwe: 'CWE-863',
        method: 'DELETE',
        routePath: '/api/admin/audit',
      });
      expect(roleFindings[0]?.message).toContain('requireAdmin');
      expect(roleFindings[0]?.message).toContain('requireAuth');
    });
  });

  describe('BOLA / IDOR tenant-scope outlier detection', () => {
    it('flags :orgId route performing DB reads without actor/tenant scope while siblings check session.orgId', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/orgs.ts',
          content: [
            "import { Router } from 'express';",
            "import { requireAuth, assertOrgMember } from '../middleware/auth';",
            'const router = Router();',
            '',
            "router.get('/api/v1/orgs/:orgId/members', requireAuth, async (req, res) => {",
            '  const session = await getSession(req);',
            '  if (session.orgId !== req.params.orgId) return res.status(403).end();',
            '  const members = await prisma.member.findMany({ where: { orgId: req.params.orgId } });',
            '  return res.json(members);',
            '});',
            '',
            "router.post('/api/v1/orgs/:orgId/projects', requireAuth, assertOrgMember, async (req, res) => {",
            '  const project = await prisma.project.create({ data: { orgId: req.params.orgId } });',
            '  return res.json(project);',
            '});',
            '',
            "router.get('/api/v1/orgs/:orgId/settings', requireAuth, async (req, res) => {",
            '  const settings = await db.from("org_settings").eq("org_id", actor.orgId);',
            '  return res.json(settings);',
            '});',
            '',
            '// BOLA/IDOR bug: authenticates user, reads invoices for arbitrary :orgId without scoping to actor!',
            "router.get('/api/v1/orgs/:orgId/invoices', requireAuth, async (req, res) => {",
            '  const invoices = await prisma.invoice.findMany({ where: { orgId: req.params.orgId } });',
            '  return res.json(invoices);',
            '});',
            '',
            '// Legitimate global super-admin cross-org lookup must NOT false-positive.',
            "router.get('/api/v1/orgs/:orgId/support-view', requireSuperAdmin, async (req, res) => {",
            '  const info = await prisma.organization.findUnique({ where: { id: req.params.orgId } });',
            '  return res.json(info);',
            '});',
            'export default router;',
          ].join('\n'),
        },
      ]);

      const bola = report.findings.filter((f) => f.ruleId === 'auth-parity-bola-idor-outlier');
      expect(bola).toHaveLength(1);
      expect(bola[0]).toMatchObject({
        ruleId: 'auth-parity-bola-idor-outlier',
        severity: 'high',
        cwe: 'CWE-639',
        method: 'GET',
        routePath: '/api/v1/orgs/:orgId/invoices',
      });
      expect(bola[0]?.message).toContain('orgId');
      expect(bola[0]?.peerEvidence.length).toBe(3);
    });
  });

  describe('Next.js App Router, Pages API, and middleware.ts coverage', () => {
    it('detects missing-auth outlier in app/api/admin/*/route.ts and honors middleware.ts matcher', () => {
      const report = scanAuthParityFiles([
        {
          path: 'app/api/admin/users/route.ts',
          content: [
            "import { getServerSession } from 'next-auth';",
            'export async function GET() {',
            '  const session = await getServerSession();',
            '  return Response.json({ session });',
            '}',
          ].join('\n'),
        },
        {
          path: 'app/api/admin/settings/route.ts',
          content: [
            'export async function POST() {',
            '  const session = await auth();',
            '  return Response.json({ session });',
            '}',
          ].join('\n'),
        },
        {
          path: 'app/api/admin/audit/route.ts',
          content: ['export const GET = withAuth(async () => Response.json({ rows: [] }));'].join(
            '\n'
          ),
        },
        {
          path: 'app/api/admin/export/route.ts',
          content: [
            'export async function GET() {',
            '  const rows = await prisma.user.findMany();',
            '  return Response.json(rows);',
            '}',
          ].join('\n'),
        },
        // Separate billing prefix protected by middleware.ts matcher -> 0 findings!
        {
          path: 'middleware.ts',
          content: [
            "import { getToken } from 'next-auth/jwt';",
            'export async function middleware(req: Request) {',
            '  const token = await getToken({ req });',
            '  if (!token) return new Response("unauthorized", { status: 401 });',
            '}',
            "export const config = { matcher: ['/api/billing/:path*'] };",
          ].join('\n'),
        },
        {
          path: 'app/api/billing/invoices/route.ts',
          content: 'export async function GET() { return Response.json([]); }\n',
        },
        {
          path: 'app/api/billing/plans/route.ts',
          content: 'export async function GET() { return Response.json([]); }\n',
        },
        {
          path: 'app/api/billing/export/route.ts',
          content: 'export async function GET() { return Response.json([]); }\n',
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        framework: 'nextjs-app',
        file: 'app/api/admin/export/route.ts',
        routePath: '/api/admin/export',
      });
    });

    it('handles multi-handler Next.js route.ts where only GET is @public and POST is unauthenticated', () => {
      const report = scanAuthParityFiles([
        {
          path: 'app/api/items/list/route.ts',
          content:
            'export async function GET() { await requireAuth(); return Response.json([]); }\n',
        },
        {
          path: 'app/api/items/create/route.ts',
          content:
            'export async function POST() { await requireAuth(); return Response.json({}); }\n',
        },
        {
          path: 'app/api/items/archive/route.ts',
          content:
            'export async function DELETE() { await requireAuth(); return Response.json({}); }\n',
        },
        {
          path: 'app/api/items/manage/route.ts',
          content: [
            '// @public',
            'export async function GET() {',
            '  return Response.json({ catalog: true });',
            '}',
            '',
            'export async function POST() {',
            '  return Response.json({ mutated: true });',
            '}',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        method: 'POST',
        file: 'app/api/items/manage/route.ts',
      });
    });
  });

  describe('FastAPI and Flask (Python) route & dependency extraction', () => {
    it('extracts FastAPI APIRouter prefix + Depends guards and catches missing-auth outlier', () => {
      const report = scanAuthParityFiles([
        {
          path: 'backend/main.py',
          content: [
            'from fastapi import FastAPI',
            'from .routers.admin import router as admin_router',
            'app = FastAPI()',
            'app.include_router(admin_router, prefix="/api")',
          ].join('\n'),
        },
        {
          path: 'backend/routers/admin.py',
          content: [
            'from fastapi import APIRouter, Depends',
            'router = APIRouter(prefix="/admin")',
            '',
            '@router.get("/users")',
            'async def list_users(user=Depends(get_current_admin)):',
            '    return []',
            '',
            '@router.post("/roles", dependencies=[Depends(require_admin)])',
            'async def create_role():',
            '    return {"ok": True}',
            '',
            '@router.delete("/tokens/{token_id}")',
            'async def revoke_token(token_id: str, admin=Depends(require_admin)):',
            '    return {"revoked": token_id}',
            '',
            '@router.get("/export")',
            'async def export_all():',
            '    return {"dump": True}',
            '',
            '# panoptes-auth: public',
            '@router.get("/announcement")',
            'async def announcement():',
            '    return {"banner": "Northwind Ledger"}',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        framework: 'fastapi',
        file: 'backend/routers/admin.py',
        method: 'GET',
        routePath: '/api/admin/export',
      });
    });

    it('extracts Flask Blueprint routes and @login_required / @admin_required decorators', () => {
      const report = scanAuthParityFiles([
        {
          path: 'api/admin_views.py',
          content: [
            'from flask import Blueprint',
            'bp = Blueprint("admin", __name__, url_prefix="/api/admin")',
            '',
            '@bp.route("/users", methods=["GET"])',
            '@admin_required',
            'def users():',
            '    return []',
            '',
            '@bp.route("/roles", methods=["POST"])',
            '@admin_required',
            'def roles():',
            '    return {}',
            '',
            '@bp.route("/audit", methods=["GET"])',
            '@admin_required',
            'def audit():',
            '    return []',
            '',
            '@bp.route("/backup", methods=["POST"])',
            '@login_required',
            'def backup():',
            '    return {}',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-role-downgrade-outlier',
        severity: 'high',
        framework: 'flask',
        method: 'POST',
        routePath: '/api/admin/backup',
      });
    });
  });

  describe('Supabase Edge Functions verify_jwt = false verification', () => {
    it('flags unverified verify_jwt=false functions while passing HMAC, Bearer/getUser, called _shared helpers, and @public', () => {
      const report = scanAuthParityFiles([
        {
          path: 'supabase/config.toml',
          content: [
            '[functions.admin-export]',
            'verify_jwt = false',
            '',
            '[functions.stripe-webhook]',
            'verify_jwt = false',
            '',
            '[functions.bearer-verified]',
            'verify_jwt = false',
            '',
            '[functions.shared-auth-called]',
            'verify_jwt = false',
            '',
            '[functions.shared-auth-unused]',
            'verify_jwt = false',
            '',
            '[functions.public-status]',
            'verify_jwt = false',
            '',
            '[functions.gateway-protected]',
            'verify_jwt = true',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/_shared/auth.ts',
          content: [
            'export async function verifyCaller(client: any, token: string) {',
            '  return client.auth.getUser(token);',
            '}',
            'export function corsHeaders() {',
            '  return { "Access-Control-Allow-Origin": "*" };',
            '}',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/admin-export/index.ts',
          content: [
            'Deno.serve(async (req) => {',
            '  const body = await req.json();',
            '  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");',
            '  await supabase.from("audit_logs").insert(body);',
            '  return new Response(JSON.stringify({ ok: true, hasKey: Boolean(key) }));',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/stripe-webhook/index.ts',
          content: [
            'Deno.serve(async (req) => {',
            '  const sig = req.headers.get("stripe-signature");',
            '  const event = await stripe.webhooks.constructEventAsync(await req.text(), sig, secret);',
            '  return new Response(JSON.stringify({ id: event.id }));',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/bearer-verified/index.ts',
          content: [
            'Deno.serve(async (req) => {',
            '  const auth = req.headers.get("authorization") ?? "";',
            '  const { data, error } = await supabase.auth.getUser(auth.replace("Bearer ", ""));',
            '  if (error || !data.user) return new Response("denied", { status: 401 });',
            '  return new Response("ok");',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/shared-auth-called/index.ts',
          content: [
            "import { verifyCaller } from '../_shared/auth.ts';",
            'Deno.serve(async (req) => {',
            '  await verifyCaller(client, req.headers.get("authorization") ?? "");',
            '  return new Response("ok");',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/shared-auth-unused/index.ts',
          content: [
            "import { corsHeaders } from '../_shared/auth.ts';",
            'Deno.serve(async () => {',
            '  // TODO: call auth.getUser() later',
            '  return new Response("open", { headers: corsHeaders() });',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/public-status/index.ts',
          content: ['// panoptes-auth: public', 'Deno.serve(async () => new Response("ok"));'].join(
            '\n'
          ),
        },
        {
          path: 'supabase/functions/gateway-protected/index.ts',
          content: 'Deno.serve(async () => new Response("protected by gateway"));\n',
        },
      ]);

      const edgeFindings = report.findings.filter(
        (f) => f.ruleId === 'auth-parity-edge-verify-jwt-unverified'
      );
      expect(edgeFindings.map((f) => [f.evidence.function, f.severity])).toEqual([
        ['admin-export', 'critical'],
        ['shared-auth-unused', 'high'],
      ]);
      expect(edgeFindings[0]?.cwe).toBe('CWE-287');
      expect(edgeFindings[0]?.evidence.config_file).toBe('supabase/config.toml');
    });
  });

  describe('reverse-proxy and edge gateway parity mismatches', () => {
    it('detects Nginx off-by-slash proxy_pass mismatch and case-sensitive block vs case-insensitive Express origin', () => {
      const report = scanAuthParityFiles([
        {
          path: 'deploy/nginx.conf',
          content: [
            'server {',
            '  listen 443 ssl;',
            '',
            '  # Off-by-slash mismatch: location lacks trailing `/` while proxy_pass has `/`',
            '  location /public {',
            '    proxy_pass http://app:3000/;',
            '  }',
            '',
            '  # Properly matched trailing slashes: must NOT trigger off-by-slash',
            '  location /assets/ {',
            '    proxy_pass http://app:3000/assets/;',
            '  }',
            '',
            '  # Case-sensitive deny against Express default case-insensitive router!',
            '  location /api/admin {',
            '    deny all;',
            '  }',
            '',
            '  # Case-insensitive regex deny: must NOT trigger case mismatch!',
            '  location ~* ^/api/secret {',
            '    deny all;',
            '  }',
            '',
            '  location / {',
            '    proxy_pass http://app:3000;',
            '  }',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/server.ts',
          content: [
            "import express from 'express';",
            "import { requireAdmin } from './auth';",
            'const app = express();',
            "app.get('/api/admin/users', requireAdmin, (_req, res) => res.json([]));",
            "app.get('/api/secret/keys', requireAdmin, (_req, res) => res.json([]));",
            "app.get('/debug/vars', (_req, res) => res.json({}));",
            'export default app;',
          ].join('\n'),
        },
      ]);

      const proxyFindings = report.findings.filter(
        (f) => f.ruleId === 'auth-parity-proxy-origin-mismatch'
      );
      const kinds = proxyFindings.map((f) => f.evidence.mismatch_kind).sort();
      expect(kinds).toEqual([
        'case-sensitivity-bypass',
        'off-by-slash',
        'unprotected-sensitive-origin',
      ]);

      const caseHit = proxyFindings.find(
        (f) => f.evidence.mismatch_kind === 'case-sensitivity-bypass'
      );
      expect(caseHit?.evidence.proxy_path).toBe('/api/admin');
      expect(caseHit?.peerEvidence[0]?.path).toBe('/api/admin/users');

      const offSlashHit = proxyFindings.find((f) => f.evidence.mismatch_kind === 'off-by-slash');
      expect(offSlashHit?.evidence.proxy_path).toBe('/public');

      const exposedHit = proxyFindings.find(
        (f) => f.evidence.mismatch_kind === 'unprotected-sensitive-origin'
      );
      expect(exposedHit?.evidence.sensitive_prefix).toBe('/debug');
    });

    it('detects Caddy unprotected catch-all exposure, Traefik YAML/TOML, Cloudflare _routes.json, and non-forced Netlify rules', () => {
      const report = scanAuthParityFiles([
        {
          path: 'deploy/Caddyfile',
          content: [
            'app.example.com {',
            '  handle /admin/* {',
            '    forward_auth auth:9000',
            '    reverse_proxy origin:3000',
            '  }',
            '  reverse_proxy origin:3000',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/internal.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/metrics', (c) => c.text('ok'));",
            "app.get('/internal/dump', (c) => c.json({}));",
            'export default app;',
          ].join('\n'),
        },
        {
          path: 'public/_redirects',
          content: [
            '# Non-forced Role gate (missing `!`)',
            '/admin/* /admin/:splat 200 Role=admin',
            '# Forced Role gate (safe: must NOT alert)',
            '/ops/* /ops/:splat 200! Role=ops',
          ].join('\n'),
        },
        {
          path: 'netlify.toml',
          content: [
            '[[redirects]]',
            '  from = "/internal/*"',
            '  to = "/403.html"',
            '  status = 403',
            '  force = false',
          ].join('\n'),
        },
        {
          path: 'dist-cf/_routes.json',
          content: JSON.stringify({
            version: 1,
            include: ['/*'],
            exclude: ['/static/*', '/api/admin/*'],
          }),
        },
        {
          path: 'deploy/traefik-dynamic.yaml',
          content: [
            'http:',
            '  middlewares:',
            '    sso-guard:',
            '      forwardAuth:',
            '        address: https://auth.example.com/verify',
            '  routers:',
            '    admin-router:',
            '      rule: "PathPrefix(`/admin`)"',
            '      middlewares:',
            '        - sso-guard',
            '      service: origin',
          ].join('\n'),
        },
        {
          path: 'wrangler.toml',
          content: 'routes = ["example.com/api/*"]\n',
        },
      ]);

      const proxyRules = report.proxyRules;
      expect(
        proxyRules.some((r) => r.proxy === 'caddy' && r.authGuards.includes('caddy:forward_auth'))
      ).toBe(true);
      expect(
        proxyRules.some((r) => r.proxy === 'traefik' && r.authGuards.includes('traefik:sso-guard'))
      ).toBe(true);
      expect(proxyRules.some((r) => r.proxy === 'cloudflare' && r.file === 'wrangler.toml')).toBe(
        true
      );

      const proxyFindings = report.findings.filter(
        (f) => f.ruleId === 'auth-parity-proxy-origin-mismatch'
      );
      // Non-forced Netlify `_redirects` + `netlify.toml`, Cloudflare `_routes.json` exclude `/api/admin/*`,
      // and Caddy broad catch-all exposing `/internal` and `/metrics`!
      expect(
        proxyFindings.some(
          (f) => f.file === 'public/_redirects' && f.evidence.proxy_path === '/admin/*'
        )
      ).toBe(true);
      expect(
        proxyFindings.some(
          (f) => f.file === 'public/_redirects' && f.evidence.proxy_path === '/ops/*'
        )
      ).toBe(false);
      expect(
        proxyFindings.some(
          (f) => f.file === 'netlify.toml' && f.evidence.proxy_path === '/internal/*'
        )
      ).toBe(true);
      expect(
        proxyFindings.some(
          (f) =>
            f.file === 'dist-cf/_routes.json' &&
            f.evidence.mismatch_kind === 'cloudflare-sensitive-exclude'
        )
      ).toBe(true);
      expect(
        proxyFindings.some(
          (f) => f.file === 'deploy/Caddyfile' && f.evidence.sensitive_prefix === '/internal'
        )
      ).toBe(true);
      expect(
        proxyFindings.some(
          (f) => f.file === 'deploy/Caddyfile' && f.evidence.sensitive_prefix === '/metrics'
        )
      ).toBe(true);
    });
  });

  describe('SARIF 2.1.0 output validation & Panoptes intake compatibility', () => {
    it('emits valid SARIF 2.1.0 accepted by Panoptes readReportContainer and inspectDocument', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/admin.ts',
          content: [
            "import { Hono } from 'hono';",
            "const app = new Hono().basePath('/api/admin');",
            "app.get('/users', requireAdmin, (c) => c.json([]));",
            "app.post('/users', requireAdmin, (c) => c.json({}));",
            "app.delete('/users/:id', requireAdmin, (c) => c.json({}));",
            "app.get('/export', (c) => c.json([]));",
            'export default app;',
          ].join('\n'),
        },
      ]);

      const sarif = authParityToSarif(report);
      expect(sarif.$schema).toBe(SARIF_SCHEMA_URI);
      expect(sarif.version).toBe(SARIF_VERSION);
      expect(sarif.runs).toHaveLength(1);
      const run = sarif.runs[0];
      expect(run.tool.driver.name).toBe('Panoptes Auth-Parity');
      expect(run.tool.driver.rules.map((r) => r.id)).toEqual([...AUTH_PARITY_RULE_IDS]);
      expect(run.invocations).toEqual([{ executionSuccessful: true }]);
      expect(run.results).toHaveLength(1);
      const result = run.results[0];
      expect(result?.ruleId).toBe('auth-parity-sibling-outlier');
      expect(result?.ruleIndex).toBe(0);
      expect(result?.level).toBe('error');
      expect(result?.properties['security-severity']).toBe('9.2');
      expect(result?.properties.cwe).toBe('CWE-862');
      expect(result?.relatedLocations?.length).toBe(3);
      expect(result?.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);

      // Validate round-trip through Panoptes's own strict SARIF 2.1.0 importer!
      const json = JSON.stringify(sarif);
      const container = readReportContainer(json);
      expect('error' in container).toBe(false);
      if (!('error' in container)) {
        expect(container.format).toBe('sarif');
      }
      const inspected = inspectDocument(
        reportInput.parse({
          repository: 'demo/api-service',
          workspace: '.',
          branch: 'main',
          commit_sha: 'a'.repeat(40),
          report: json,
        })
      );
      expect(inspected.summary.format).toBe('sarif');
      expect(inspected.summary.count).toBe(1);
      expect(inspected.summary.skipped).toBe(0);
    });
  });

  describe('filesystem safety, symlink skipping, ReDoS bounds, and code/scan.ts integration', () => {
    it('never follows symlinks, enforces file caps, and stays linear on adversarial inputs', async () => {
      const base = await mkdtemp(path.join(tmpdir(), 'panoptes-auth-parity-'));
      const repoDir = path.join(base, 'repo');
      const outsideDir = path.join(base, 'outside');
      try {
        await mkdir(path.join(repoDir, 'src/routes'), { recursive: true });
        await mkdir(outsideDir, { recursive: true });
        await writeFile(
          path.join(outsideDir, 'secret-routes.ts'),
          [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/secret/a', requireAdmin, (c) => c.json({}));",
            "app.get('/api/secret/b', requireAdmin, (c) => c.json({}));",
            "app.get('/api/secret/c', requireAdmin, (c) => c.json({}));",
            "app.get('/api/secret/leak', (c) => c.json({}));",
          ].join('\n')
        );
        await symlink(
          path.join(outsideDir, 'secret-routes.ts'),
          path.join(repoDir, 'src/routes/escaped.ts')
        );
        await writeFile(
          path.join(repoDir, 'src/routes/safe.ts'),
          [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/health', (c) => c.json({ ok: true }));",
          ].join('\n')
        );

        const report = await scanAuthParity(repoDir);
        expect(report.filesSkipped).toBeGreaterThanOrEqual(1);
        expect(report.routes.some((r) => r.file.includes('escaped'))).toBe(false);
        expect(report.findings).toHaveLength(0);

        // Linear-time ReDoS stress test on pathological inputs
        const start = performance.now();
        const evilJs = `import { Hono } from 'hono';\nconst app = new Hono();\n${'a('.repeat(4_000)}${' '.repeat(20_000)}\n`;
        const evilNginx = `location /a { ${'proxy_pass '.repeat(2_000)} }\n`;
        extractRoutes([{ path: 'src/evil.ts', content: evilJs }]);
        extractProxyRules([{ path: 'nginx.conf', content: evilNginx }]);
        expect(performance.now() - start).toBeLessThan(500);
      } finally {
        await rm(base, { recursive: true, force: true });
      }
    });

    it('wires cleanly into code/scan.ts scanTree for full scans, honors code marks, and skips partial PR diff scans', async () => {
      const base = await mkdtemp(path.join(tmpdir(), 'panoptes-scan-tree-ap-'));
      const tree = path.join(base, 'tree');
      const home = path.join(base, 'home');
      const out = path.join(base, 'out');
      const ignore = path.join(base, 'ignore');
      try {
        for (const d of [tree, home, out, ignore]) await mkdir(d, { recursive: true });
        await mkdir(path.join(tree, 'src/routes'), { recursive: true });
        const routeFile = 'src/routes/admin.ts';
        await writeFile(
          path.join(tree, routeFile),
          [
            "import { Hono } from 'hono';",
            "const app = new Hono().basePath('/api/admin');",
            "app.get('/users', requireAdmin, (c) => c.json([]));",
            "app.post('/users', requireAdmin, (c) => c.json({}));",
            "app.patch('/users/:id', requireAdmin, (c) => c.json({}));",
            "app.delete('/users/:id', requireAdmin, (c) => c.json({}));",
            "app.get('/audit', requireAdmin, (c) => c.json([]));",
            "app.get('/export', (c) => c.json([]));",
            '// nosemgrep: auth-parity-sibling-outlier -- reviewed internal probe',
            "app.get('/marked-probe', (c) => c.json({ ok: true }));",
          ].join('\n')
        );

        const controller = new AbortController();
        const full = await scanTree(
          { scratchDir: base },
          { tree, home, out, ignore },
          { paths: [routeFile] },
          new Set([routeFile]),
          { signal: controller.signal, heartbeat: () => Promise.resolve() }
        );

        expect(full.authParity).not.toBeNull();
        expect(full.authParity?.summary.totalRoutes).toBe(7);
        const apReports = full.reports.filter((r) => r.rule_id.startsWith('panoptes:auth-parity-'));
        expect(apReports).toHaveLength(2);
        const exportReport = apReports.find((r) => r.evidence.route === '/api/admin/export');
        const markedReport = apReports.find((r) => r.evidence.route === '/api/admin/marked-probe');
        expect(exportReport).toMatchObject({
          namespace: 'panoptes',
          rule_id: 'panoptes:auth-parity-sibling-outlier',
          severity: 'critical',
          suppression: null,
        });
        expect(markedReport?.suppression).toBe('reviewed internal probe');

        // Partial PR diff scan (keepCheck passed): skips whole-tree auth-parity pass.
        const partial = await scanTree(
          { scratchDir: base },
          { tree, home, out, ignore },
          { paths: [routeFile] },
          new Set([routeFile]),
          { signal: controller.signal, heartbeat: () => Promise.resolve() },
          () => true
        );
        expect(partial.authParity).toBeNull();
        expect(partial.reports.some((r) => r.rule_id.startsWith('panoptes:auth-parity-'))).toBe(
          false
        );
      } finally {
        await rm(base, { recursive: true, force: true });
      }
    });
  });
});
