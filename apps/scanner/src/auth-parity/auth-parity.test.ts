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
  blankJsCode,
  extractProxyRules,
  extractRoutes,
  isInherentlyPublicRoute,
  isProxyConfigPath,
  scanAuthParity,
  scanAuthParityFiles,
  workspaceRootOf,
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
            '// Non-privileged public endpoints under /api must NOT false-positive',
            "const api = new Hono().basePath('/api');",
            "api.get('/projects', requireAdmin, async (c) => c.json([]));",
            "api.post('/projects', requireAdmin, async (c) => c.json({ ok: true }));",
            "api.get('/teams', requireAdmin, async (c) => c.json([]));",
            "api.get('/health', async (c) => c.json({ status: 'ok' }));",
            "api.get('/healthz', async (c) => c.json({ status: 'ok' }));",
            "api.get('/readyz', async (c) => c.json({ status: 'ok' }));",
            "api.get('/metrics', async (c) => c.text('up 1'));",
            "api.post('/login', async (c) => c.json({ ok: true }));",
            "api.post('/signin', async (c) => c.json({ ok: true }));",
            "api.post('/logout', async (c) => c.json({ ok: true }));",
            "api.get('/callback', async (c) => c.json({ ok: true }));",
            "api.get('/oauth/start', async (c) => c.json({ ok: true }));",
            "api.get('/oidc/callback', async (c) => c.json({ ok: true }));",
            "api.post('/webhook/events', async (c) => c.json({ ok: true }));",
            "api.get('/public/info', async (c) => c.json({ ok: true }));",
            "api.get('/.well-known/jwks.json', async (c) => c.json({ keys: [] }));",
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

  describe('P0/P1/P2 audit hardening regressions', () => {
    it('P0-5: parses multi-line ES imports across Express, Hono, Fastify, Next.js, and Supabase Edge', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/app.ts',
          content: [
            "import express from 'express';",
            'import {',
            '  requireAuth,',
            '  requireAdmin,',
            "} from './middleware/auth';",
            'import {',
            '  adminRouter,',
            "} from './routes/admin';",
            'const app = express();',
            "app.use('/api/admin', requireAuth, requireAdmin, adminRouter);",
            'export default app;',
          ].join('\n'),
        },
        {
          path: 'src/routes/admin.ts',
          content: [
            "import { Router } from 'express';",
            'export const adminRouter = Router();',
            "adminRouter.get('/users', (_req, res) => res.json([]));",
            "adminRouter.post('/users', (_req, res) => res.json({}));",
          ].join('\n'),
        },
      ]);

      expect(report.routes).toHaveLength(2);
      expect(report.routes.map((r) => r.path)).toEqual(['/api/admin/users', '/api/admin/users']);
      for (const r of report.routes) {
        expect(r.authGuards).toContain('requireAuth');
        expect(r.roleGuards).toContain('requireAdmin');
      }
      expect(report.findings).toHaveLength(0);
    });

    it('P1-6: rejects unverified authorization header presence/startsWith/slice checks while accepting real verification and secret equality', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/items.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/items/jwt', async (c) => {",
            "  const auth = c.req.raw.headers.get('authorization') ?? '';",
            '  const claims = await jwtVerify(auth.slice(7));',
            '  if (!claims) return c.text("denied", 401);',
            '  return c.json({ ok: true });',
            '});',
            "app.get('/api/items/secret-eq', async (c) => {",
            "  const auth = c.req.raw.headers.get('authorization');",
            '  if (auth !== `Bearer ${process.env.CRON_SECRET}`) return c.text("denied", 401);',
            '  return c.json({ ok: true });',
            '});',
            "app.get('/api/items/env-var', async (c) => {",
            "  const expected = Deno.env.get('API_SECRET');",
            "  const provided = c.req.raw.headers.get('x-api-key');",
            '  if (!expected || provided !== expected) return c.text("denied", 403);',
            '  return c.json({ ok: true });',
            '});',
            '// Vulnerable: only checks prefix and slices token with ZERO verification!',
            "app.get('/api/items/unverified', async (c) => {",
            "  const auth = c.req.raw.headers.get('authorization');",
            "  if (!auth?.startsWith('Bearer ')) return c.text('unauthorized', 401);",
            '  const token = auth.slice(7);',
            "  if (token === '') return c.text('unauthorized', 401);",
            '  return c.json({ leaked: token });',
            '});',
            'export default app;',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        routePath: '/api/items/unverified',
      });
    });

    it('P1-7: resolves 2+ hop mounts, checks parent middleware against full joined path, ignores JS keywords in export default, and extracts inline/same-file Fastify plugins', () => {
      // 1. Multi-hop Hono mount + parent path-scoped middleware on full joined path
      const honoRoutes = extractRoutes([
        {
          path: 'src/app.ts',
          content: [
            "import { Hono } from 'hono';",
            "import apiRouter from './routes/api';",
            "import { requireAdmin } from './auth';",
            'const app = new Hono();',
            "app.use('/api/admin/*', requireAdmin);",
            "app.route('/api', apiRouter);",
            'export default app;',
          ].join('\n'),
        },
        {
          path: 'src/routes/api.ts',
          content: [
            "import { Hono } from 'hono';",
            "import adminRouter from './admin';",
            'const apiRouter = new Hono();',
            "apiRouter.get('/status', (c) => c.json({ ok: true }));",
            "apiRouter.route('/admin', adminRouter);",
            'export default apiRouter;',
          ].join('\n'),
        },
        {
          path: 'src/routes/admin.ts',
          content: [
            "import { Hono } from 'hono';",
            'const adminRouter = new Hono();',
            "adminRouter.get('/users', (c) => c.json([]));",
            'export default adminRouter;',
          ].join('\n'),
        },
      ]);

      const usersRoute = honoRoutes.find((r) => r.path === '/api/admin/users');
      const statusRoute = honoRoutes.find((r) => r.path === '/api/status');
      expect(usersRoute?.roleGuards).toContain('requireAdmin');
      expect(statusRoute?.authGuards).toEqual([]);

      // 2. Fastify `export default async function plugin(fastify)` + inline plugins with identical param names
      const fastifyRoutes = extractRoutes([
        {
          path: 'src/server.ts',
          content: [
            "import Fastify from 'fastify';",
            "import adminPlugin from './plugins/admin';",
            "import { requireAdmin, requireAuth } from './auth';",
            'const app = Fastify();',
            "app.register(adminPlugin, { prefix: '/api/admin' });",
            'app.register(async (instance) => {',
            "  instance.addHook('preHandler', requireAuth);",
            "  instance.get('/orders', async () => []);",
            "}, { prefix: '/api/billing' });",
            'app.register(async (instance) => {',
            "  instance.get('/ping', async () => ({ ok: true }));",
            "}, { prefix: '/api/open' });",
            'async function localOps(sub) {',
            "  sub.addHook('onRequest', requireAdmin);",
            "  sub.get('/nodes', async () => []);",
            '}',
            "app.register(localOps, { prefix: '/api/ops' });",
          ].join('\n'),
        },
        {
          path: 'src/plugins/admin.ts',
          content: [
            "import type { FastifyInstance } from 'fastify';",
            "import { requireAdmin } from '../auth';",
            'export default async function plugin(fastify: FastifyInstance) {',
            "  fastify.addHook('preHandler', requireAdmin);",
            "  fastify.get('/users', async () => []);",
            '}',
          ].join('\n'),
        },
      ]);

      expect(fastifyRoutes.find((r) => r.path === '/api/admin/users')?.roleGuards).toContain(
        'requireAdmin'
      );
      expect(fastifyRoutes.find((r) => r.path === '/api/billing/orders')?.authGuards).toContain(
        'requireAuth'
      );
      // Sibling inline plugin using the same parameter name `instance` MUST NOT inherit `requireAuth`!
      expect(fastifyRoutes.find((r) => r.path === '/api/open/ping')?.authGuards).toEqual([]);
      expect(fastifyRoutes.find((r) => r.path === '/api/ops/nodes')?.roleGuards).toContain(
        'requireAdmin'
      );
    });

    it('P1-8: defers .use() router classification, supports prefix-less mounts, local/imported .use() helpers, and middleware arrays', () => {
      const routes = extractRoutes([
        {
          path: 'src/middleware/audit.ts',
          content: [
            'export function auditLog(_req: unknown, _res: unknown, next: () => void) {',
            '  next();',
            '}',
            'export function checkCallerSession(req: any, res: any, next: any) {',
            '  if (!getSession(req)) return res.status(401).end();',
            '  next();',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/routes/sub.ts',
          content: [
            "import { Router } from 'express';",
            'const sub = Router();',
            "sub.get('/api/sub/items', (_req, res) => res.json([]));",
            'export default sub;',
          ].join('\n'),
        },
        {
          path: 'src/app.ts',
          content: [
            "import express from 'express';",
            "import { requireAuth, requireAdmin } from './middleware/auth';",
            "import { auditLog, checkCallerSession } from './middleware/audit';",
            "import subRouter from './routes/sub';",
            'const app = express();',
            'const adminChain = [requireAuth, requireAdmin];',
            'function localGate(req: any, res: any, next: any) {',
            '  const s = getSession(req);',
            '  if (!s) return res.status(401).end();',
            '  next();',
            '}',
            '// Imported non-router `auditLog` must NOT swallow `requireAuth`!',
            "app.use('/api/admin/*', requireAuth, auditLog);",
            "app.get('/api/admin/users', (_req, res) => res.json([]));",
            '// Local + imported helper bodies inside .use()',
            "app.use('/api/local/*', localGate);",
            "app.get('/api/local/data', (_req, res) => res.json([]));",
            "app.use('/api/imp/*', checkCallerSession);",
            "app.get('/api/imp/data', (_req, res) => res.json([]));",
            '// Module-level middleware array constant',
            "app.get('/api/chain/data', adminChain, (_req, res) => res.json([]));",
            '// Prefix-less router mount with middleware',
            'app.use(requireAuth, subRouter);',
          ].join('\n'),
        },
      ]);

      expect(routes.find((r) => r.path === '/api/admin/users')?.authGuards).toContain(
        'requireAuth'
      );
      expect(routes.find((r) => r.path === '/api/local/data')?.authGuards).toContain('getSession');
      expect(routes.find((r) => r.path === '/api/imp/data')?.authGuards).toContain('getSession');
      const chainRoute = routes.find((r) => r.path === '/api/chain/data');
      expect(chainRoute?.authGuards).toContain('requireAuth');
      expect(chainRoute?.roleGuards).toContain('requireAdmin');
      expect(routes.find((r) => r.path === '/api/sub/items')?.authGuards).toContain('requireAuth');
    });

    it('P1-9: extracts Hono chained new Hono().use(...).get(...).post(...) calls', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/chained.ts',
          content: [
            "import { Hono } from 'hono';",
            'export default new Hono()',
            "  .basePath('/api/admin')",
            "  .get('/users', requireAdmin, (c) => c.json([]))",
            "  .post('/users', requireAdmin, (c) => c.json({}))",
            "  .delete('/users/:id', requireAdmin, (c) => c.json({}))",
            "  .get('/export', (c) => c.json([]));",
          ].join('\n'),
        },
      ]);

      expect(report.routes).toHaveLength(4);
      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        routePath: '/api/admin/export',
      });
    });

    it('P1-10: enforces explicit Next.js middleware protection, scopes conditional guards, fixes matcher boundaries & :path+, and isolates export const handlers', () => {
      // 1. Bare clerkMiddleware() does NOT protect routes; conditional pathname.startsWith('/dashboard') scopes only /dashboard
      const reportBareClerk = scanAuthParityFiles([
        {
          path: 'middleware.ts',
          content: [
            "import { clerkMiddleware } from '@clerk/nextjs/server';",
            'export default clerkMiddleware();',
            "export const config = { matcher: ['/((?!_next).*)'] };",
          ].join('\n'),
        },
        {
          path: 'app/api/admin/a/route.ts',
          content:
            'export async function GET() { await requireAdmin(); return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/b/route.ts',
          content:
            'export async function GET() { await requireAdmin(); return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/c/route.ts',
          content:
            'export async function GET() { await requireAdmin(); return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/leak/route.ts',
          content: 'export async function GET() { return Response.json({ leak: true }); }\n',
        },
      ]);
      expect(reportBareClerk.routes.find((r) => r.path === '/api/admin/leak')?.authGuards).toEqual(
        []
      );
      expect(reportBareClerk.findings).toHaveLength(1);
      expect(reportBareClerk.findings[0]?.routePath).toBe('/api/admin/leak');

      // 2. Conditional `if (pathname.startsWith('/dashboard'))` + negative lookahead boundary + `:path+`
      const routesCond = extractRoutes([
        {
          path: 'middleware.ts',
          content: [
            "import { getToken } from 'next-auth/jwt';",
            'export async function middleware(req: any) {',
            '  const { pathname } = req.nextUrl;',
            "  if (pathname.startsWith('/dashboard')) {",
            '    const token = await getToken({ req });',
            "    if (!token) return NextResponse.redirect(new URL('/login', req.url));",
            '  }',
            '  return NextResponse.next();',
            '}',
            "export const config = { matcher: ['/((?!_next).*)'] };",
          ].join('\n'),
        },
        {
          path: 'app/dashboard/settings/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/export/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
      ]);
      expect(
        routesCond.find((r) => r.path === '/dashboard/settings')?.authGuards.length
      ).toBeGreaterThan(0);
      expect(routesCond.find((r) => r.path === '/api/admin/export')?.authGuards).toEqual([]);

      // 2b. Clerk `createRouteMatcher` + `auth.protect()` scopes ONLY to matched routes
      const routesClerkScoped = extractRoutes([
        {
          path: 'middleware.ts',
          content: [
            "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';",
            "const isProtectedRoute = createRouteMatcher(['/dashboard(.*)']);",
            'export default clerkMiddleware(async (auth, req) => {',
            '  if (isProtectedRoute(req)) await auth.protect();',
            '});',
            "export const config = { matcher: ['/((?!_next).*)'] };",
          ].join('\n'),
        },
        {
          path: 'app/dashboard/overview/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/open/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
      ]);
      expect(routesClerkScoped.find((r) => r.path === '/dashboard/overview')?.authGuards).toContain(
        'middleware:auth.protect'
      );
      expect(routesClerkScoped.find((r) => r.path === '/api/admin/open')?.authGuards).toEqual([]);

      // 3. Negative lookahead slash boundary `/api/((?!public).*)` and `:path+`
      const routesMatcher = extractRoutes([
        {
          path: 'middleware.ts',
          content: [
            "import { getToken } from 'next-auth/jwt';",
            'export async function middleware(req: any) {',
            '  const token = await getToken({ req });',
            '  if (!token) return new Response("denied", { status: 401 });',
            '}',
            "export const config = { matcher: ['/api/((?!public).*)', '/portal/:path+'] };",
          ].join('\n'),
        },
        {
          path: 'app/api/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/api-internal/x/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/api/admin/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/portal/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
        {
          path: 'app/portal/billing/route.ts',
          content: 'export async function GET() { return Response.json({}); }\n',
        },
      ]);
      expect(routesMatcher.find((r) => r.path === '/api')?.authGuards).toEqual([]);
      expect(routesMatcher.find((r) => r.path === '/api-internal/x')?.authGuards).toEqual([]);
      expect(routesMatcher.find((r) => r.path === '/api/admin')?.authGuards.length).toBeGreaterThan(
        0
      );
      expect(routesMatcher.find((r) => r.path === '/portal')?.authGuards).toEqual([]);
      expect(
        routesMatcher.find((r) => r.path === '/portal/billing')?.authGuards.length
      ).toBeGreaterThan(0);

      // 4. `export const GET` must NOT steal guards from subsequent non-exported `postHandler`,
      //    `export const POST = postHandler` resolves `localFns`, and imported helpers work!
      const routesApp = extractRoutes([
        {
          path: 'app/lib/session.ts',
          content: [
            'export async function checkCaller() {',
            '  return getServerSession();',
            '}',
          ].join('\n'),
        },
        {
          path: 'app/api/records/route.ts',
          content: [
            'import {',
            '  checkCaller,',
            "} from '../../lib/session';",
            'export const GET = async () => {',
            '  return Response.json({ unprotected: true });',
            '};',
            'async function postHandler() {',
            '  await checkCaller();',
            '  return Response.json({ ok: true });',
            '}',
            'export const POST = postHandler;',
          ].join('\n'),
        },
      ]);
      const getR = routesApp.find((r) => r.method === 'GET');
      const postR = routesApp.find((r) => r.method === 'POST');
      expect(getR?.authGuards).toEqual([]);
      expect(postR?.authGuards).toContain('getServerSession');
    });

    it('P1-11 & shared contract: strips multi-line unused imports in Edge Functions, supports export default & bcrypt.compare, and honors includeEdgeVerifyJwt', () => {
      const files = [
        {
          path: 'supabase/config.toml',
          content: [
            '[functions.unused-multiline]',
            'verify_jwt = false',
            '[functions.bcrypt-default]',
            'verify_jwt = false',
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
          path: 'supabase/functions/unused-multiline/index.ts',
          content: [
            'import {',
            '  verifyCaller,',
            '  corsHeaders,',
            "} from '../_shared/auth.ts';",
            'Deno.serve(async () => {',
            '  return new Response("leaked", { headers: corsHeaders() });',
            '});',
          ].join('\n'),
        },
        {
          path: 'supabase/functions/bcrypt-default/index.ts',
          content: [
            'export default {',
            '  async fetch(req: Request) {',
            '    const { key } = await req.json();',
            '    const ok = await bcrypt.compare(key, storedHash);',
            '    if (!ok) return new Response("denied", { status: 401 });',
            '    return new Response("ok");',
            '  },',
            '};',
          ].join('\n'),
        },
      ];

      const reportDefault = scanAuthParityFiles(files);
      const edgeHits = reportDefault.findings.filter(
        (f) => f.ruleId === 'auth-parity-edge-verify-jwt-unverified'
      );
      expect(edgeHits.map((f) => f.evidence.function)).toEqual(['unused-multiline']);

      // Shared contract: `includeEdgeVerifyJwt: false` disables Edge verify_jwt findings cleanly.
      const reportDisabled = scanAuthParityFiles(files, { includeEdgeVerifyJwt: false });
      expect(
        reportDisabled.findings.filter((f) => f.ruleId === 'auth-parity-edge-verify-jwt-unverified')
      ).toHaveLength(0);
    });

    it('P1-12: never auto-exempts privileged segments or mutating CRUD methods on webhooks/sso/saml/oauth/metrics/reset-password', () => {
      const makeRoute = (method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', p: string) => ({
        framework: 'express' as const,
        method,
        path: p,
        normalizedPath: p.replace(/:[A-Za-z0-9_]+/g, ':param'),
        file: 'src/routes.ts',
        line: 1,
        authGuards: [],
        roleGuards: [],
        explicitPublic: false,
        tenantParams: [],
        referencesActorScope: false,
        performsDataMutationOrRead: false,
      });

      expect(isInherentlyPublicRoute(makeRoute('DELETE', '/api/admin/webhooks/:id'))).toBe(false);
      expect(isInherentlyPublicRoute(makeRoute('PUT', '/api/orgs/:orgId/sso'))).toBe(false);
      expect(isInherentlyPublicRoute(makeRoute('PATCH', '/api/orgs/:orgId/saml'))).toBe(false);
      expect(isInherentlyPublicRoute(makeRoute('DELETE', '/api/oauth/clients/:id'))).toBe(false);
      expect(
        isInherentlyPublicRoute(makeRoute('POST', '/api/admin/users/:id/reset-password'))
      ).toBe(false);
      expect(isInherentlyPublicRoute(makeRoute('GET', '/api/admin/metrics'))).toBe(false);

      // Legitimate non-privileged public endpoints remain exempted.
      expect(isInherentlyPublicRoute(makeRoute('GET', '/api/health'))).toBe(true);
      expect(isInherentlyPublicRoute(makeRoute('POST', '/api/login'))).toBe(true);
      expect(isInherentlyPublicRoute(makeRoute('POST', '/api/webhooks/stripe'))).toBe(true);
    });

    it('P1-13: fixes Nginx remediation regex, hierarchical blocks, precedence, unix sockets, sites-available, Netlify 404/headers, Caddy, Cloudflare, Traefik, and workspace scoping', () => {
      // 1. Self-breaking Nginx remediation + regex alternation + unix socket + 2-pass server/http auth + nested location
      const nginxSafeReport = scanAuthParityFiles([
        {
          path: 'etc/nginx/sites-available/api',
          content: [
            'http {',
            '  server {',
            '    location ~* ^/api/admin(/|$) {',
            '      deny all;',
            '    }',
            '    location ~* ^/api/(internal|debug) {',
            '      auth_request /auth;',
            '      proxy_pass http://unix:/tmp/app.sock;',
            '    }',
            '    location ~* ^/api/ {',
            '      auth_request /auth;',
            '      location /api/public {',
            '        auth_request off;',
            '      }',
            '      proxy_pass http://app:3000;',
            '    }',
            '    location / {',
            '      proxy_pass http://app:3000;',
            '    }',
            '  }',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/server.ts',
          content: [
            "import express from 'express';",
            'const app = express();',
            "app.get('/api/admin/users', (_req, res) => res.json([]));",
            "app.get('/api/internal/jobs', (_req, res) => res.json([]));",
            "app.get('/api/debug/vars', (_req, res) => res.json([]));",
          ].join('\n'),
        },
      ]);
      expect(isProxyConfigPath('etc/nginx/sites-available/api')).toBe(true);
      expect(isProxyConfigPath('etc/nginx/sites-enabled/default')).toBe(true);
      expect(nginxSafeReport.proxyRules.find((r) => r.rawPath === '^/api/')?.authGuards).toContain(
        'nginx:auth_request'
      );
      expect(
        nginxSafeReport.proxyRules.find((r) => r.rawPath === '/api/public')?.authGuards
      ).toEqual([]);
      expect(
        nginxSafeReport.proxyRules.find((r) => r.rawPath === '^/api/admin(/|$)')?.normalizedPath
      ).toBe('/api/admin');
      expect(
        nginxSafeReport.findings.filter((f) => f.ruleId === 'auth-parity-proxy-origin-mismatch')
      ).toHaveLength(0);

      // 2. Nginx `limit_except`, conditional `if ($bad_bot) { return 403; }`, and regex overriding non-`^~` prefix
      const nginxVulnReport = scanAuthParityFiles([
        {
          path: 'deploy/nginx.conf',
          content: [
            'server {',
            '  location /admin {',
            '    limit_except GET {',
            '      auth_request /auth;',
            '      deny all;',
            '    }',
            '    proxy_pass http://app:3000;',
            '  }',
            '  location /api/ops {',
            '    auth_request /auth;',
            '    proxy_pass http://app:3000;',
            '  }',
            '  location ~* ^/api/ {',
            '    proxy_pass http://app:3000;',
            '  }',
            '  location / {',
            '    if ($bad_bot) { return 403; }',
            '    proxy_pass http://app:3000;',
            '  }',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/server.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/admin/users', (c) => c.json([]));",
            "app.get('/api/ops/nodes', (c) => c.json([]));",
            "app.get('/debug/pprof', (c) => c.json({}));",
          ].join('\n'),
        },
      ]);
      const exposedPrefixes = nginxVulnReport.findings
        .filter((f) => f.evidence.mismatch_kind === 'unprotected-sensitive-origin')
        .map((f) => f.evidence.sensitive_prefix)
        .sort();
      expect(exposedPrefixes).toEqual(['/admin', '/api/ops', '/debug']);

      // 2b. Nginx `^~` prefix priority, `=` exact match, and 2-pass post-location/http auth inheritance
      const nginxPrecedenceReport = scanAuthParityFiles([
        {
          path: 'deploy/nginx-precedence.conf',
          content: [
            'http {',
            '  server {',
            '    location ^~ /api/ops {',
            '      auth_request /auth;',
            '      proxy_pass http://app:3000;',
            '    }',
            '    location = /metrics {',
            '      deny all;',
            '    }',
            '    location ~* ^/api/ {',
            '      proxy_pass http://app:3000;',
            '    }',
            '  }',
            '  server {',
            '    location / {',
            '      proxy_pass http://app:3000;',
            '    }',
            '    auth_request /global-auth;',
            '  }',
            '}',
          ].join('\n'),
        },
        {
          path: 'src/server.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/ops/nodes', (c) => c.json([]));",
            "app.get('/metrics', (c) => c.text('ok'));",
          ].join('\n'),
        },
      ]);
      expect(
        nginxPrecedenceReport.findings.filter(
          (f) => f.ruleId === 'auth-parity-proxy-origin-mismatch'
        )
      ).toHaveLength(0);

      // 3. Netlify `/* /404.html 404` exempted from 5C; `[redirects.headers]` does NOT flush before `[redirects.conditions]`
      const netlifyReport = scanAuthParityFiles([
        {
          path: 'public/_redirects',
          content: '/* /404.html 404\n',
        },
        {
          path: 'netlify.toml',
          content: [
            '[[redirects]]',
            '  from = "/admin/*"',
            '  to = "/admin/:splat"',
            '  status = 200',
            '  force = false',
            '  [redirects.headers]',
            '    X-Frame-Options = "DENY"',
            '  [redirects.conditions]',
            '    Role = ["admin"]',
          ].join('\n'),
        },
      ]);
      expect(netlifyReport.findings.some((f) => f.file === 'public/_redirects')).toBe(false);
      expect(
        netlifyReport.findings.some(
          (f) => f.file === 'netlify.toml' && f.evidence.roles === 'admin'
        )
      ).toBe(true);

      // 4. Caddy site-wide forward_auth, non-path @bot matcher, nested handle isolation, and path_regexp with name
      const caddyRules = extractProxyRules([
        {
          path: 'deploy/site-auth.Caddyfile',
          content: [
            'secure.example.com {',
            '  @bot remote_ip 1.2.3.4',
            '  respond @bot 403',
            '  @api path_regexp myregex ^/api/admin/.*',
            '  forward_auth auth:9000 {',
            '    uri /verify',
            '  }',
            '  reverse_proxy @api origin:3000',
            '  reverse_proxy origin:3000',
            '}',
          ].join('\n'),
        },
        {
          path: 'deploy/nested.Caddyfile',
          content: [
            'app.example.com {',
            '  handle / {',
            '    handle /admin/* {',
            '      forward_auth auth:9000',
            '      reverse_proxy origin:3000',
            '    }',
            '    reverse_proxy origin:3000',
            '  }',
            '}',
          ].join('\n'),
        },
      ]);
      // Non-path `@bot` must NOT produce a `/` deny rule!
      expect(
        caddyRules.some((r) => r.file === 'deploy/site-auth.Caddyfile' && r.deniesAccess)
      ).toBe(false);
      // `path_regexp myregex ^/api/admin/.*` must NOT emit bogus `/myregex`!
      expect(caddyRules.some((r) => r.normalizedPath === '/myregex')).toBe(false);
      expect(
        caddyRules.find(
          (r) => r.file === 'deploy/site-auth.Caddyfile' && r.rawPath === '^/api/admin/.*'
        )?.normalizedPath
      ).toBe('/api/admin');
      // Site-wide forward_auth protects site's reverse_proxy!
      expect(
        caddyRules.find(
          (r) =>
            r.file === 'deploy/site-auth.Caddyfile' &&
            r.action === 'proxy' &&
            r.normalizedPath === '/'
        )?.authGuards
      ).toContain('caddy:forward_auth');
      // Nested handle isolation: outer `handle /` must NOT inherit inner `handle /admin/*` forward_auth!
      expect(
        caddyRules.find((r) => r.file === 'deploy/nested.Caddyfile' && r.normalizedPath === '/')
          ?.authGuards
      ).toEqual([]);
      expect(
        caddyRules.find(
          (r) => r.file === 'deploy/nested.Caddyfile' && r.normalizedPath === '/admin'
        )?.authGuards
      ).toContain('caddy:forward_auth');

      // 5. Cloudflare multi-line wrangler.toml, [[env.*.routes]], Access policies bypass, bare domain -> `/`, JSON line numbers; Traefik negated !PathPrefix
      const cfTraefikRules = extractProxyRules([
        {
          path: 'wrangler.toml',
          content: [
            'routes = [',
            '  { pattern = "example.com/api/*", zone_name = "example.com" },',
            ']',
            '[[env.production.routes]]',
            'pattern = "admin.example.com"',
          ].join('\n'),
        },
        {
          path: 'cloudflare-access-policy.json',
          content: [
            '{',
            '  "applications": [',
            '    {',
            '      "domain": "admin.example.com",',
            '      "policies": [{ "decision": "bypass" }]',
            '    }',
            '  ]',
            '}',
          ].join('\n'),
        },
        {
          path: 'dist/_routes.json',
          content: [
            '{',
            '  "version": 1,',
            '  "include": [',
            '    "/*"',
            '  ],',
            '  "exclude": [',
            '    "/api/admin/*"',
            '  ]',
            '}',
          ].join('\n'),
        },
        {
          path: 'deploy/traefik-dynamic.yaml',
          content: [
            'http:',
            '  routers:',
            '    api:',
            '      rule: "Host(`api.example.com`) && !PathPrefix(`/api/public`)"',
            '      service: origin',
          ].join('\n'),
        },
      ]);
      const wranglerRules = cfTraefikRules.filter((r) => r.file === 'wrangler.toml');
      expect(wranglerRules.map((r) => r.normalizedPath)).toEqual(['/api', '/']);
      const jsoncRules = extractProxyRules([
        {
          path: 'wrangler.jsonc',
          content: [
            '{',
            '  // worker routes',
            '  "routes": [',
            '    { "pattern": "example.com/api/*" }',
            '  ]',
            '}',
          ].join('\n'),
        },
      ]);
      expect(jsoncRules[0]).toMatchObject({ normalizedPath: '/api', line: 4 });
      const accessRule = cfTraefikRules.find((r) => r.file === 'cloudflare-access-policy.json');
      expect(accessRule).toMatchObject({
        normalizedPath: '/',
        action: 'allow',
        authGuards: [],
        line: 4,
      });
      const routesExclude = cfTraefikRules.find(
        (r) => r.file === 'dist/_routes.json' && r.action === 'exclude'
      );
      expect(routesExclude?.line).toBe(7);
      const traefikRules = cfTraefikRules.filter((r) => r.proxy === 'traefik');
      expect(traefikRules.map((r) => r.normalizedPath)).toEqual(['/']);

      // 6. Workspace scoping: `apps/marketing/nginx.conf` must NOT match `apps/api/src/routes.ts`
      const wsReport = scanAuthParityFiles([
        {
          path: 'apps/marketing/nginx.conf',
          content: 'server {\n  location / {\n    proxy_pass http://marketing:3000;\n  }\n}\n',
        },
        {
          path: 'apps/api/src/routes.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/internal/debug', (c) => c.json({}));",
          ].join('\n'),
        },
      ]);
      expect(wsReport.findings).toHaveLength(0);
    });

    it('P1-14: inspects Python Depends() def bodies, propagates FastAPI/Flask parent guards & multi-hop mod.router mounts, and parses tuple/set methods', () => {
      const routes = extractRoutes([
        {
          path: 'backend/deps.py',
          content: [
            'from fastapi import Depends',
            'from fastapi.security import OAuth2PasswordBearer',
            'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")',
            'def get_viewer(token: str = Depends(oauth2_scheme)):',
            '    return decode_user(token)',
            'def get_db():',
            '    return db_session()',
          ].join('\n'),
        },
        {
          path: 'backend/main.py',
          content: [
            'from fastapi import FastAPI, Depends',
            'from .deps import get_viewer',
            'from .routers import api',
            'app = FastAPI(dependencies=[Depends(get_viewer)])',
            'app.include_router(api.router, prefix="/api")',
          ].join('\n'),
        },
        {
          path: 'backend/routers/api.py',
          content: [
            'from fastapi import APIRouter',
            'from . import admin',
            'router = APIRouter()',
            'router.include_router(admin.router, prefix="/admin")',
          ].join('\n'),
        },
        {
          path: 'backend/routers/admin.py',
          content: [
            'from fastapi import APIRouter, Depends',
            'from ..deps import get_db',
            'router = APIRouter()',
            '@router.get("/users")',
            'async def list_users(db=Depends(get_db)):',
            '    return []',
          ].join('\n'),
        },
        {
          path: 'backend/flask_app.py',
          content: [
            'from flask import Flask',
            'from .flask_bp import admin_bp',
            'app = Flask(__name__)',
            '@app.before_request',
            'def enforce_session():',
            '    if not verify_session():',
            '        abort(401)',
            'app.register_blueprint(admin_bp, url_prefix="/flask/admin")',
          ].join('\n'),
        },
        {
          path: 'backend/flask_bp.py',
          content: [
            'from flask import Blueprint',
            'admin_bp = Blueprint("admin", __name__)',
            '@admin_bp.route("/purge", methods=("POST",))',
            'def purge():',
            '    return {}',
            '@admin_bp.route("/wipe", methods={"DELETE"})',
            'def wipe():',
            '    return {}',
          ].join('\n'),
        },
      ]);

      const fastApiRoute = routes.find((r) => r.path === '/api/admin/users');
      expect(fastApiRoute?.authGuards).toContain('OAuth2PasswordBearer');

      const flaskPost = routes.find((r) => r.path === '/flask/admin/purge');
      expect(flaskPost?.method).toBe('POST');
      expect(flaskPost?.authGuards).toContain('verify_session');

      const flaskDel = routes.find((r) => r.path === '/flask/admin/wipe');
      expect(flaskDel?.method).toBe('DELETE');
      expect(flaskDel?.authGuards).toContain('verify_session');

      // Ensure `Depends(get_db)` alone does NOT mark a standalone route authenticated
      const dbOnlyRoutes = extractRoutes([
        {
          path: 'backend/solo.py',
          content: [
            'from fastapi import APIRouter, Depends',
            'def get_db():',
            '    return session',
            'router = APIRouter()',
            '@router.get("/items")',
            'def items(db=Depends(get_db)):',
            '    return []',
          ].join('\n'),
        },
      ]);
      expect(dbOnlyRoutes[0]?.authGuards).toEqual([]);
    });

    it('P2-22, P2-23, P2-24: fixes JSX blankJsCode, BOLA logging FN, requireRole("admin"), workspaceRootOf, per-router caseSensitive + app.set, and middleware-style app.all', () => {
      // P2-22: JSX closing tags on same line must NOT be blanked as a regex literal
      const jsx = 'const el = <div>hello</div><span>{requireAdmin()}</span>;';
      expect(blankJsCode(jsx)).toContain('requireAdmin()');

      // P2-23: workspaceRootOf covers workers/*, backend/, frontend/
      expect(workspaceRootOf('workers/edge/src/index.ts')).toBe('workers/edge');
      expect(workspaceRootOf('backend/main.py')).toBe('backend');
      expect(workspaceRootOf('frontend/app/page.tsx')).toBe('frontend');

      // P2-23: BOLA logging `console.log(req.user.id)` must NOT suppress BOLA; `requireRole('admin')` exempts global admin
      const bolaReport = scanAuthParityFiles([
        {
          path: 'src/routes/orgs.ts',
          content: [
            "import { Router } from 'express';",
            'const router = Router();',
            "router.get('/api/orgs/:orgId/a', requireAuth, async (req, res) => {",
            '  if (req.user.orgId !== req.params.orgId) return res.status(403).end();',
            '  return res.json(await prisma.item.findMany({ where: { orgId: req.params.orgId } }));',
            '});',
            "router.get('/api/orgs/:orgId/b', requireAuth, async (req, res) => {",
            '  const { orgId } = req.user;',
            '  return res.json(await prisma.item.findMany({ where: { orgId } }));',
            '});',
            "router.get('/api/orgs/:orgId/c', requireAuth, async (req, res) => {",
            '  return res.json(await db.from("items").eq("org_id", session.orgId));',
            '});',
            '// BOLA bug: only logs req.user.id, never scopes query!',
            "router.get('/api/orgs/:orgId/leak', requireAuth, async (req, res) => {",
            '  console.log("actor:", req.user.id);',
            '  return res.json(await prisma.invoice.findMany({ where: { orgId: req.params.orgId } }));',
            '});',
            '// Global admin via requireRole("admin") should be recognized by GLOBAL_ADMIN_GUARD_RE',
            "router.get('/api/orgs/:orgId/admin-audit', requireRole('admin'), async (req, res) => {",
            '  return res.json(await prisma.invoice.findMany({ where: { orgId: req.params.orgId } }));',
            '});',
          ].join('\n'),
        },
      ]);
      const bolaHits = bolaReport.findings.filter(
        (f) => f.ruleId === 'auth-parity-bola-idor-outlier'
      );
      expect(bolaHits.map((f) => f.routePath)).toEqual(['/api/orgs/:orgId/leak']);
      const adminAudit = bolaReport.routes.find((r) => r.path === '/api/orgs/:orgId/admin-audit');
      expect(adminAudit?.roleGuards).toContain('requireRole:admin');

      // P2-24: per-router caseSensitive + `app.set('case sensitive routing', true)` + middleware-style `app.all('/api/*', requireAuth)`
      const expressRoutes = extractRoutes([
        {
          path: 'src/server.ts',
          content: [
            "import express, { Router } from 'express';",
            'const app = express();',
            "app.set('case sensitive routing', true);",
            "app.all('/api/admin/*', requireAdmin);",
            "app.get('/api/admin/users', (_req, res) => res.json([]));",
            'const csRouter = Router({ caseSensitive: true });',
            "csRouter.get('/cs/a', requireAuth, (_req, res) => res.json({}));",
            'const ciRouter = Router();',
            "ciRouter.get('/ci/b', requireAuth, (_req, res) => res.json({}));",
          ].join('\n'),
        },
      ]);
      // Middleware-style `app.all('/api/admin/*', requireAdmin)` must NOT emit an `ALL` route, and MUST protect `/api/admin/users`!
      expect(expressRoutes.some((r) => r.method === 'ALL')).toBe(false);
      const adminUsers = expressRoutes.find((r) => r.path === '/api/admin/users');
      expect(adminUsers?.roleGuards).toContain('requireAdmin');
      expect(adminUsers?.caseInsensitiveRouting).toBe(false);
      // Per-router caseSensitive does NOT bleed from `csRouter` to `ciRouter`!
      expect(expressRoutes.find((r) => r.path === '/cs/a')?.caseInsensitiveRouting).toBe(false);
      expect(expressRoutes.find((r) => r.path === '/ci/b')?.caseInsensitiveRouting).toBe(true);
    });
  });

  describe('v2 multi-framework expansion: Django, Go (chi/gin/net/http), Rust (axum/actix-web), and v2 matrix rules', () => {
    it('extracts Django urls.py + views.py routes with @login_required, @staff_member_required, and detects missing-auth + BOLA + role downgrade', () => {
      const report = scanAuthParityFiles([
        {
          path: 'backend/orders/urls.py',
          content: [
            'from django.urls import path',
            'from . import views',
            'urlpatterns = [',
            "    path('api/orders/<int:order_id>/', views.order_detail),",
            "    path('api/orders/<int:order_id>/cancel/', views.cancel_order),",
            "    path('api/orders/<int:order_id>/invoice/', views.order_invoice),",
            "    path('api/orders/create/', views.create_order),",
            "    path('api/admin/users/', views.admin_users),",
            "    path('api/admin/roles/', views.admin_roles),",
            "    path('api/billing/export/', views.billing_export),",
            ']',
          ].join('\n'),
        },
        {
          path: 'backend/orders/views.py',
          content: [
            'from django.contrib.auth.decorators import login_required',
            'from django.contrib.admin.views.decorators import staff_member_required',
            'from django.views.decorators.http import require_POST',
            '',
            '@login_required',
            'def order_detail(request, order_id):',
            '    return Order.objects.get(id=order_id, user=request.user)',
            '',
            '@login_required',
            '@require_POST',
            'def cancel_order(request, order_id):',
            '    order = Order.objects.get(id=order_id, owner=request.user)',
            '    order.delete()',
            '',
            '@login_required',
            'def order_invoice(request, order_id):',
            '    # Missing request.user tenant/owner scoping -> BOLA!',
            '    return Order.objects.get(id=order_id)',
            '',
            '@require_POST',
            'def create_order(request):',
            '    # Missing @login_required on mutating POST route!',
            '    return Order.objects.create(total=100)',
            '',
            '@staff_member_required',
            'def admin_users(request):',
            '    return User.objects.all()',
            '',
            '@staff_member_required',
            'def admin_roles(request):',
            '    return Role.objects.all()',
            '',
            '@login_required',
            'def billing_export(request):',
            '    # Privileged billing export with only @login_required in RBAC workspace!',
            '    return Invoice.objects.all()',
          ].join('\n'),
        },
      ]);

      expect(report.routes.every((r) => r.framework === 'django')).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-sibling-outlier' &&
            f.routePath === '/api/orders/create' &&
            f.method === 'POST' &&
            f.severity === 'critical'
        )
      ).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-bola-idor-outlier' &&
            f.routePath === '/api/orders/<int:order_id>/invoice'
        )
      ).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-role-downgrade-outlier' &&
            f.routePath === '/api/billing/export'
        )
      ).toBe(true);
    });

    it('extracts Go chi, gin, and net/http routes, detects mutating sibling outlier + BOLA, and skips *_test.go', () => {
      const report = scanAuthParityFiles([
        {
          path: 'services/api/chi_routes.go',
          content: [
            'package api',
            'import "github.com/go-chi/chi/v5"',
            'func SetupChi(r chi.Router) {',
            '  r.Route("/api/projects", func(r chi.Router) {',
            '    r.Group(func(r chi.Router) {',
            '      r.Use(RequireAuth)',
            '      r.Get("/{id}", getProject)',
            '      r.Patch("/{id}", updateProject)',
            '      r.Delete("/{id}", deleteProject)',
            '    })',
            '    // Missing RequireAuth on mutating POST route!',
            '    r.Post("/import", importProject)',
            '  })',
            '}',
            'func getProject(w http.ResponseWriter, r *http.Request) {',
            '  user := UserFromContext(r.Context())',
            '  db.QueryRow("SELECT * FROM projects WHERE id = $1 AND org_id = $2", id, user.OrgID)',
            '}',
            'func updateProject(w http.ResponseWriter, r *http.Request) {',
            '  user := UserFromContext(r.Context())',
            '  db.Exec("UPDATE projects SET name=$1 WHERE id=$2 AND org_id=$3", name, id, user.OrgID)',
            '}',
            'func deleteProject(w http.ResponseWriter, r *http.Request) {',
            '  // Direct DB delete without user.OrgID scoping -> BOLA!',
            '  db.Exec("DELETE FROM projects WHERE id=$1", id)',
            '}',
            'func importProject(w http.ResponseWriter, r *http.Request) {',
            '  db.Exec("INSERT INTO projects VALUES ($1)", name)',
            '}',
          ].join('\n'),
        },
        {
          path: 'services/billing/gin_routes.go',
          content: [
            'package billing',
            'import "github.com/gin-gonic/gin"',
            'func SetupGin() {',
            '  r := gin.Default()',
            '  g := r.Group("/api/invoices", AuthMiddleware())',
            '  g.GET("/:id", getInvoice)',
            '  g.POST("/", createInvoice)',
            '  // Unguarded mutating sibling outside group!',
            '  r.DELETE("/api/invoices/:id", deleteInvoice)',
            '}',
          ].join('\n'),
        },
        {
          path: 'services/net/http_routes.go',
          content: [
            'package netapi',
            'import "net/http"',
            'func Register(mux *http.ServeMux) {',
            '  mux.Handle("GET /api/tokens", RequireAuth(listTokens))',
            '  mux.Handle("POST /api/tokens", RequireAuth(createToken))',
            '  mux.HandleFunc("DELETE /api/tokens/{id}", deleteToken)',
            '}',
          ].join('\n'),
        },
        // Go unit test file MUST be ignored by isTestFilePath!
        {
          path: 'services/api/chi_routes_test.go',
          content: [
            'package api',
            'import "github.com/go-chi/chi/v5"',
            'func TestDummy() {',
            '  r := chi.NewRouter()',
            '  r.Post("/api/projects/evil-test-fixture", importProject)',
            '}',
          ].join('\n'),
        },
      ]);

      expect(report.routes.some((r) => r.file.endsWith('_test.go'))).toBe(false);
      expect(report.routes.some((r) => r.framework === 'go-chi')).toBe(true);
      expect(report.routes.some((r) => r.framework === 'go-gin')).toBe(true);
      expect(report.routes.some((r) => r.framework === 'go-nethttp')).toBe(true);

      const siblingPaths = report.findings
        .filter((f) => f.ruleId === 'auth-parity-sibling-outlier')
        .map((f) => f.routePath);
      expect(siblingPaths).toContain('/api/projects/import');
      expect(siblingPaths).toContain('/api/invoices/:id');
      expect(siblingPaths).toContain('/api/tokens/{id}');

      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-bola-idor-outlier' &&
            f.routePath === '/api/projects/{id}' &&
            f.method === 'DELETE'
        )
      ).toBe(true);
    });

    it('extracts Rust axum and actix-web routes, catches missing-auth + role downgrade + BOLA, and ignores #[cfg(test)] modules', () => {
      const report = scanAuthParityFiles([
        {
          path: 'services/rust-axum/src/main.rs',
          content: [
            'use axum::{Router, routing::{get, post, delete}, middleware};',
            'async fn get_doc(user: AuthUser) {',
            '    sqlx::query!("SELECT * FROM docs WHERE id = $1 AND org_id = $2", id, user.org_id).fetch_one(&pool).await;',
            '}',
            'async fn update_doc(user: AuthUser) {',
            '    sqlx::query!("UPDATE docs SET title = $1 WHERE id = $2 AND org_id = $3", t, id, user.org_id).execute(&pool).await;',
            '}',
            'async fn delete_doc(user: AuthUser) {',
            '    // Missing user.org_id scoping -> BOLA!',
            '    sqlx::query!("DELETE FROM docs WHERE id = $1", id).execute(&pool).await;',
            '}',
            'async fn import_docs() {',
            '    sqlx::query!("INSERT INTO docs VALUES ($1)", x).execute(&pool).await;',
            '}',
            'pub fn app() -> Router {',
            '    let authed = Router::new()',
            '        .route("/api/docs/:id", get(get_doc).patch(update_doc).delete(delete_doc))',
            '        .route_layer(middleware::from_fn(require_auth));',
            '    Router::new()',
            '        .merge(authed)',
            '        .route("/api/docs/import", post(import_docs))',
            '}',
            '#[cfg(test)]',
            'mod tests {',
            '    use axum::{Router, routing::post};',
            '    fn fake_router() -> Router {',
            '        Router::new().route("/api/docs/test-only", post(import_docs))',
            '    }',
            '}',
          ].join('\n'),
        },
        {
          path: 'services/rust-actix/src/admin.rs',
          content: [
            'use actix_web::{get, post, delete, web};',
            '#[get("/api/admin/users")]',
            '#[protect("ADMIN")]',
            'async fn list_users(user: AuthUser) {}',
            '#[post("/api/admin/users")]',
            '#[protect("ADMIN")]',
            'async fn create_user(user: AuthUser) {}',
            '#[get("/api/admin/export")]',
            'async fn export_users(user: AuthUser) {}',
            '#[delete("/api/admin/tokens/{id}")]',
            'async fn purge_token() {}',
          ].join('\n'),
        },
      ]);

      expect(report.routes.some((r) => r.path === '/api/docs/test-only')).toBe(false);
      expect(report.routes.some((r) => r.framework === 'rust-axum')).toBe(true);
      expect(report.routes.some((r) => r.framework === 'rust-actix')).toBe(true);

      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-sibling-outlier' &&
            f.framework === 'rust-axum' &&
            f.routePath === '/api/docs/import'
        )
      ).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-bola-idor-outlier' &&
            f.framework === 'rust-axum' &&
            f.routePath === '/api/docs/:id' &&
            f.method === 'DELETE'
        )
      ).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-role-downgrade-outlier' &&
            f.framework === 'rust-actix' &&
            f.routePath === '/api/admin/export'
        )
      ).toBe(true);
      expect(
        report.findings.some(
          (f) =>
            f.ruleId === 'auth-parity-sibling-outlier' &&
            f.framework === 'rust-actix' &&
            f.routePath === '/api/admin/tokens/{id}'
        )
      ).toBe(true);
    });

    it('catches same-file mutating route missing auth even with a single guarded sibling, while keeping safe public/explicit routes silent', () => {
      const report = scanAuthParityFiles([
        {
          path: 'src/routes/orders.ts',
          content: [
            "import { Hono } from 'hono';",
            'const app = new Hono();',
            "app.get('/api/orders', requireAuth, (c) => c.json([]));",
            "app.post('/api/orders', (c) => c.json({ ok: true }));",
            '// panoptes-auth: public',
            "app.get('/api/orders/status', (c) => c.json({ ok: true }));",
            'export default app;',
          ].join('\n'),
        },
      ]);

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0]).toMatchObject({
        ruleId: 'auth-parity-sibling-outlier',
        severity: 'critical',
        method: 'POST',
        routePath: '/api/orders',
      });
    });
  });
});
