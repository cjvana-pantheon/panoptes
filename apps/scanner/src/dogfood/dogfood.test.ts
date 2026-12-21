import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ptaasEngagementCreate, ptaasReportImport } from '@panoptes/capabilities';
import { readReportContainer, reportInput } from '@panoptes/core/intake';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectDocument } from '../../../../packages/capabilities/src/intake-document.js';
import {
  CHECK_CLASSES,
  CHECK_CLASS_IDS,
  DOGFOOD_DIR_NAME,
  DOGFOOD_GITIGNORE_FILE,
  DOGFOOD_LOCK_FILE,
  DOGFOOD_STATE_FILE,
  DogfoodValidationError,
  PROBE_TEMPLATES,
  PROBE_TEMPLATE_IDS,
  PROBE_TEMPLATE_LIST,
  SURFACE_KINDS,
  addEvidence,
  addFinding,
  addPrincipal,
  appendScopeRefusals,
  checkFileInScope,
  checkTargetInScope,
  checkUrlInScope,
  computeCoverageSummary,
  createEngagement,
  createManualSurface,
  createScopeEntry,
  deriveProbePlan,
  deriveReviewPlan,
  deriveSurfaceProbeTemplates,
  detectSecretLeakLabels,
  discoverRepoSurface,
  dogfoodToPtaasPayload,
  dogfoodToSarif,
  generateDogfoodReportMarkdown,
  importJsonlSurface,
  importOpenApiSurface,
  initEngagementStore,
  loadEngagement,
  matchCidr,
  matchFileGlob,
  mergeSurfaces,
  nextCheck,
  normalizeRepoRelativePath,
  normalizeUrlPath,
  readRegularFileSafe,
  recheckFinding,
  recordBulkChecksJsonl,
  recordCheckOutcome,
  recordScopeRefusal,
  renderProbePlanMarkdown,
  saveEngagement,
  withEngagementLock,
} from './index.js';

const POSIX = process.platform !== 'win32';
const tempDirs: string[] = [];

function makeTempDir(prefix = 'panoptes-dogfood-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('dogfood scope matcher and refusal audit log', () => {
  it('matches hostnames, wildcards, explicit host:port (rejecting mismatched ports), path prefixes, and IPv4/IPv6 CIDRs', () => {
    const scope = [
      createScopeEntry('*.northwind.example'),
      createScopeEntry('api.acme.example:8443'),
      createScopeEntry('https://edge.acme.example:8443/api/v1'),
      createScopeEntry('/v2/public'),
      createScopeEntry('10.20.0.0/16'),
      createScopeEntry('2001:db8::/32'),
      createScopeEntry('apps/**/*.ts'),
    ];

    // Hostname wildcard
    expect(checkTargetInScope('app.northwind.example', scope).allowed).toBe(true);
    expect(checkTargetInScope('a.b.northwind.example', scope).allowed).toBe(true);
    expect(checkTargetInScope('northwind.example', scope).allowed).toBe(false);
    expect(checkTargetInScope('evilnorthwind.example', scope).allowed).toBe(false);

    // Explicit host:port strictly rejects mismatched or missing ports
    expect(checkTargetInScope('api.acme.example:8443', scope).allowed).toBe(true);
    expect(checkUrlInScope('https://api.acme.example:8443/v2/public/health', scope).allowed).toBe(
      true
    );
    const mismatchUrl = checkUrlInScope('https://api.acme.example/v2/public/health', scope);
    expect(mismatchUrl.allowed).toBe(false);
    expect(mismatchUrl.reason).toContain('Port mismatch');
    expect(checkTargetInScope('api.acme.example:9000', scope).allowed).toBe(false);
    expect(checkTargetInScope('api.acme.example', scope).allowed).toBe(false);

    // Origin-bound path prefix enforces both exact port and segment-bounded prefix
    expect(checkUrlInScope('https://edge.acme.example:8443/api/v1/orders', scope).allowed).toBe(
      true
    );
    expect(checkUrlInScope('https://edge.acme.example:8443/api/v10/orders', scope).allowed).toBe(
      false
    );
    expect(checkUrlInScope('https://edge.acme.example/api/v1/orders', scope).allowed).toBe(false);

    // Bare path prefix boundary check
    expect(checkTargetInScope('/v2/public/status', scope).allowed).toBe(true);
    expect(checkTargetInScope('/v2/public2', scope).allowed).toBe(false);

    // IPv4 & IPv6 CIDR matching
    expect(matchCidr('10.20.0.0/16', '10.20.5.99')).toBe(true);
    expect(matchCidr('10.20.0.0/16', '10.21.0.1')).toBe(false);
    expect(matchCidr('10.20.0.0/16', '010.20.0.1')).toBe(false);
    expect(matchCidr('2001:db8::/32', '2001:db8:abcd::42')).toBe(true);
    expect(matchCidr('2001:db8::/32', '2001:db9::1')).toBe(false);
    expect(matchCidr('::ffff:192.0.2.0/120', '::ffff:192.0.2.55')).toBe(true);
    expect(checkTargetInScope('10.20.4.2', scope).allowed).toBe(true);
    expect(checkTargetInScope('2001:db8::99', scope).allowed).toBe(true);
    expect(checkTargetInScope('198.51.100.7', scope).allowed).toBe(false);

    // Repo-relative glob matching (linear segment DP)
    expect(checkFileInScope('apps/api/src/routes.ts', scope).allowed).toBe(true);
    expect(checkFileInScope('packages/core/src/index.ts', scope).allowed).toBe(false);
    expect(checkFileInScope('../etc/passwd', scope).allowed).toBe(false);
    expect(checkFileInScope('/etc/passwd', scope).allowed).toBe(false);
  });

  it('evaluates pathological file globs in linear time (zero ReDoS) and logs scope refusals', () => {
    const start = Date.now();
    const evilPattern = `${'*a'.repeat(25)}*b`;
    const evilInput = 'a'.repeat(180);
    expect(matchFileGlob(evilPattern, evilInput)).toBe(false);
    expect(Date.now() - start).toBeLessThan(200);

    const eng = createEngagement({ name: 'Scope Audit Test' });
    recordScopeRefusal(eng, {
      source: 'scope-check',
      target: 'https://out-of-scope.example/admin',
      reason: 'outside scope',
      timestamp: '2026-01-01T00:00:00.000Z',
    });
    recordScopeRefusal(eng, {
      source: 'scope-check',
      target: 'https://out-of-scope.example/admin',
      reason: 'outside scope',
      timestamp: '2026-01-01T00:05:00.000Z',
    });
    expect(eng.scopeRefusals).toHaveLength(1);
    expect(eng.scopeRefusals[0]?.count).toBe(2);
    expect(eng.scopeRefusals[0]?.timestamp).toBe('2026-01-01T00:05:00.000Z');
  });
});

describe('multi-surface static discovery and importers', () => {
  it('imports OpenAPI 3.x operations, drops out-of-scope servers/paths, and detects auth/tenant inputs', () => {
    const openApiDoc = {
      openapi: '3.0.3',
      servers: [
        { url: 'https://api.northwind.example:8443/api/v1' },
        { url: 'https://other-vendor.example/api/v1' },
      ],
      security: [{ bearerAuth: [] }],
      paths: {
        '/projects/{projectId}': {
          parameters: [
            { name: 'projectId', in: 'path', required: true, schema: { type: 'string' } },
          ],
          get: {
            summary: 'Get project by ID',
            responses: { '200': { description: 'ok' } },
          },
          delete: {
            summary: 'Delete project',
            tags: ['admin'],
            responses: { '204': { description: 'deleted' } },
          },
        },
        '/webhooks/inbound': {
          post: {
            summary: 'Public inbound webhook',
            security: [],
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['callbackUrl'],
                    properties: {
                      callbackUrl: { type: 'string' },
                      eventType: { type: 'string' },
                    },
                  },
                },
              },
            },
            responses: { '200': { description: 'ok' } },
          },
        },
      },
    };

    const scope = [createScopeEntry('api.northwind.example:8443')];
    const res = importOpenApiSurface(openApiDoc, scope, { now: '2026-01-02T00:00:00.000Z' });
    expect(res.surfaces).toHaveLength(3);
    expect(res.refusals).toHaveLength(1);
    expect(res.refusals[0]?.target).toBe('https://other-vendor.example/api/v1');

    const getProject = res.surfaces.find(
      (s) => s.identifier === 'GET /api/v1/projects/{projectId}'
    );
    expect(getProject?.authDeclared).toBe(true);
    expect(getProject?.reach).toBe('authenticated');
    expect(getProject?.hasTenantParams).toBe(true);
    expect(getProject?.inputs).toContainEqual(
      expect.objectContaining({ name: 'projectId', location: 'path', required: true })
    );

    const delProject = res.surfaces.find(
      (s) => s.identifier === 'DELETE /api/v1/projects/{projectId}'
    );
    expect(delProject?.reach).toBe('tenant-admin');

    const webhook = res.surfaces.find((s) => s.identifier === 'POST /api/v1/webhooks/inbound');
    expect(webhook?.authDeclared).toBe(false);
    expect(webhook?.reach).toBe('internet');
    expect(webhook?.inputs.map((i) => i.name)).toContain('callbackUrl');
  });

  it('imports bounded JSONL surfaces with schema validation and scope filtering', () => {
    const scope = [createScopeEntry('api.northwind.example'), createScopeEntry('apps/**')];
    const jsonl = [
      JSON.stringify({
        kind: 'http',
        identifier: 'POST /api/export',
        url: 'https://api.northwind.example/api/export',
        method: 'POST',
        reach: 'authenticated',
      }),
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /secret',
        url: 'https://blocked.example/secret',
      }),
      JSON.stringify({
        kind: 'config-parser',
        identifier: 'nginx:edge-headers',
        filePath: 'apps/edge/nginx.conf',
        reach: 'internet',
        tags: ['proxy'],
      }),
    ].join('\n');

    const res = importJsonlSurface(jsonl, scope);
    expect(res.surfaces).toHaveLength(2);
    expect(res.refusals).toHaveLength(1);
    expect(res.refusals[0]?.target).toBe('https://blocked.example/secret');

    expect(() => importJsonlSurface('{"kind":"not-a-kind","identifier":"x"}\n', scope)).toThrow(
      DogfoodValidationError
    );
  });

  it('discovers HTTP, RLS SQL, CLI, AI/MCP, GHA workflows, Compose ports, and desktop update channels safely while refusing symlinks', () => {
    const repo = makeTempDir('panoptes-dogfood-repo-');
    const outsideFile = join(makeTempDir('panoptes-dogfood-outside-'), 'secret.ts');
    writeFileSync(outsideFile, "app.get('/outside-leak', handler);\n", 'utf8');

    mkdirSync(join(repo, 'apps', 'api', 'src'), { recursive: true });
    mkdirSync(join(repo, 'apps', 'web', 'app', 'api', 'orders', '[orderId]'), { recursive: true });
    mkdirSync(join(repo, 'services', 'py'), { recursive: true });
    mkdirSync(join(repo, 'supabase', 'migrations'), { recursive: true });
    mkdirSync(join(repo, '.github', 'workflows'), { recursive: true });
    mkdirSync(join(repo, '.cursor'), { recursive: true });
    mkdirSync(join(repo, 'desktop', 'src-tauri'), { recursive: true });
    mkdirSync(join(repo, 'excluded'), { recursive: true });

    // Express/Hono HTTP routes
    writeFileSync(
      join(repo, 'apps', 'api', 'src', 'routes.ts'),
      [
        "app.get('/api/v1/projects/:projectId', requireAuth, getProject);",
        "app.post('/api/v1/public/callback', handleWebhook);",
      ].join('\n'),
      'utf8'
    );
    // Next.js App Router route
    writeFileSync(
      join(repo, 'apps', 'web', 'app', 'api', 'orders', '[orderId]', 'route.ts'),
      'export async function GET(req: Request) { await requireSession(req); return new Response("ok"); }\n',
      'utf8'
    );
    // FastAPI route
    writeFileSync(
      join(repo, 'services', 'py', 'main.py'),
      '@app.delete("/api/v1/admin/users/{user_id}")\ndef delete_user(user_id: str, user=Depends(get_current_user)):\n    pass\n',
      'utf8'
    );
    // Supabase Edge Function config
    writeFileSync(
      join(repo, 'supabase', 'config.toml'),
      '[functions.share-verify]\nverify_jwt = false\n',
      'utf8'
    );
    // SQL RLS + SECURITY DEFINER
    writeFileSync(
      join(repo, 'supabase', 'migrations', '20260101000000_projects.sql'),
      [
        'ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;',
        'CREATE POLICY projects_tenant_select ON public.projects FOR SELECT USING (true);',
        'CREATE OR REPLACE FUNCTION public.promote_member(p_id uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
      ].join('\n'),
      'utf8'
    );
    // CLI bins + dependencies (Node, Python, Rust)
    writeFileSync(
      join(repo, 'package.json'),
      JSON.stringify({
        name: 'northwind-app',
        bin: { 'northwind-cli': './bin/cli.mjs' },
        dependencies: { hono: '4.0.0' },
      }),
      'utf8'
    );
    writeFileSync(
      join(repo, 'pyproject.toml'),
      '[project]\nname = "northwind-py"\n[project.scripts]\nnw-worker = "northwind:main"\n',
      'utf8'
    );
    writeFileSync(
      join(repo, 'Cargo.toml'),
      '[package]\nname = "northwind-host"\n[[bin]]\nname = "nw-host"\n',
      'utf8'
    );
    // MCP & agent docs
    writeFileSync(
      join(repo, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: { panoptes: { type: 'http', url: 'http://127.0.0.1:8080/mcp' } },
      }),
      'utf8'
    );
    writeFileSync(join(repo, 'AGENTS.md'), '# Agent instructions\n', 'utf8');
    // GitHub Actions workflow with pull_request_target
    writeFileSync(
      join(repo, '.github', 'workflows', 'pr-labeler.yml'),
      'name: PR Labeler\non:\n  pull_request_target:\n    types: [opened]\njobs:\n  label:\n    runs-on: ubuntu-latest\n',
      'utf8'
    );
    // Compose exposed ports
    writeFileSync(
      join(repo, 'compose.yaml'),
      [
        'services:',
        '  api:',
        '    ports:',
        '      - "127.0.0.1:58080:8080"',
        '      - "0.0.0.0:8443:8443"',
      ].join('\n'),
      'utf8'
    );
    // Desktop update channels + deep links + IPC
    writeFileSync(
      join(repo, 'desktop', 'electron-builder.yml'),
      'publish:\n  provider: github\nprotocols:\n  - name: Northwind\n    schemes: [northwind]\n',
      'utf8'
    );
    writeFileSync(
      join(repo, 'desktop', 'src-tauri', 'tauri.conf.json'),
      JSON.stringify({
        plugins: { updater: { endpoints: ['https://releases.northwind.example/latest.json'] } },
        tauri: { allowlist: { fs: { readFile: true } } },
      }),
      'utf8'
    );
    // Out-of-scope candidate file
    writeFileSync(join(repo, 'excluded', 'hidden.ts'), "app.get('/excluded', handler);\n", 'utf8');
    // Symlink inside repo pointing outside repo (must be skipped safely!)
    symlinkSync(outsideFile, join(repo, 'apps', 'api', 'src', 'linked.ts'));

    const scope = [
      createScopeEntry('apps/**'),
      createScopeEntry('services/**'),
      createScopeEntry('supabase/**'),
      createScopeEntry('.github/**'),
      createScopeEntry('.cursor/**'),
      createScopeEntry('desktop/**'),
      createScopeEntry('package.json', { kind: 'glob' }),
      createScopeEntry('pyproject.toml', { kind: 'glob' }),
      createScopeEntry('Cargo.toml', { kind: 'glob' }),
      createScopeEntry('AGENTS.md', { kind: 'glob' }),
      createScopeEntry('compose.yaml', { kind: 'glob' }),
    ];

    const res = discoverRepoSurface(repo, scope);
    expect(res.stats.skippedSymlinks).toBeGreaterThanOrEqual(1);
    expect(res.surfaces.some((s) => s.identifier.includes('/outside-leak'))).toBe(false);
    expect(res.surfaces.some((s) => s.identifier.includes('/excluded'))).toBe(false);
    expect(res.refusals.some((r) => r.target === 'excluded/hidden.ts')).toBe(true);

    // Verify all multi-surface categories were discovered
    expect(
      res.surfaces.some((s) => s.kind === 'http' && s.path === '/api/v1/projects/:projectId')
    ).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'http' && s.path === '/api/orders/:orderId')).toBe(
      true
    );
    expect(
      res.surfaces.some((s) => s.kind === 'http' && s.path === '/api/v1/admin/users/{user_id}')
    ).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'http' && s.tags.includes('verify-jwt-false'))).toBe(
      true
    );
    expect(res.surfaces.some((s) => s.kind === 'db-policy' && s.tags.includes('rls-policy'))).toBe(
      true
    );
    expect(
      res.surfaces.some((s) => s.kind === 'db-policy' && s.tags.includes('missing-search-path'))
    ).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'cli' && s.identifier === 'cli:northwind-cli')).toBe(
      true
    );
    expect(res.surfaces.some((s) => s.kind === 'cli' && s.identifier === 'cli:nw-worker')).toBe(
      true
    );
    expect(res.surfaces.some((s) => s.kind === 'cli' && s.identifier === 'cli:nw-host')).toBe(true);
    expect(
      res.surfaces.some((s) => s.kind === 'ai-mcp-tool' && s.identifier === 'mcp:panoptes')
    ).toBe(true);
    expect(
      res.surfaces.some((s) => s.kind === 'ai-mcp-tool' && s.identifier === 'agent-doc:AGENTS.md')
    ).toBe(true);
    expect(
      res.surfaces.some(
        (s) => s.kind === 'background-job' && s.tags.includes('pull-request-target')
      )
    ).toBe(true);
    expect(
      res.surfaces.some(
        (s) => s.kind === 'http' && s.tags.includes('wildcard-exposed') && s.port === 8443
      )
    ).toBe(true);
    expect(
      res.surfaces.some(
        (s) => s.kind === 'http' && s.tags.includes('loopback-bound') && s.port === 58080
      )
    ).toBe(true);
    expect(
      res.surfaces.some((s) => s.kind === 'update-channel' && s.tags.includes('electron-builder'))
    ).toBe(true);
    expect(
      res.surfaces.some((s) => s.kind === 'update-channel' && s.tags.includes('tauri-updater'))
    ).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'url-scheme')).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'ipc')).toBe(true);
    expect(res.surfaces.some((s) => s.kind === 'dependency')).toBe(true);

    // Symlink root directory must be refused
    const linkDir = join(makeTempDir('panoptes-dogfood-link-'), 'repo-link');
    symlinkSync(repo, linkDir, 'dir');
    expect(() => discoverRepoSurface(linkDir, [])).toThrow(DogfoodValidationError);
  });
});

describe('deterministic planner, anti-handwaving ledger, atomic storage, SARIF and PTaaS', () => {
  it('enforces dual-principal rules, pass note length, blocked reason, write guard, and secret leak blocking', () => {
    expect(CHECK_CLASS_IDS).toHaveLength(15);
    expect(SURFACE_KINDS).toHaveLength(12);
    expect(CHECK_CLASSES['authz-object'].requiresTwoPrincipals).toBe(true);
    expect(CHECK_CLASSES['authz-role'].requiresTwoPrincipals).toBe(true);

    const eng = createEngagement({
      name: 'Northwind Ledger Q2 Dogfood',
      mode: 'internal-dogfood',
      environment: 'staging',
      repository: 'demo/northwind-api',
      workspace: 'apps/api',
      branch: 'main',
      commitSha: 'a'.repeat(40),
      writeGuardAcknowledged: false,
    });

    // Principal metadata rejects credential-like keys
    expect(() =>
      addPrincipal(eng, {
        name: 'alice',
        role: 'admin',
        tenant: 'tenant-a',
        description: 'Admin user',
        password: 'synthetic-password-value',
      })
    ).toThrow(expect.objectContaining({ code: 'CREDENTIAL_FIELD_REJECTED' }));

    expect(() =>
      addPrincipal(eng, {
        name: 'alice',
        role: 'admin',
        tenant: 'tenant-a',
        description: 'Admin user',
        token: 'synthetic-token',
      })
    ).toThrow(expect.objectContaining({ code: 'CREDENTIAL_FIELD_REJECTED' }));

    // Register 3 clean principals (2 tenants, 2 roles)
    addPrincipal(eng, {
      name: 'alice-admin',
      role: 'admin',
      tenant: 'tenant-alpha',
      description: 'Tenant Alpha administrator fixture',
    });
    addPrincipal(eng, {
      name: 'bob-member',
      role: 'member',
      tenant: 'tenant-alpha',
      description: 'Tenant Alpha member fixture',
    });
    addPrincipal(eng, {
      name: 'carol-member',
      role: 'member',
      tenant: 'tenant-beta',
      description: 'Tenant Beta member fixture',
    });

    const httpSurface = createManualSurface({
      kind: 'http',
      identifier: 'DELETE /api/v1/projects/:projectId',
      method: 'DELETE',
      path: '/api/v1/projects/:projectId',
      filePath: 'apps/api/src/projects.ts',
      line: 74,
      reach: 'authenticated',
      authDeclared: true,
      hasTenantParams: true,
      inputs: [{ name: 'projectId', location: 'path', required: true }],
    });
    const cliSurface = createManualSurface({
      kind: 'cli',
      identifier: 'cli:northwind-cli',
      filePath: 'packages/cli/src/main.ts',
      line: 12,
      reach: 'local-process',
      authDeclared: false,
    });
    mergeSurfaces(eng, [httpSurface, cliSurface]);

    // Derive plan + verify risk ordering and idempotency
    const plan1 = deriveReviewPlan(eng);
    expect(plan1.added).toBeGreaterThan(5);
    const first = nextCheck(eng);
    expect(first).not.toBeNull();
    expect(first?.check.surfaceId).toBe(httpSurface.id);

    const authzObjCheck = eng.checks.find(
      (c) => c.surfaceId === httpSurface.id && c.checkClass === 'authz-object'
    )!;
    const authzRoleCheck = eng.checks.find(
      (c) => c.surfaceId === httpSurface.id && c.checkClass === 'authz-role'
    )!;
    const authnCheck = eng.checks.find(
      (c) => c.surfaceId === httpSurface.id && c.checkClass === 'authn'
    )!;
    const inputCheck = eng.checks.find(
      (c) => c.surfaceId === httpSurface.id && c.checkClass === 'input-validation'
    )!;

    // 1. Pass without note (< 10 chars) must fail
    expect(() =>
      recordCheckOutcome(eng, { checkId: authnCheck.id, status: 'pass', note: 'ok' })
    ).toThrow(expect.objectContaining({ code: 'PASS_NOTE_REQUIRED' }));

    // 2. Blocked without unblockReason must fail
    expect(() => recordCheckOutcome(eng, { checkId: inputCheck.id, status: 'blocked' })).toThrow(
      expect.objectContaining({ code: 'BLOCKED_REASON_REQUIRED' })
    );

    // 3. Staging writeAction without writeGuardAcknowledged must fail
    expect(() =>
      recordCheckOutcome(eng, {
        checkId: authnCheck.id,
        status: 'pass',
        note: 'Verified auth middleware apps/api/src/projects.ts:18 rejects anonymous requests.',
        writeAction: true,
      })
    ).toThrow(expect.objectContaining({ code: 'WRITE_GUARD_REQUIRED' }));

    // 4. Dual-principal HARD FAIL on authz-object with 0, 1, duplicate, or same-tenant principals
    expect(() =>
      recordCheckOutcome(eng, {
        checkId: authzObjCheck.id,
        status: 'pass',
        note: 'Attempted handwave with zero principals.',
        verifiedPrincipals: [],
      })
    ).toThrow(expect.objectContaining({ code: 'DUAL_PRINCIPAL_REQUIRED' }));

    expect(() =>
      recordCheckOutcome(eng, {
        checkId: authzObjCheck.id,
        status: 'pass',
        note: 'Attempted pass with only one principal.',
        verifiedPrincipals: ['bob-member'],
      })
    ).toThrow(expect.objectContaining({ code: 'DUAL_PRINCIPAL_REQUIRED' }));

    expect(() =>
      recordCheckOutcome(eng, {
        checkId: authzObjCheck.id,
        status: 'pass',
        note: 'Attempted pass with two principals in the SAME tenant.',
        verifiedPrincipals: ['alice-admin', 'bob-member'],
      })
    ).toThrow(expect.objectContaining({ code: 'DUAL_PRINCIPAL_TENANT_REQUIRED' }));

    // Succeeds with 2 distinct tenants!
    const passedObj = recordCheckOutcome(eng, {
      checkId: authzObjCheck.id,
      status: 'pass',
      note: 'Verified projects.test.ts:91 denies tenant-alpha bob-member from deleting tenant-beta carol-member project.',
      verifiedPrincipals: ['bob-member', 'carol-member'],
    });
    expect(passedObj.status).toBe('pass');
    expect(passedObj.verifiedPrincipals).toEqual(['bob-member', 'carol-member']);

    // 5. Dual-principal HARD FAIL on authz-role with same role across two tenants
    expect(() =>
      recordCheckOutcome(eng, {
        checkId: authzRoleCheck.id,
        status: 'pass',
        note: 'Attempted role pass using two member accounts of the same role.',
        verifiedPrincipals: ['bob-member', 'carol-member'],
      })
    ).toThrow(expect.objectContaining({ code: 'DUAL_PRINCIPAL_ROLE_REQUIRED' }));

    // Succeeds with 2 distinct roles!
    const passedRole = recordCheckOutcome(eng, {
      checkId: authzRoleCheck.id,
      status: 'pass',
      note: 'Verified projects.test.ts:112 allows alice-admin and denies bob-member with HTTP 403.',
      verifiedPrincipals: ['alice-admin', 'bob-member'],
    });
    expect(passedRole.status).toBe('pass');

    // 6. Secret / credential leak guard across all secret families
    // Construct synthetic test tokens dynamically so zero secret-shaped literals live in source.
    const syntheticSecrets = [
      ['sk', 'or', 'v1', '1234567890abcdef1234567890abcdef'].join('-'),
      ['sk', 'ant', 'api03', '1234567890abcdef1234567890'].join('-'),
      ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_'),
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['-----BEGIN ', 'PRIVATE KEY-----\nMIIB'].join(''),
      [
        'Bearer ',
        'eyJhbGciOiJIUzI1NiJ9',
        '.',
        'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
        '.',
        'signature1234567890',
      ].join(''),
      ['Cookie: ', 'session_id', '=', 'supersecretcookievalue123456789'].join(''),
    ];
    for (const leaked of syntheticSecrets) {
      let caught: unknown;
      try {
        recordCheckOutcome(eng, {
          checkId: authnCheck.id,
          status: 'pass',
          note: `Reviewed auth token ${leaked} in logs`,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(DogfoodValidationError);
      const valErr = caught as DogfoodValidationError;
      expect(valErr.code).toBe('SECRET_LEAK_BLOCKED');
      expect(valErr.message).not.toContain(leaked);
    }

    // 7. Re-plan preserves recorded pass outcomes idempotently
    const plan2 = deriveReviewPlan(eng);
    expect(plan2.added).toBe(0);
    expect(plan2.preserved).toBe(eng.checks.length);
    expect(eng.checks.find((c) => c.id === authzObjCheck.id)?.status).toBe('pass');
    expect(eng.checks.find((c) => c.id === authzRoleCheck.id)?.status).toBe('pass');

    // 8. Bulk JSONL check recording is atomic (rolls back cleanly if any line fails)
    const badBulk = [
      JSON.stringify({
        checkId: authnCheck.id,
        status: 'pass',
        note: 'Verified auth middleware rejects unsigned sessions in auth.test.ts:22.',
      }),
      JSON.stringify({
        checkId: inputCheck.id,
        status: 'blocked',
        unblockReason: '',
      }),
    ].join('\n');
    expect(() => recordBulkChecksJsonl(eng, badBulk)).toThrow(
      expect.objectContaining({ code: 'BLOCKED_REASON_REQUIRED' })
    );
    // Line 1 must NOT have been partially applied
    expect(eng.checks.find((c) => c.id === authnCheck.id)?.status).toBe('open');

    // Valid bulk JSONL commits cleanly
    const goodBulk = [
      JSON.stringify({
        checkId: authnCheck.id,
        status: 'pass',
        note: 'Verified auth middleware rejects unsigned sessions in auth.test.ts:22.',
      }),
      JSON.stringify({
        checkId: inputCheck.id,
        status: 'blocked',
        unblockReason:
          'Pending staging multipart parser size-limit verification against reverse proxy.',
      }),
    ].join('\n');
    const bulkRes = recordBulkChecksJsonl(eng, goodBulk);
    expect(bulkRes.updated).toHaveLength(2);
    expect(eng.checks.find((c) => c.id === authnCheck.id)?.status).toBe('pass');
    expect(eng.checks.find((c) => c.id === inputCheck.id)?.status).toBe('blocked');

    // 9. Evidence + Finding + Recheck
    const ev = addEvidence(eng, {
      kind: 'unit-test',
      title: 'SQL injection sink review in project filter',
      summary: 'Identified string-interpolated ORDER BY clause in apps/api/src/projects.ts:74.',
      filePath: 'apps/api/src/projects.ts',
      line: 74,
      command: 'pnpm --filter @demo/api test projects.test.ts',
    });
    const finding = addFinding(eng, {
      surfaceId: httpSurface.id,
      checkClass: 'injection-sink',
      severity: 'high',
      title: 'Unvalidated sort column interpolated into SQL query',
      verificationSummary:
        'Static source review at apps/api/src/projects.ts:74 confirmed raw query string sort parameter reaches SQL ORDER BY without allowlist.',
      remediation:
        'Map incoming sort keys through a frozen allowlist object before constructing the ORDER BY clause and add negative unit tests.',
      evidenceIds: [ev.id],
    });
    expect(finding.cwe).toBe('CWE-89');
    expect(finding.rechecked).toBe(false);
    expect(
      eng.checks.find((c) => c.surfaceId === httpSurface.id && c.checkClass === 'injection-sink')
        ?.status
    ).toBe('finding');

    recheckFinding(eng, finding.id, {
      note: 'Independently confirmed with second reviewer and OpenGrep custom rule output.',
      confidence: 'confirmed',
    });
    expect(finding.rechecked).toBe(true);
    expect(finding.confidence).toBe('confirmed');

    // 10. Coverage summary + Honest Markdown report (with Not Checked & Blocked Coverage)
    const summary = computeCoverageSummary(eng);
    expect(summary.byStatus.pass).toBe(3);
    expect(summary.byStatus.finding).toBe(1);
    expect(summary.byStatus.blocked).toBe(1);
    expect(summary.byStatus.open).toBeGreaterThan(0);
    expect(summary.unclosedChecks).toBe(summary.byStatus.open + summary.byStatus.blocked);

    const md = generateDogfoodReportMarkdown(eng, '2026-01-03T00:00:00.000Z');
    // Pure ASCII guarantee
    expect(
      [...md].every((ch) => {
        const c = ch.charCodeAt(0);
        return c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126);
      })
    ).toBe(true);
    expect(md).toContain('## Executive Summary & Coverage Scorecard');
    expect(md).toContain('## Findings');
    expect(md).toContain('## Not Checked & Blocked Coverage');
    expect(md).toContain(
      'Pending staging multipart parser size-limit verification against reverse proxy.'
    );
    expect(md).toContain('Not yet verified (open in review plan)');

    // 11. SARIF 2.1.0 validated against REAL @panoptes/core readReportContainer & ptaasReportImport input schema
    const sarif = dogfoodToSarif(eng);
    const sarifText = JSON.stringify(sarif);
    const container = readReportContainer(sarifText);
    expect('error' in container).toBe(false);
    if (!('error' in container)) {
      expect(container.format).toBe('sarif');
    }
    const parsedImport = ptaasReportImport.input.safeParse({
      engagement_id: '11111111-1111-4111-8111-111111111111',
      repository: 'demo/northwind-api',
      workspace: 'apps/api',
      branch: 'main',
      commit_sha: 'a'.repeat(40),
      channel: 'panoptes-dogfood',
      report: sarifText,
    });
    expect(parsedImport.success).toBe(true);
    expect(sarif.runs[0]?.results).toHaveLength(1);
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.region.startLine).toBe(74);

    // 12. PTaaS payload validated directly against REAL ptaasEngagementCreate.input & ptaasReportImport.input schemas
    const ptaas = dogfoodToPtaasPayload(eng, '2026-01-03T00:00:00.000Z');
    expect(ptaas.schema).toBe('panoptes-ptaas-dogfood-v1');
    const parsedCreate = ptaasEngagementCreate.input.safeParse(ptaas.engagement_create);
    expect(parsedCreate.success).toBe(true);
    expect(ptaas.findings).toHaveLength(1);
    expect(ptaas.not_checked_and_blocked.length).toBe(summary.unclosedChecks);
    expect('format' in ptaas.report_import_template).toBe(false);
    expect(typeof ptaas.report_import_template.report).toBe('string');
    expect('error' in readReportContainer(ptaas.report_import_template.report)).toBe(false);
    const parsedTemplateImport = ptaasReportImport.input.safeParse({
      engagement_id: '11111111-1111-4111-8111-111111111111',
      ...ptaas.report_import_template,
    });
    expect(parsedTemplateImport.success).toBe(true);
    const inspected = inspectDocument(reportInput.parse(ptaas.report_import_template));
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBe(1);
  });

  it('persists atomic 0700/0600 state with .gitignore and refuses symlinks', () => {
    const workDir = makeTempDir('panoptes-dogfood-store-');
    const { engagement, statePath } = initEngagementStore(workDir, {
      name: 'Atomic Persistence Check',
      mode: 'authorized-design-review',
      environment: 'local',
    });

    // Re-init without force fails
    expect(() => initEngagementStore(workDir, { name: 'Duplicate' })).toThrow(
      expect.objectContaining({ code: 'ENGAGEMENT_EXISTS' })
    );

    const storeDir = join(workDir, DOGFOOD_DIR_NAME);
    const gitignorePath = join(storeDir, DOGFOOD_GITIGNORE_FILE);
    expect(readFileSync(gitignorePath, 'utf8')).toBe('*\n');

    if (POSIX) {
      expect(lstatSync(storeDir).mode & 0o777).toBe(0o700);
      expect(lstatSync(statePath).mode & 0o777).toBe(0o600);
    }

    appendScopeRefusals(engagement, [
      {
        timestamp: '2026-01-01T00:00:00.000Z',
        source: 'openapi',
        target: 'https://rogue.example',
        reason: 'outside scope',
        count: 1,
      },
    ]);
    saveEngagement(workDir, engagement);

    const loaded = loadEngagement(workDir);
    expect(loaded.id).toBe(engagement.id);
    expect(loaded.scopeRefusals).toHaveLength(1);

    // Replace engagement.json with a symlink and confirm load & save refuse it!
    const externalTarget = join(makeTempDir('panoptes-dogfood-ext-'), 'hijack.json');
    writeFileSync(externalTarget, '{}', 'utf8');
    const symDir = makeTempDir('panoptes-dogfood-sym-');
    mkdirSync(join(symDir, DOGFOOD_DIR_NAME), { mode: 0o700 });
    if (POSIX) chmodSync(join(symDir, DOGFOOD_DIR_NAME), 0o700);
    symlinkSync(externalTarget, join(symDir, DOGFOOD_DIR_NAME, DOGFOOD_STATE_FILE));
    expect(() => loadEngagement(symDir)).toThrow(
      expect.objectContaining({ code: 'SYMLINK_REFUSED' })
    );
    expect(() => saveEngagement(symDir, engagement)).toThrow(
      expect.objectContaining({ code: 'SYMLINK_REFUSED' })
    );
  });
});

describe('dogfood security hardening regressions (scope, secrets, ReDoS, locking, PTaaS, surface)', () => {
  it('blocks all 3 scope bypasses: uppercase/non-HTTP schemes, JSONL url/host mismatch, and percent-encoded path traversal', () => {
    const catchAllGlob = [createScopeEntry('**')];

    // Bypass #1: Uppercase HTTP(S) and non-HTTP URI schemes MUST NOT fall through to file glob matching
    expect(
      checkTargetInScope('HTTPS://169.254.169.254/latest/meta-data', catchAllGlob).allowed
    ).toBe(false);
    expect(checkTargetInScope('HTTPS://evil.example/admin', catchAllGlob).allowed).toBe(false);
    expect(checkTargetInScope('HtTp://evil.example/admin', catchAllGlob).allowed).toBe(false);
    const fileRes = checkTargetInScope('file:///etc/passwd', catchAllGlob);
    expect(fileRes.allowed).toBe(false);
    expect(fileRes.code).toBe('UNSUPPORTED_SCHEME');
    expect(checkTargetInScope('ftp://evil.example/x', catchAllGlob).allowed).toBe(false);
    expect(checkTargetInScope('gopher://127.0.0.1:6379/', catchAllGlob).allowed).toBe(false);
    expect(normalizeRepoRelativePath('HTTPS://169.254.169.254/latest/meta-data')).toBeNull();
    expect(normalizeRepoRelativePath('file:///etc/passwd')).toBeNull();
    expect(normalizeRepoRelativePath('./file:///etc/passwd')).toBeNull();

    // OpenAPI uppercase/non-HTTP/malformed server URLs must never bypass network scope or throw
    const openApiRes = importOpenApiSurface(
      {
        openapi: '3.0.3',
        servers: [
          { url: 'HTTPS://169.254.169.254/latest' },
          { url: 'file:///etc/passwd' },
          { url: 'http://[malformed-host' },
          { url: 'https://path.evil.example/v1' },
        ],
        paths: { '/secret': { get: { responses: { '200': { description: 'ok' } } } } },
      },
      [createScopeEntry('api.northwind.example')]
    );
    expect(openApiRes.surfaces).toHaveLength(0);
    expect(openApiRes.refusals.length).toBeGreaterThanOrEqual(4);

    // Bypass #2: importJsonlSurface enforces agreement between url and explicit host/port/path
    const jsonlScope = [
      createScopeEntry('api.northwind.example:443'),
      createScopeEntry('2001:db8::/32'),
    ];
    const conflictingJsonl = [
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /meta',
        url: 'https://api.northwind.example/api/v1/ok',
        host: '169.254.169.254',
        port: 80,
        path: '/latest/meta-data',
      }),
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /port-conflict',
        url: 'https://api.northwind.example/api/v1/ok',
        port: 8443,
      }),
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /path-conflict',
        url: 'https://api.northwind.example/api/v1/ok',
        path: '/admin',
      }),
      // Missing port against host-port scope MUST NOT inject fake default port 443
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /missing-port',
        host: 'api.northwind.example',
        path: '/api/v1/ok',
      }),
      // Unbracketed IPv6 host without url MUST match CIDR cleanly via matchNetworkEndpoint
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /ipv6',
        host: '2001:0db8::1',
        path: '/health',
      }),
      // Consistent url + explicit host/port/path succeeds
      JSON.stringify({
        kind: 'http',
        identifier: 'GET /consistent',
        url: 'https://api.northwind.example/api/v1/ok',
        host: 'api.northwind.example',
        port: 443,
        path: '/api/v1/ok',
      }),
    ].join('\n');
    const jsonlRes = importJsonlSurface(jsonlScope.length > 0 ? conflictingJsonl : '', jsonlScope);
    expect(jsonlRes.surfaces.map((s) => s.identifier)).toEqual(['GET /consistent', 'GET /ipv6']);
    expect(jsonlRes.refusals).toHaveLength(4);

    // Bypass #3: Single- and double-percent-encoded path traversal & '///' normalization
    const prefixScope = [createScopeEntry('https://api.example/api/v1')];
    for (const badPath of [
      '/api/v1/%2e%2e/admin',
      '/api/v1/%2E%2e/admin',
      '/api/v1/%252e%252e/admin',
      '/api/v1/%2fadmin',
      '/api/v1/%252fadmin',
      '/api/v1/%5cadmin',
      '/api/v1/%255cadmin',
      '/api/v1/%3fadmin',
      '/api/v1/%23admin',
      '/api/v1/%00admin',
      '/api/v1/%ZZ/admin',
    ]) {
      expect(checkUrlInScope(`https://api.example${badPath}`, prefixScope).allowed).toBe(false);
    }
    expect(normalizeUrlPath('///')).toBe('/');
    expect(normalizeUrlPath('/api/v1///')).toBe('/api/v1');
  });

  it('enforces protocol on path-prefix, IPv6 canonicalization, origin-bound precedence, and /0 + metadata CIDR rejection', () => {
    // Protocol-bound path-prefix
    const httpsOnly = [createScopeEntry('https://api.example:8443/v1')];
    expect(checkUrlInScope('https://api.example:8443/v1/orders', httpsOnly).allowed).toBe(true);
    const httpDowngrade = checkUrlInScope('http://api.example:8443/v1/orders', httpsOnly);
    expect(httpDowngrade.allowed).toBe(false);
    expect(httpDowngrade.code).toBe('PROTOCOL_MISMATCH');

    // IPv6 canonicalization in normalizeHostname
    const ipv6Scope = [createScopeEntry('[2001:0db8::1]')];
    expect(ipv6Scope[0]?.pattern).toBe('[2001:db8::1]');
    expect(checkTargetInScope('2001:db8:0:0::1', ipv6Scope).allowed).toBe(true);
    expect(checkUrlInScope('https://[2001:db8::1]/health', ipv6Scope).allowed).toBe(true);

    // Origin-bound path-prefix prioritized before bare host + bare path-prefix
    const precedenceScope = [
      createScopeEntry('api.example'),
      createScopeEntry('/v2/public'),
      createScopeEntry('https://api.example:443/v1/special'),
    ];
    expect(checkUrlInScope('https://api.example/v1/special/item', precedenceScope).allowed).toBe(
      true
    );
    expect(checkUrlInScope('https://api.example/v2/public/ok', precedenceScope).allowed).toBe(true);
    expect(checkUrlInScope('https://api.example/v1/other', precedenceScope).allowed).toBe(false);

    // Reject /0 and link-local / cloud metadata CIDRs and IPs
    for (const forbidden of [
      '0.0.0.0/0',
      '::/0',
      '169.254.169.254',
      '169.254.169.254:80',
      'http://169.254.169.254/latest',
      '169.254.0.0/16',
      'fe80::/10',
      'fe80::1',
      'fd00:ec2::254',
      'https://[fd00:ec2::254]/latest',
      '::ffff:169.254.169.254',
    ]) {
      expect(() => createScopeEntry(forbidden)).toThrow(
        expect.objectContaining({ code: 'INVALID_SCOPE' })
      );
    }
  });

  it('prevents ReDoS in secret scanning, detects expanded secret families, redacts refusals, and blocks leaks on save', () => {
    // ReDoS timing check: 40 KB of 'a-' must finish in linear time (< 150ms)
    const adversarial = 'a-'.repeat(20_000);
    const start = Date.now();
    expect(detectSecretLeakLabels(adversarial)).toEqual([]);
    expect(Date.now() - start).toBeLessThan(150);

    // Expanded secret rules (constructed dynamically so zero secret literals exist in source)
    const expandedSecrets = [
      ['panoptes', 'abcd1234', '1234567890abcdef1234567890abcdef'].join('_'),
      ['pansl', '1234567890abcdef1234567890abcdef'].join('_'),
      ['https://hooks.slack.com/services/', 'T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX'].join(''),
      ['https://discord.com/api/webhooks/', '123456789012345678/abcdefghijklmnopqrstuvwxyz'].join(
        ''
      ),
      ['Cookie: a=1; auth=', 'supersecret1234'].join(''),
      ['Bearer ', 'abcdefghijklmno-'].join(''),
      ['Bearer ', 'abcdefghijklmno='].join(''),
      ['Basic ', 'dXNlcjpwYXNzd29y='].join(''),
      ['Bearer [REDACTED]', 'actualsecret1234'].join(''),
      ['Bearer <x>', 'actualsecret1234'].join(''),
      ['Basic [REDACTED]', 'actualsecret1234'].join(''),
    ];
    for (const secret of expandedSecrets) {
      expect(detectSecretLeakLabels(secret).length, `failed to detect: ${secret}`).toBeGreaterThan(
        0
      );
    }

    // Benign placeholders remain allowed
    expect(detectSecretLeakLabels('Authorization: Bearer [REDACTED]')).toEqual([]);
    expect(detectSecretLeakLabels('Authorization: Bearer <token>')).toEqual([]);
    expect(detectSecretLeakLabels('Cookie: a=1; sid=[REDACTED]')).toEqual([]);

    // Refusal logging redacts embedded credentials, queries, and secret tokens
    const eng = createEngagement({ name: 'Refusal Redaction Test' });
    const credUrl = ['https://user:', 'secretpass123', '@evil.example/v1?token=leak1234'].join('');
    const refusal = recordScopeRefusal(eng, {
      source: 'scope-check',
      target: credUrl,
      reason: `Rejected ${credUrl}`,
    });
    expect(refusal.target).not.toContain('secretpass123');
    expect(refusal.target).not.toContain('leak1234');
    expect(refusal.target).toContain('[REDACTED]@evil.example/v1');
    expect(refusal.reason).not.toContain('secretpass123');

    const md = generateDogfoodReportMarkdown(eng);
    expect(md).not.toContain('secretpass123');
    expect(md).not.toContain('leak1234');

    // Secret checks enforced on createScopeEntry, createManualSurface, custom id, and saveEngagement
    const fakeToken = ['panoptes', '11112222', 'abcdef1234567890abcdef1234567890'].join('_');
    expect(() => createEngagement({ name: 'Custom ID Test', id: fakeToken })).toThrow(
      expect.objectContaining({ code: 'SECRET_LEAK_BLOCKED' })
    );
    expect(() => createScopeEntry('api.example', { note: fakeToken })).toThrow(
      expect.objectContaining({ code: 'SECRET_LEAK_BLOCKED' })
    );
    expect(() => createManualSurface({ kind: 'http', identifier: `GET /x ${fakeToken}` })).toThrow(
      expect.objectContaining({ code: 'SECRET_LEAK_BLOCKED' })
    );

    // Final fail-closed pre-write gate in saveEngagement blocks in-memory mutation leaks
    const workDir = makeTempDir('panoptes-dogfood-secret-save-');
    const dirty = createEngagement({ name: 'Dirty Save Test' });
    dirty.scopeRefusals.push({
      timestamp: '2026-01-01T00:00:00.000Z',
      source: 'tampered',
      target: fakeToken,
      reason: 'injected',
      count: 1,
    });
    expect(() => saveEngagement(workDir, dirty)).toThrow(
      expect.objectContaining({ code: 'SECRET_LEAK_BLOCKED' })
    );
  });

  it('recovers stale engagement locks, cleans up lock on error, and enforces bounded reads', () => {
    const workDir = makeTempDir('panoptes-dogfood-lock-');
    initEngagementStore(workDir, { name: 'Lock Recovery Test' });
    const lockPath = join(workDir, DOGFOOD_DIR_NAME, DOGFOOD_LOCK_FILE);

    // Simulate a stale lock owned by a dead PID
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: 999_999_999, token: 'dead', createdAt: Date.now() }),
      'utf8'
    );
    const result = withEngagementLock(workDir, () => 'recovered-dead-pid');
    expect(result).toBe('recovered-dead-pid');
    expect(() => lstatSync(lockPath)).toThrow();

    // Simulate a stale lock with an ancient mtime
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: process.pid, token: 'old', createdAt: Date.now() - 120_000 }),
      'utf8'
    );
    const oldTime = new Date(Date.now() - 120_000);
    utimesSync(lockPath, oldTime, oldTime);
    expect(withEngagementLock(workDir, () => 'recovered-old-mtime', { staleMs: 1_000 })).toBe(
      'recovered-old-mtime'
    );
    expect(() => lstatSync(lockPath)).toThrow();

    // Lock is always cleaned up in finally even if callback throws
    expect(() =>
      withEngagementLock(workDir, () => {
        throw new Error('boom');
      })
    ).toThrow('boom');
    expect(() => lstatSync(lockPath)).toThrow();

    // Bounded reader rejects files over maxBytes
    const bigFile = join(workDir, 'oversize.txt');
    writeFileSync(bigFile, 'x'.repeat(2048), 'utf8');
    expect(() => readRegularFileSafe(bigFile, 1024)).toThrow(
      expect.objectContaining({ code: 'FILE_TOO_LARGE' })
    );
    expect(readRegularFileSafe(bigFile, 2048).size).toBe(2048);
  });

  it('sanitizes SARIF URIs (Cc/Cf & 700-char cap), preserves long scope_summary, extracts origin target_domains, and normalizes PTaaS intake ids', () => {
    const eng = createEngagement({
      name: 'PTaaS Schema & SARIF URI Hardening',
      repository: 'demo/northwind app',
      workspace: './apps/web/',
      branch: '../feature..branch.lock',
      commitSha: 'c'.repeat(40),
    });
    eng.scope.push(
      createScopeEntry('https://edge.acme.example:8443/api/v1'),
      createScopeEntry('api.northwind.example:443')
    );

    const surface = createManualSurface({
      kind: 'http',
      identifier: 'GET /api/v1/unicode',
      filePath: 'apps/api/route\u200Bfile.ts',
      line: 10,
      reach: 'internet',
      authDeclared: false,
    });
    mergeSurfaces(eng, [surface]);
    deriveReviewPlan(eng);
    const ev = addEvidence(eng, {
      kind: 'source-line',
      title: 'Unicode path verification',
      summary: 'Confirmed path handling with invisible format characters and long segments.',
    });
    const finding = addFinding(eng, {
      surfaceId: surface.id,
      checkClass: 'input-validation',
      severity: 'medium',
      title: 'Overlong Unicode control/format path URI test',
      verificationSummary:
        'Verified SARIF URI sanitizer strips Unicode Cf/Cc chars and caps length to 700.',
      remediation: 'Sanitize and bound file paths before serialization.',
      evidenceIds: [ev.id],
    });
    // Simulate a deeply nested discovered path (> 700 chars) containing Unicode Cc/Cf characters
    finding.filePath = `${'deep-module-segment/'.repeat(45)}route\u200B\u0007file.ts`;

    const sarif = dogfoodToSarif(eng);
    const uri =
      sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
    expect(uri.length).toBeGreaterThan(0);
    expect(uri.length).toBeLessThanOrEqual(700);
    expect(/[\p{Cc}\p{Cf}<>%?#:\\]/u.test(uri)).toBe(false);

    const ptaas = dogfoodToPtaasPayload(eng);
    expect(ptaas.engagement_create.target_domains).toContain('edge.acme.example');
    expect(ptaas.engagement_create.target_domains).toContain('api.northwind.example');
    expect(ptaasEngagementCreate.input.safeParse(ptaas.engagement_create).success).toBe(true);
    expect(
      ptaasReportImport.input.safeParse({
        engagement_id: '22222222-2222-4222-8222-222222222222',
        ...ptaas.report_import_template,
      }).success
    ).toBe(true);
    const inspected = inspectDocument(reportInput.parse(ptaas.report_import_template));
    expect(inspected.summary.count).toBe(1);
  });

  it('tightens auth heuristics (no /auth/login or comment false-auth), detects JSONC/TOML MCP, agent docs, unlisted/quoted Supabase functions, and proxies', () => {
    const repo = makeTempDir('panoptes-dogfood-surface-tight-');
    mkdirSync(join(repo, 'apps', 'api', 'src'), { recursive: true });
    mkdirSync(join(repo, '.vscode'), { recursive: true });
    mkdirSync(join(repo, '.claude'), { recursive: true });
    mkdirSync(join(repo, '.codex'), { recursive: true });
    mkdirSync(join(repo, '.cursor', 'rules'), { recursive: true });
    mkdirSync(join(repo, '.github'), { recursive: true });
    mkdirSync(join(repo, 'supabase', 'functions', 'unlisted-webhook'), { recursive: true });
    mkdirSync(join(repo, 'edge'), { recursive: true });

    // Unauthenticated /auth/login, /oauth/callback, and `// TODO: add auth` MUST be unauthenticated!
    writeFileSync(
      join(repo, 'apps', 'api', 'src', 'auth-routes.ts'),
      [
        "app.post('/auth/login', loginHandler);",
        "app.get('/oauth/callback', oauthCallback);",
        '// TODO: add auth before launch',
        "app.get('/api/v1/secrets', getSecrets);",
        "app.delete('/api/v1/protected/:id', requireAuth, deleteItem);",
      ].join('\n'),
      'utf8'
    );

    // JSONC MCP configs with comments + trailing commas + unauthenticated vs authenticated remote servers
    writeFileSync(
      join(repo, '.vscode', 'mcp.json'),
      [
        '{',
        '  // Unauthenticated remote SSE MCP server',
        '  "servers": {',
        '    "remote-unauth": {',
        '      "type": "sse",',
        '      "url": "https://mcp.vendor.example/sse",',
        '    },',
        '    "remote-authed": {',
        '      "type": "http",',
        '      "url": "https://mcp.internal.example/rpc",',
        '      "headers": { "Authorization": "Bearer ${MCP_TOKEN}" },',
        '    },',
        '  },',
        '}',
      ].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repo, '.claude', 'mcp.json'),
      '{\n  /* block comment */\n  "mcpServers": { "claude-local": { "command": "node" }, }\n}\n',
      'utf8'
    );
    writeFileSync(
      join(repo, 'claude_desktop_config.json'),
      JSON.stringify({ mcpServers: { desktop: { command: 'npx', args: ['tool'] } } }),
      'utf8'
    );
    writeFileSync(
      join(repo, '.codex', 'config.toml'),
      [
        '[mcp_servers.codex_remote]',
        'url = "https://codex-mcp.example/mcp"',
        '[mcp_servers.codex_authed]',
        'url = "https://codex-secure.example/mcp"',
        'bearer_token_env_var = "CODEX_MCP_TOKEN"',
      ].join('\n'),
      'utf8'
    );

    // Additional agent instruction surfaces
    writeFileSync(join(repo, 'GEMINI.md'), '# Gemini instructions\n', 'utf8');
    writeFileSync(join(repo, 'COPILOT.md'), '# Copilot instructions\n', 'utf8');
    writeFileSync(join(repo, 'CODEX.md'), '# Codex instructions\n', 'utf8');
    writeFileSync(join(repo, '.cursorrules'), 'Rule 1\n', 'utf8');
    writeFileSync(join(repo, '.cursor', 'rules', 'security.mdc'), '# Cursor rule\n', 'utf8');
    writeFileSync(
      join(repo, '.github', 'copilot-instructions.md'),
      '# GitHub Copilot instructions\n',
      'utf8'
    );

    // Quoted Supabase config.toml + unlisted supabase/functions/*/index.ts
    writeFileSync(
      join(repo, 'supabase', 'config.toml'),
      '[functions."quoted-fn"]\nverify_jwt = false # public callback\n',
      'utf8'
    );
    writeFileSync(
      join(repo, 'supabase', 'functions', 'unlisted-webhook', 'index.ts'),
      'Deno.serve(async (req) => new Response("ok"));\n',
      'utf8'
    );

    // Reverse proxy config
    writeFileSync(
      join(repo, 'edge', 'nginx.conf'),
      'server {\n  location /api/ {\n    proxy_pass http://api:8080/;\n  }\n}\n',
      'utf8'
    );

    const res = discoverRepoSurface(repo, []);

    const login = res.surfaces.find((s) => s.identifier === 'POST /auth/login');
    expect(login?.authDeclared).toBe(false);
    expect(login?.reach).toBe('internet');

    const oauth = res.surfaces.find((s) => s.identifier === 'GET /oauth/callback');
    expect(oauth?.authDeclared).toBe(false);
    expect(oauth?.reach).toBe('internet');

    const todoRoute = res.surfaces.find((s) => s.identifier === 'GET /api/v1/secrets');
    expect(todoRoute?.authDeclared).toBe(false);
    expect(todoRoute?.reach).toBe('internet');

    const protectedRoute = res.surfaces.find(
      (s) => s.identifier === 'DELETE /api/v1/protected/:id'
    );
    expect(protectedRoute?.authDeclared).toBe(true);
    expect(protectedRoute?.reach).toBe('authenticated');

    // MCP auth heuristic + JSONC/TOML parsing
    const unauthMcp = res.surfaces.find((s) => s.identifier === 'mcp:remote-unauth');
    expect(unauthMcp).toBeDefined();
    expect(unauthMcp?.authDeclared).toBe(false);
    expect(unauthMcp?.reach).toBe('internet');

    const authedMcp = res.surfaces.find((s) => s.identifier === 'mcp:remote-authed');
    expect(authedMcp).toBeDefined();
    expect(authedMcp?.authDeclared).toBe(true);
    expect(authedMcp?.reach).toBe('authenticated');

    expect(res.surfaces.some((s) => s.identifier === 'mcp:claude-local')).toBe(true);
    expect(res.surfaces.some((s) => s.identifier === 'mcp:desktop')).toBe(true);

    const codexRemote = res.surfaces.find((s) => s.identifier === 'mcp:codex_remote');
    expect(codexRemote?.authDeclared).toBe(false);
    expect(codexRemote?.reach).toBe('internet');
    const codexAuthed = res.surfaces.find((s) => s.identifier === 'mcp:codex_authed');
    expect(codexAuthed?.authDeclared).toBe(true);
    expect(codexAuthed?.reach).toBe('authenticated');

    // Agent docs
    for (const docPath of [
      'GEMINI.md',
      'COPILOT.md',
      'CODEX.md',
      '.cursorrules',
      '.cursor/rules/security.mdc',
      '.github/copilot-instructions.md',
    ]) {
      expect(
        res.surfaces.some((s) => s.kind === 'ai-mcp-tool' && s.filePath === docPath),
        `missing agent doc ${docPath}`
      ).toBe(true);
    }

    // Supabase quoted config + unlisted function
    expect(
      res.surfaces.some(
        (s) => s.path === '/functions/v1/quoted-fn' && s.tags.includes('verify-jwt-false')
      )
    ).toBe(true);
    expect(
      res.surfaces.some(
        (s) =>
          s.path === '/functions/v1/unlisted-webhook' &&
          s.filePath === 'supabase/functions/unlisted-webhook/index.ts'
      )
    ).toBe(true);

    // Reverse proxy rule discovered
    expect(res.surfaces.some((s) => s.kind === 'config-parser' && s.tags.includes('nginx'))).toBe(
      true
    );
  });
});

describe('dogfood planner v2: deterministic defensive probe-plan templates (zero live exploitation)', () => {
  it('generates deterministic, risk-ordered probe plans covering SSRF, OIDC, WebAuthn, JWT, BOLA, and untrusted-data framing', () => {
    expect(PROBE_TEMPLATE_IDS).toHaveLength(6);
    expect(PROBE_TEMPLATE_LIST).toHaveLength(6);

    const engagement = createEngagement({
      name: 'Defensive Probe Plan v2 Verification',
      mode: 'internal-dogfood',
      environment: 'staging',
    });

    const surfaces = [
      createManualSurface({
        kind: 'http',
        identifier: 'POST /api/webhooks/test-delivery',
        method: 'POST',
        path: '/api/webhooks/test-delivery',
        reach: 'internet',
        authDeclared: true,
        inputs: [{ name: 'callbackUrl', location: 'body' }],
        tags: ['webhook', 'egress'],
        description: 'Outbound webhook URL fetcher',
      }),
      createManualSurface({
        kind: 'http',
        identifier: 'GET /api/auth/oidc/callback',
        method: 'GET',
        path: '/api/auth/oidc/callback',
        reach: 'internet',
        authDeclared: false,
        inputs: [
          { name: 'code', location: 'query' },
          { name: 'state', location: 'query' },
        ],
        tags: ['oidc', 'oauth2', 'sso'],
        description: 'OIDC login callback handler',
      }),
      createManualSurface({
        kind: 'http',
        identifier: 'POST /api/auth/webauthn/verify',
        method: 'POST',
        path: '/api/auth/webauthn/verify',
        reach: 'internet',
        authDeclared: false,
        tags: ['webauthn', 'passkey'],
        description: 'WebAuthn passkey assertion verifier',
      }),
      {
        ...createManualSurface({
          kind: 'http',
          identifier: 'POST /functions/v1/billing-sync',
          method: 'POST',
          path: '/functions/v1/billing-sync',
          reach: 'internet',
          authDeclared: false,
          tags: ['verify-jwt-false', 'jwt'],
          description: 'Edge function verifying bearer JWT',
        }),
        securitySchemes: ['bearerAuth'],
      },
      createManualSurface({
        kind: 'http',
        identifier: 'DELETE /api/orgs/:orgId/invoices/:invoiceId',
        method: 'DELETE',
        path: '/api/orgs/:orgId/invoices/:invoiceId',
        reach: 'authenticated',
        authDeclared: true,
        hasTenantParams: true,
        inputs: [
          { name: 'orgId', location: 'path' },
          { name: 'invoiceId', location: 'path' },
        ],
        description: 'Tenant-scoped invoice deletion endpoint',
      }),
      createManualSurface({
        kind: 'ai-mcp-tool',
        identifier: 'mcp:investigator/summarize_finding',
        reach: 'authenticated',
        authDeclared: true,
        inputs: [{ name: 'untrustedSnippet', location: 'tool-param' }],
        tags: ['mcp', 'llm', 'prompt'],
        description: 'MCP tool framing untrusted repository code for AI summary',
      }),
      // Plain static health check should NOT receive specialized auth/SSRF/BOLA/framing probes
      createManualSurface({
        kind: 'http',
        identifier: 'GET /healthz',
        method: 'GET',
        path: '/healthz',
        reach: 'internet',
        authDeclared: false,
        description: 'Static liveness probe',
      }),
    ];

    mergeSurfaces(engagement, surfaces);
    deriveReviewPlan(engagement, '2026-12-21T00:00:00.000Z');

    const planA = deriveProbePlan(engagement, '2026-12-21T00:00:00.000Z');
    const planB = deriveProbePlan(engagement, '2026-12-21T00:00:00.000Z');
    expect(planA).toEqual(planB);
    expect(planA.mode).toBe('defensive-plan-only');
    expect(planA.executesLiveExploits).toBe(false);

    // Every one of the 6 specialized probe template families must be matched
    for (const tid of PROBE_TEMPLATE_IDS) {
      expect(planA.byTemplate[tid], `expected template ${tid} to match`).toBeGreaterThanOrEqual(1);
      expect(PROBE_TEMPLATES[tid].steps.length).toBeGreaterThanOrEqual(4);
    }

    // Static /healthz surface must match ZERO specialized probe templates
    const healthSurface = engagement.surfaces.find((s) => s.path === '/healthz');
    expect(healthSurface).toBeDefined();
    expect(deriveSurfaceProbeTemplates(healthSurface!)).toEqual([]);

    // Risk-ordered descending
    for (let i = 1; i < planA.items.length; i += 1) {
      expect(planA.items[i - 1]!.riskScore).toBeGreaterThanOrEqual(planA.items[i]!.riskScore);
    }

    // nextCheck() includes recommendedProbeTemplates for the selected top surface
    const top = nextCheck(engagement);
    expect(top).not.toBeNull();
    expect(top?.recommendedProbeTemplates.length).toBeGreaterThanOrEqual(1);

    // Markdown output is strictly pure ASCII and cites every key boundary control
    const md = renderProbePlanMarkdown(planA);
    for (let i = 0; i < md.length; i += 1) {
      expect(md.charCodeAt(i)).toBeLessThanOrEqual(127);
    }
    expect(md).toContain('defensive-plan-only');
    expect(md).toContain('169.254.169.254');
    expect(md).toContain('email_verified');
    expect(md).toContain('signCount');
    expect(md).toContain('alg');
    expect(md).toContain('bola-cross-tenant-id');
    expect(md).toContain('</untrusted_data>');
  });

  it('refuses raw secrets inside surface descriptions when deriving a probe plan', () => {
    const engagement = createEngagement({
      name: 'Secret Refusal Probe Plan',
      mode: 'internal-dogfood',
      environment: 'local',
    });
    const fakeTok = ['ghp', '1234567890abcdefABCDEF1234567890'].join('_');
    engagement.surfaces.push({
      id: 'surf_bad_secret',
      kind: 'http',
      identifier: 'POST /api/webhook',
      source: 'manual',
      reach: 'internet',
      authDeclared: false,
      inputs: [],
      hasTenantParams: false,
      tags: ['webhook'],
      description: `Leaked token ${fakeTok}`,
      discoveredAt: '2026-12-21T00:00:00.000Z',
    });

    expect(() => deriveProbePlan(engagement)).toThrow(DogfoodValidationError);
  });
});
