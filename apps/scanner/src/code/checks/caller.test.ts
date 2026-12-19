// The one definition of "this edge function checks its caller" (caller.ts), with invented handlers
// in the shapes acme writes: a shared cron secret compared in constant time, a shared guard
// helper, a ticket consumed by a database call, a licence key after a rate limit, a token compared
// with !==; and the cases that must stay unguarded.

import { describe, expect, it } from 'vitest';
import { callerCheck } from './caller.js';

const entry = (text: string): { file: string; text: string } => ({
  file: 'supabase/functions/job/index.ts',
  text,
});

const SERVICE = "const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '');";

describe('an edge function checks its caller', () => {
  it('when a header secret is compared in constant time before the 401', () => {
    const result = callerCheck([
      entry(
        [
          "const env = { secret: Deno.env.get('JOB_SECRET') ?? '' };",
          'async function same(a: string, b: string): Promise<boolean> {',
          '  const [x, y] = await Promise.all([digest(a), digest(b)]);',
          '  let difference = 0;',
          '  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];',
          '  return difference === 0;',
          '}',
          'export async function handle(req: Request): Promise<Response> {',
          "  if (req.method !== 'POST') return new Response(null, { status: 405 });",
          "  const provided = req.headers.get('x-job-secret');",
          '  if (!provided || !(await same(provided, env.secret)))',
          '    return new Response(null, { status: 401 });',
          `  ${SERVICE}`,
          "  await admin.from('jobs').insert({ ran: true });",
          "  return new Response('ok');",
          '}',
          'Deno.serve(handle);',
        ].join('\n')
      ),
    ]);
    expect(result).toMatchObject({
      checks: true,
      how: 'header compare in handle',
      line: 12,
      weakCompare: null,
    });
  });

  it('when it calls an imported helper that does, and not when the helper is only imported', () => {
    const helper = {
      file: 'supabase/functions/_shared/guard.ts',
      text: [
        'export async function guard(req: Request, secret: string): Promise<Response | null> {',
        "  const provided = req.headers.get('x-job-secret') ?? '';",
        '  const [left, right] = await Promise.all([digest(provided), digest(secret)]);',
        '  let mismatch = 0;',
        '  for (let i = 0; i < left.length; i++) mismatch |= left[i] ^ right[i];',
        "  return mismatch === 0 ? null : json({ error: 'no' }, 401);",
        '}',
      ].join('\n'),
    };
    const calls = entry(
      [
        "import { guard } from '../_shared/guard.ts';",
        'Deno.serve(async (req) => {',
        "  const denied = await guard(req, Deno.env.get('JOB_SECRET') ?? '');",
        '  if (denied) return denied;',
        `  ${SERVICE}`,
        "  await admin.rpc('run_job');",
        "  return new Response('ok');",
        '});',
      ].join('\n')
    );
    expect(callerCheck([calls, helper])).toMatchObject({
      checks: true,
      file: 'supabase/functions/_shared/guard.ts',
      line: 6,
    });
    const imported = entry(
      [
        "import { guard } from '../_shared/guard.ts';",
        'Deno.serve(async (req) => {',
        `  ${SERVICE}`,
        "  await admin.rpc('run_job');",
        "  return new Response('ok');",
        '});',
      ].join('\n')
    );
    expect(callerCheck([imported, helper]).checks).toBe(false);
  });

  it('when a query ticket is consumed by a call that can refuse it', () => {
    const result = callerCheck([
      entry(
        [
          'Deno.serve(async (req) => {',
          "  const ticket = new URL(req.url).searchParams.get('ticket');",
          "  if (!ticket) return new Response('no', { status: 401 });",
          `  ${SERVICE}`,
          "  const { data } = await admin.rpc('use_ticket', { p_hash: await sha(ticket) });",
          "  if (!data) return new Response('no', { status: 401 });",
          "  return new Response('ok');",
          '});',
        ].join('\n')
      ),
    ]);
    expect(result).toMatchObject({ checks: true, how: 'query consume', line: 6 });
  });

  it('when a licence key from the body is consumed after a rate limit (owner ruling)', () => {
    const result = callerCheck([
      entry(
        [
          'async function activate(req: Request, body: Record<string, unknown>, admin: Client) {',
          "  const key = typeof body.license_key === 'string' ? body.license_key : null;",
          '  if (!key) return reply(401);',
          '  const hash = await sha(key);',
          "  const { data } = await admin.rpc('activate_product_license', { p_key_hash: hash });",
          '  if (!data) return reply(401);',
          '  return reply(200);',
          '}',
          'export async function handle(req: Request): Promise<Response> {',
          `  ${SERVICE}`,
          "  const { data: limited } = await admin.rpc('product_rate_limit_hit', { p_ip: ip(req) });",
          '  if (limited) return reply(429);',
          '  const body = await req.json();',
          '  return activate(req, body, admin);',
          '}',
          'Deno.serve(handle);',
        ].join('\n')
      ),
    ]);
    expect(result).toMatchObject({ checks: true, how: 'body consume in activate', line: 6 });
  });

  it('when a rate limit runs first in the same function, and not any other call', () => {
    const handler = (call: string): string =>
      [
        'Deno.serve(async (req) => {',
        `  ${SERVICE}`,
        `  await admin.rpc('${call}', { p_ip: req.headers.get('cf-connecting-ip') });`,
        "  const token = req.headers.get('x-hook-token');",
        "  if (token !== Deno.env.get('HOOK')) return new Response('no', { status: 401 });",
        '});',
      ].join('\n');
    expect(callerCheck([entry(handler('hook_rate_limit_hit'))]).checks).toBe(true);
    expect(callerCheck([entry(handler('record_hook_delivery'))]).checks).toBe(false);
  });

  it('when a header token is compared with !==, and says the comparison is not constant time', () => {
    const result = callerCheck([
      entry(
        [
          "const HEADER = 'x-hook-token';",
          'Deno.serve(async (req) => {',
          '  const token = req.headers.get(HEADER);',
          "  if (!token || token !== Deno.env.get('HOOK_TOKEN')) {",
          "    return new Response('no', { status: 401 });",
          '  }',
          `  ${SERVICE}`,
          "  await admin.from('hooks').insert({ at: 1 });",
          "  return new Response('ok');",
          '});',
        ].join('\n')
      ),
    ]);
    expect(result).toMatchObject({
      checks: true,
      how: 'header compare',
      line: 5,
      weakCompare: { file: 'supabase/functions/job/index.ts', line: 4 },
    });
  });

  it('reading past a regular expression that holds a quote or a brace', () => {
    const result = callerCheck([
      entry(
        [
          'const TICKS = /[`{]/g;',
          "const clean = (s: string) => s.replace(TICKS, '');",
          'Deno.serve(async (req) => {',
          "  const token = req.headers.get('x-hook-token');",
          "  if (token !== Deno.env.get('HOOK')) return new Response('no', { status: 401 });",
          '});',
        ].join('\n')
      ),
    ]);
    expect(result).toMatchObject({ checks: true, line: 5 });
  });

  it('by an API key lookup, for the finding as for the graph (owner ruling D13)', () => {
    const result = callerCheck([
      entry(
        'Deno.serve(async (req) => { const key = await resolveApiKey(req); if (!key) return x; });'
      ),
    ]);
    expect(result).toMatchObject({ checks: true, how: 'api_key' });
  });
});

describe('an edge function does not check its caller', () => {
  const unguarded = (lines: string[]): boolean => callerCheck([entry(lines.join('\n'))]).checks;

  it('when a header read and a 401 have nothing to do with each other', () => {
    expect(
      unguarded([
        'Deno.serve(async (req) => {',
        "  const trace = req.headers.get('x-trace-id');",
        '  const body = await req.json();',
        '  if (!body.ok) return new Response(null, { status: 401 });',
        `  ${SERVICE}`,
        "  await admin.from('notes').insert({ trace });",
        '});',
      ])
    ).toBe(false);
  });

  it('with an Origin allow list alone (a caller that is not a browser sets any Origin)', () => {
    expect(
      unguarded([
        "const ALLOWED = ['https://example.com'];",
        'Deno.serve(async (req) => {',
        "  const origin = req.headers.get('origin') ?? '';",
        '  if (!ALLOWED.includes(origin)) return new Response(null, { status: 403 });',
        `  ${SERVICE}`,
        "  await admin.from('leads').insert({ origin });",
        '});',
      ])
    ).toBe(false);
    expect(
      unguarded([
        'Deno.serve(async (req) => {',
        "  const origin = req.headers.get('origin');",
        "  if (origin !== Deno.env.get('SITE_ORIGIN')) return new Response(null, { status: 403 });",
        `  ${SERVICE}`,
        "  await admin.from('leads').insert({ origin });",
        '});',
      ])
    ).toBe(false);
  });

  it('with a method check that answers 405', () => {
    expect(
      unguarded([
        'Deno.serve(async (req) => {',
        "  if (req.method !== 'POST') return new Response(null, { status: 405 });",
        `  ${SERVICE}`,
        "  await admin.rpc('health_check');",
        '});',
      ])
    ).toBe(false);
  });

  it('when the check runs after the first service-role write', () => {
    expect(
      unguarded([
        'Deno.serve(async (req) => {',
        `  ${SERVICE}`,
        "  await admin.from('events').insert({ at: Date.now() });",
        "  const secret = req.headers.get('x-hook-secret');",
        "  if (secret !== Deno.env.get('HOOK_SECRET')) return new Response(null, { status: 401 });",
        "  return new Response('ok');",
        '});',
      ])
    ).toBe(false);
  });
});

// Phase 6E (R28): a function whose gateway verifies the JWT (verify_jwt = true) binds the caller when
// it refuses without the verified token before any service-role call that acts: the token read
// inline, or through a function imported from functions/_shared whose result guards the refusal.
// The handlers below are cut from example.com staging f7faa017c (build-show/index.ts 90-141,
// build-show-from-brief/index.ts 230-305, organization-file-transfer/index.ts 226-289) and the
// helper from _shared/agent/user-client.ts 13-26, kept to the lines the rule reads.

const USER_CLIENT = {
  file: 'supabase/functions/_shared/agent/user-client.ts',
  text: [
    'export function userClient(req: Request): UserContext | null {',
    "  const authHeader = req.headers.get('Authorization');",
    '  if (!authHeader) return null;',
    "  const url = Deno.env.get('SUPABASE_URL');",
    "  const anonKey = Deno.env.get('SUPABASE_ANON_KEY');",
    '  if (!url || !anonKey) return null;',
    '  const client = createClient(url, anonKey, {',
    '    global: { headers: { Authorization: authHeader } },',
    '  });',
    '  return { client, authHeader };',
    '}',
  ].join('\n'),
};
const SERVICE_CLIENT = {
  file: 'supabase/functions/_shared/agent/service-client.ts',
  text: [
    'export function serviceClient(): SupabaseClient | null {',
    "  const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');",
    "  return createClient(Deno.env.get('SUPABASE_URL'), key);",
    '}',
  ].join('\n'),
};

const BUILD_SHOW = {
  file: 'supabase/functions/build-show/index.ts',
  text: [
    "import { fail, ok } from '../_shared/agent/errors.ts';",
    "import { serviceClient } from '../_shared/agent/service-client.ts';",
    "import { jwtSubject, userClient } from '../_shared/agent/user-client.ts';",
    'async function checkDirectRateLimit(userId: string) {',
    '  const admin = serviceClient();',
    "  const { data, error } = await admin.rpc('agent_rate_limit_hit', { p_op_class: userId });",
    '  return { limited: Boolean(data) || Boolean(error) };',
    '}',
    'const defaultDeps: BuildShowDeps = {',
    '  userClient: (req) => userClient(req) as UserClientLike | null,',
    '};',
    'export async function handleBuildShow(',
    '  req: Request,',
    '  deps: BuildShowDeps = defaultDeps',
    '): Promise<Response> {',
    "  const cors = corsHeaders(req.headers.get('Origin'));",
    "  if (req.method !== 'POST') return fail('INVALID_REQUEST', 'method not allowed', 405, cors);",
    '  const auth = deps.userClient(req);',
    "  if (!auth) return fail('UNAUTHORIZED', 'authentication required', 401, cors);",
    '  const userId = jwtSubject(req);',
    '  const body = await req.json();',
    '  if (userId) {',
    '    const limit = await checkDirectRateLimit(userId);',
    "    if (limit.limited) return fail('RATE_LIMITED', 'too many requests', 429, cors);",
    '  }',
    '  const result = await deps.orchestrateBuild(auth.client, body.organization_id, body.brief);',
    '  return ok(result.result, false, cors);',
    '}',
    'export const handler = (req: Request): Promise<Response> => handleBuildShow(req);',
  ].join('\n'),
};

const BUILD_SHOW_FROM_BRIEF = {
  file: 'supabase/functions/build-show-from-brief/index.ts',
  text: [
    "import { jwtSubject, userClient } from '../_shared/agent/user-client.ts';",
    'const defaultDeps: BuildShowFromBriefDeps = {',
    '  userClient: (req: Request) => userClient(req) as UserClientLike | null,',
    '  jwtSubject,',
    '};',
    'export async function handleBuildShowFromBrief(',
    '  req: Request,',
    '  deps: BuildShowFromBriefDeps = defaultDeps',
    '): Promise<Response> {',
    "  if (req.method !== 'POST') return fail('INVALID_REQUEST', 'method not allowed', 405, cors);",
    '  const auth = deps.userClient(req);',
    "  if (!auth) return fail('UNAUTHORIZED', 'authentication required', 401, cors);",
    '  const body = await req.json();',
    "  const serviceKey = deps.getEnv('SUPABASE_SERVICE_ROLE_KEY');",
    '  const admin = deps.createAdminClient(url, serviceKey);',
    "  const { data: enabled } = await admin.rpc('get_app_config_bool', {",
    "    p_key: 'agent_surface_enabled',",
    '  });',
    "  if (enabled !== true) return fail('FEATURE_DISABLED', 'disabled', 503, cors);",
    '  const userId = deps.jwtSubject(req);',
    "  if (!userId) return fail('UNAUTHORIZED', 'authentication required', 401, cors);",
    '  if (!(await hasOrgMemberAccess(auth, body.organization_id, userId))) {',
    "    return fail('SCOPE_DENIED', 'you need organization access to build a show', 403, cors);",
    '  }',
    "  const limit = await admin.rpc('agent_rate_limit_hit', { p_op_class: userId });",
    '  return ok({}, false, cors);',
    '}',
    'export const handler = (req: Request): Promise<Response> => handleBuildShowFromBrief(req);',
  ].join('\n'),
};

const FILE_TRANSFER = {
  file: 'supabase/functions/organization-file-transfer/index.ts',
  text: [
    "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';",
    'export async function handleFileTransferRequest(',
    '  req: Request,',
    '  runtime: FileTransferRuntime = readRuntime()',
    '): Promise<Response> {',
    "  const origin = req.headers.get('origin');",
    '  const headers = corsHeaders(origin);',
    "  if (req.method !== 'POST') return fail('Method not allowed', 'INVALID_REQUEST', 405, headers);",
    '  if (!isAllowedOrigin(origin)) {',
    "    return fail('Origin not allowed', 'UNAUTHORIZED', 403, headers);",
    '  }',
    "  const authorization = req.headers.get('authorization');",
    "  if (!authorization) return fail('Sign in to use file storage', 'UNAUTHORIZED', 401, headers);",
    '  const body = await req.json();',
    '  const asCaller = makeClient(supabaseUrl, supabaseAnonKey, {',
    '    global: { headers: { Authorization: authorization } },',
    '  });',
    "  const asService = makeClient(supabaseUrl, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));",
    "  const { data, error } = await asCaller.rpc('authorize_organization_file_upload', {",
    '    p_version_id: body.versionId,',
    '  });',
    "  if (error) return databaseFailure(error, headers, 'The upload could not be continued.');",
    "  await asService.rpc('set_organization_file_upload_id', { p_version_id: body.versionId });",
    '  return json({ success: true }, 200, headers);',
    '}',
    'serve((req: Request) => handleFileTransferRequest(req));',
  ].join('\n'),
};

describe('a function whose gateway verifies the JWT binds its caller (phase 6E)', () => {
  const signedIn = { gatewayVerifiesJwt: true };

  it('when an imported _shared helper that reads the token guards an early 401 (build-show)', () => {
    expect(callerCheck([BUILD_SHOW, SERVICE_CLIENT, USER_CLIENT], signedIn)).toMatchObject({
      checks: true,
      how: 'session helper userClient in handleBuildShow',
      file: BUILD_SHOW.file,
      line: 19,
    });
    expect(callerCheck([BUILD_SHOW_FROM_BRIEF, USER_CLIENT], signedIn)).toMatchObject({
      checks: true,
      how: 'session helper userClient in handleBuildShowFromBrief',
      line: 12,
    });
  });

  it('when the token read inline guards an early 401 (organization-file-transfer)', () => {
    expect(callerCheck([FILE_TRANSFER], signedIn)).toMatchObject({
      checks: true,
      how: 'session header in handleFileTransferRequest',
      line: 13,
    });
  });

  it('never when the gateway does not verify the JWT: a present header proves nothing then', () => {
    for (const modules of [[BUILD_SHOW, SERVICE_CLIENT, USER_CLIENT], [FILE_TRANSFER]]) {
      expect(callerCheck(modules).checks).toBe(false);
      expect(callerCheck(modules, { gatewayVerifiesJwt: false }).checks).toBe(false);
    }
  });

  it('not when the helper is called and its result ignored', () => {
    const ignored = {
      file: 'supabase/functions/job/index.ts',
      text: [
        "import { userClient } from '../_shared/agent/user-client.ts';",
        'export async function handle(req: Request): Promise<Response> {',
        '  const auth = userClient(req);',
        "  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));",
        '  const body = await req.json();',
        "  await admin.from('shows').insert({ name: body.name });",
        "  if (!body.name) return fail('INVALID', 'no name', 400, cors);",
        '  return ok(auth, false, cors);',
        '}',
        'Deno.serve(handle);',
      ].join('\n'),
    };
    expect(callerCheck([ignored, USER_CLIENT], signedIn).checks).toBe(false);
  });

  it('not when the refusal comes only after the privileged call', () => {
    const late = {
      file: 'supabase/functions/job/index.ts',
      text: [
        "import { userClient } from '../_shared/agent/user-client.ts';",
        'export async function handle(req: Request): Promise<Response> {',
        "  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));",
        "  await admin.from('shows').insert({ name: 'new' });",
        '  const auth = userClient(req);',
        "  if (!auth) return fail('UNAUTHORIZED', 'authentication required', 401, cors);",
        '  return ok({}, false, cors);',
        '}',
        'Deno.serve(handle);',
      ].join('\n'),
    };
    expect(callerCheck([late, USER_CLIENT], signedIn).checks).toBe(false);
  });

  it('not when the helper lives outside _shared or never reads the token', () => {
    const local = { ...USER_CLIENT, file: 'supabase/functions/build-show/user-client.ts' };
    const moved = {
      ...BUILD_SHOW,
      text: BUILD_SHOW.text.replace('../_shared/agent/user-client.ts', './user-client.ts'),
    };
    expect(callerCheck([moved, SERVICE_CLIENT, local], signedIn).checks).toBe(false);
    const blind = {
      ...USER_CLIENT,
      text: USER_CLIENT.text.replace("req.headers.get('Authorization')", "Deno.env.get('X')"),
    };
    expect(callerCheck([BUILD_SHOW, SERVICE_CLIENT, blind], signedIn).checks).toBe(false);
  });
});
