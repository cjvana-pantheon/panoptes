import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { setStatus } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { aiPosture, aiStateOf } from './checks/ai.js';
import { callerCheck } from './checks/caller.js';
import { checkFiles } from './checks/files.js';
import { argTypes, readMigrations } from './checks/migrations.js';
import { historyScan } from './history.js';
import { markFor } from './marks.js';
import { parseOpengrepReport } from './opengrep.js';
import { codeScan } from './scan.js';
import { pathTier } from './secrets.js';
import { skipReason } from './tree.js';

const execFileAsync = promisify(execFile);
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
  GIT_TERMINAL_PROMPT: '0',
};
const NOW = new Date('2026-12-19T00:00:00.000Z');

async function git(repo: string, args: string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', ['-C', repo, ...args], { env: GIT_ENV });
  return stdout.trim();
}

describe('Round 2 code scanner hardening', () => {
  it('blocks .panoptes-opengrep-ignore directories and case-variant engine control files in tree.ts', () => {
    expect(skipReason({ path: '.panoptes-opengrep-ignore/x.txt', size: 10, oid: 'a' })).toBe(
      'engine_control'
    );
    expect(
      skipReason({ path: 'sub/.panoptes-opengrep-ignore/nested.txt', size: 10, oid: 'a' })
    ).toBe('engine_control');
    expect(skipReason({ path: '.Gitleaks.toml', size: 10, oid: 'a' })).toBe('engine_control');
    expect(skipReason({ path: '.SemgrepIgnore', size: 10, oid: 'a' })).toBe('engine_control');
    expect(skipReason({ path: 'NODE_MODULES/a/index.js', size: 10, oid: 'a' })).toBe('directory');
  });

  it('prevents Object.prototype collision in pathTier for constructor/ and __proto__/', () => {
    expect(pathTier('src/constructor/keys.ts')).toBeUndefined();
    expect(pathTier('src/__proto__/keys.ts')).toBeUndefined();
    expect(pathTier('src/toString/keys.ts')).toBeUndefined();
    expect(pathTier('src/tests/keys.ts')?.tier).toBe('not_shipped');
  });

  it('avoids quadratic ReDoS in marks.ts on long whitespace lines', () => {
    const start = performance.now();
    const line = `${' '.repeat(40_000)}x // nosemgrep: rule -- ok${' '.repeat(40_000)}`;
    const mark = markFor([line], 1);
    const elapsed = performance.now() - start;
    expect(mark).toBeDefined();
    expect(elapsed).toBeLessThan(200);
  });

  it('fixes callerCheck comment false negatives, unused imported helpers, $ identifiers, and ReDoS', () => {
    // Comment mentioning auth marker must NOT satisfy callerCheck.
    const commented = callerCheck([
      {
        file: 'supabase/functions/open/index.ts',
        text: [
          '// TODO: call client.auth.getUser() or verifyJwt() here',
          'Deno.serve(async (req) => {',
          '  /* resolveApiKey(req) */',
          "  return new Response('ok');",
          '});',
        ].join('\n'),
      },
    ]);
    expect(commented.checks).toBe(false);

    // Uncalled exported auth helper in _shared must NOT satisfy callerCheck.
    const shared = {
      file: 'supabase/functions/_shared/utils.ts',
      text: [
        'export function corsHeaders() { return {}; }',
        'export async function requireAuth(client: any) { return client.auth.getUser(); }',
      ].join('\n'),
    };
    const onlyCors = {
      file: 'supabase/functions/open/index.ts',
      text: [
        "import { corsHeaders } from '../_shared/utils.ts';",
        'Deno.serve(async () => new Response("ok", { headers: corsHeaders() }));',
      ].join('\n'),
    };
    expect(callerCheck([onlyCors, shared]).checks).toBe(false);

    // Actually calling the imported helper (even via alias) MUST satisfy callerCheck.
    const callsAuth = {
      file: 'supabase/functions/guarded/index.ts',
      text: [
        "import { requireAuth as checkCaller } from '../_shared/utils.ts';",
        'Deno.serve(async () => { await checkCaller(admin); return new Response("ok"); });',
      ].join('\n'),
    };
    expect(callerCheck([callsAuth, shared]).checks).toBe(true);

    // Dollar-prefixed identifier tracking works cleanly.
    const dollarVar = callerCheck([
      {
        file: 'supabase/functions/dollar/index.ts',
        text: [
          'Deno.serve(async (req) => {',
          "  const $token = req.headers.get('x-hook-token');",
          "  if ($token !== Deno.env.get('HOOK')) return new Response('no', { status: 401 });",
          "  return new Response('ok');",
          '});',
        ].join('\n'),
      },
    ]);
    expect(dollarVar.checks).toBe(true);

    // ReDoS payload in functionsOf stays linear.
    const start = performance.now();
    const evil = `${'f'.repeat(10_000)}(${'a'.repeat(10_000)}`;
    callerCheck([{ file: 'supabase/functions/perf/index.ts', text: evil }]);
    expect(performance.now() - start).toBeLessThan(200);
  });

  it('bounds RELATIVE_IMPORT ReDoS and sanitizes aiStateOf strings', async () => {
    const start = performance.now();
    const evil = 'import a '.repeat(15_000);
    await aiPosture('supabase', {
      paths: ['supabase/functions/fn/index.ts'],
      read: () => Promise.resolve(evil),
    });
    expect(performance.now() - start).toBeLessThan(500);

    const state = aiStateOf(
      [
        {
          root: `supabase\u0000${'x'.repeat(995)}\uD83D\uDE00`,
          functions: [],
          keys: [],
          tools: [],
          switches: [],
          gaps: [],
        },
      ],
      `abc\u0000def`,
      NOW,
      true
    );
    const json = JSON.stringify(state);
    expect(json).not.toContain('\\u0000');
    expect(json.isWellFormed()).toBe(true);
  });

  it('does not leak ENV/ARG values into docker-build-secret findings in files.ts', async () => {
    const dockerfile = [
      'FROM node:24-alpine',
      'ENV APP_CONFIG="prefix REAL_SECRET_VAL suffix"',
      'ENV DATABASE_URL postgres://user:pw@host/db?sslmode=require&token=REAL_QUERY_SECRET',
      'ENV API_KEY="my_super_secret_value" DB_PASSWORD=another_secret_value',
      'USER node',
    ].join('\n');
    const findings = await checkFiles({
      paths: ['Dockerfile'],
      read: () => Promise.resolve(dockerfile),
    });
    const secrets = findings.filter((f) => f.check === 'docker-build-secret');
    expect(secrets).toHaveLength(1);
    expect(secrets[0]?.evidence.names).toBe('API_KEY, DB_PASSWORD');
    expect(JSON.stringify(findings)).not.toContain('REAL_SECRET_VAL');
    expect(JSON.stringify(findings)).not.toContain('REAL_QUERY_SECRET');
    expect(JSON.stringify(findings)).not.toContain('my_super_secret_value');
  });

  it('fixes security_invoker false positives, ALTER TABLE RENAME policy re-keying, and argTypes prototype lookup in migrations.ts', async () => {
    expect(argTypes('p_x constructor')).toBe('constructor');
    const sql = [
      "CREATE VIEW public.v_false WITH (security_invoker = 'false') AS SELECT 1;",
      "CREATE VIEW public.v_true WITH (security_invoker = 'true') AS SELECT 1;",
      'ALTER VIEW public.v_true RESET (security_invoker);',
      "CREATE VIEW public.v_on WITH (security_invoker = 'on') AS SELECT 1;",
      'CREATE TABLE public.old_items (id int);',
      'ALTER TABLE public.old_items ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY open_all ON public.old_items FOR ALL TO anon USING (true);',
      'ALTER TABLE public.old_items RENAME TO new_items;',
      'DROP POLICY open_all ON public.new_items;',
    ].join('\n');
    const model = await readMigrations('supabase', {
      paths: ['supabase/migrations/001.sql'],
      read: () => Promise.resolve(sql),
    });
    expect(model.views.get('public.v_false')?.securityInvoker).toBe(false);
    expect(model.views.get('public.v_true')?.securityInvoker).toBe(false);
    expect(model.views.get('public.v_on')?.securityInvoker).toBe(true);
    expect(model.policies.size).toBe(0);
  });

  it('tracks unscoped opengrep errors separately from file-scoped errorPaths', () => {
    const parsed = parseOpengrepReport({
      results: [],
      errors: [{ path: 'src/a.ts', message: 'parse error' }, { message: 'global timeout' }],
    });
    expect(parsed.errors).toBe(2);
    expect([...parsed.errorPaths]).toEqual(['src/a.ts']);
    expect(parsed.unscopedErrors).toBe(1);
  });

  it('preserves human false_positive overrides, awaiting_promotion on partial staging, and unscoped opengrep errors in codeScan', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-code-r2-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    const engines = path.join(base, 'engines');
    const modeFile = path.join(base, 'mode.txt');
    const opengrepScript = [
      '#!/usr/bin/env node',
      "import { readFileSync, writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "const out = args[args.indexOf('--output') + 1];",
      `const mode = readFileSync(${JSON.stringify(modeFile)}, 'utf8').trim();`,
      "if (mode === 'global_err') {",
      "  writeFileSync(out, JSON.stringify({ results: [], errors: [{ message: 'oom' }] }));",
      '  process.exit(3);',
      '}',
      "const src = readFileSync('src/a.ts', 'utf8');",
      'const results = [];',
      "if (src.includes('eval(x)')) {",
      "  const off = src.indexOf('eval(x)');",
      "  results.push({ check_id: 'panoptes-ts-eval', path: 'src/a.ts',",
      '    start: { line: 2, col: 1, offset: off }, end: { line: 2, col: 8, offset: off + 7 },',
      "    extra: { severity: 'ERROR', message: 'eval called', metadata: {} } });",
      '}',
      "if (src.includes('fetch(u)')) {",
      "  const off = src.indexOf('fetch(u)');",
      "  const line = src.slice(0, off).split('\\n').length;",
      "  results.push({ check_id: 'panoptes-ts-ssrf', path: 'src/a.ts',",
      '    start: { line, col: 1, offset: off }, end: { line, col: 9, offset: off + 8 },',
      "    extra: { severity: 'ERROR', message: 'ssrf', metadata: {} } });",
      '}',
      'writeFileSync(out, JSON.stringify({ results, errors: [] }));',
    ].join('\n');

    const gitleaksEmpty = [
      '#!/usr/bin/env node',
      "import { writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "writeFileSync(args[args.indexOf('--report-path') + 1], '[]');",
    ].join('\n');

    try {
      await mkdir(scratchDir);
      await mkdir(engines);
      await writeFile(path.join(engines, 'opengrep'), opengrepScript);
      await chmod(path.join(engines, 'opengrep'), 0o755);
      await writeFile(path.join(engines, 'gitleaks'), gitleaksEmpty);
      await chmod(path.join(engines, 'gitleaks'), 0o755);
      await writeFile(modeFile, 'normal');

      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await mkdir(path.join(repoDir, 'src'), { recursive: true });
      await mkdir(path.join(repoDir, '.panoptes-opengrep-ignore'), { recursive: true });
      await writeFile(path.join(repoDir, '.panoptes-opengrep-ignore/trap.txt'), 'trap\n');
      await writeFile(
        path.join(repoDir, 'src/a.ts'),
        [
          '// nosemgrep: panoptes-ts-ssrf -- reviewed safe host',
          'eval(x);',
          '// nosemgrep: panoptes-ts-ssrf -- reviewed safe host',
          'fetch(u);',
        ].join('\n')
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'init main']);

      // Staging fixes eval(x) so eval becomes awaiting_promotion, keeps ssrf marked.
      await git(repoDir, ['checkout', '-b', 'staging']);
      await writeFile(
        path.join(repoDir, 'src/a.ts'),
        ['const ok = 1;', '// nosemgrep: panoptes-ts-ssrf -- reviewed safe host', 'fetch(u);'].join(
          '\n'
        )
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'staging fix eval']);

      await withRuntimeTestDb(async (db, owner) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('r2-fixture', ${repoDir}, array['main', 'staging'], true)`;
        const [acct] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'human@example.com', 'Human')
          returning id`;

        const handler = codeScan({
          scratchDir,
          opengrep: { command: path.join(engines, 'opengrep'), rulesDir: '/unused' },
          gitleaks: { command: path.join(engines, 'gitleaks') },
          now: () => NOW,
        });
        const runBranch = async (branch: string) =>
          handler(
            jobFromRow({
              id: '00000000-0000-4000-8000-0000000000d1',
              kind: 'code.scan',
              payload: { repo: 'r2-fixture', branch },
              state: 'claimed',
              priority: 0,
              run_after: NOW,
              attempts: 1,
              max_attempts: 3,
              lease_seconds: 900,
              claimed_by: null,
              claimed_at: NOW,
              heartbeat_at: NOW,
              result: null,
              error: null,
              dedupe_key: null,
              created_at: NOW,
              finished_at: null,
            }),
            { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal }
          );

        // 1. Scan main then staging: .panoptes-opengrep-ignore/trap.txt did not crash; eval -> awaiting_promotion; ssrf -> mark false_positive.
        await runBranch('main');
        await runBranch('staging');

        const evalRow = (
          await db<{ id: string; status: string }[]>`
            select id, status from findings where rule_id = 'opengrep:panoptes-ts-eval'`
        )[0];
        const ssrfRow = (
          await db<{ id: string; status: string; suppressed_reason: string | null }[]>`
            select id, status, suppressed_reason from findings where rule_id = 'opengrep:panoptes-ts-ssrf'`
        )[0];
        expect(evalRow?.status).toBe('awaiting_promotion');
        expect(ssrfRow?.status).toBe('false_positive');

        // 2. Human overrides ssrf false_positive with their own reason.
        await db.begin((tx) =>
          setStatus(
            tx,
            [ssrfRow!.id],
            'false_positive',
            'verified by human reviewer',
            { kind: 'account', id: acct!.id, scopes: ['admin'] },
            new Date(NOW.getTime() + 1_000)
          )
        );
        // Remove the code mark on staging.
        await writeFile(path.join(repoDir, 'src/a.ts'), ['const ok = 1;', 'fetch(u);'].join('\n'));
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'drop mark']);
        await runBranch('staging');

        // Human false_positive MUST remain intact (not reopened!).
        const afterDrop = (
          await db<{ status: string; suppressed_reason: string | null }[]>`
            select status, suppressed_reason from findings where id = ${ssrfRow!.id}`
        )[0];
        expect(afterDrop).toEqual({
          status: 'false_positive',
          suppressed_reason: 'verified by human reviewer',
        });

        // 3. Partial staging run (global opengrep error without path): must NOT reopen awaiting_promotion OR close live findings!
        await writeFile(modeFile, 'global_err');
        const partialRes = await runBranch('staging');
        expect(partialRes).toMatchObject({ opengrep_ok: 0, complete: 0 });
        const [repoState] = await db<
          { scan_state: { staging?: { engines?: { opengrep?: string } } } }[]
        >`
          select scan_state from repos where name = 'r2-fixture'`;
        expect(repoState?.scan_state.staging?.engines?.opengrep).toBe('partial');
        const evalAfterPartial = (
          await db<{ status: string }[]>`
            select status from findings where id = ${evalRow!.id}`
        )[0];
        expect(evalAfterPartial?.status).toBe('awaiting_promotion');
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);

  it('advances monotonic frontier across multi-parent merges and holds cursor when maxFindings is hit in historyScan', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-hist-r2-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    const engines = path.join(base, 'engines');
    // Stand-in gitleaks reading `git log --format=%H <log-opts>` and reporting a secret per commit touching secret*.txt.
    const gitleaksScript = [
      '#!/usr/bin/env node',
      "import { execFileSync } from 'node:child_process';",
      "import { writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "const logArg = args.find((a) => a.startsWith('--log-opts='));",
      "const logOpts = logArg ? logArg.slice('--log-opts='.length).split(' ').filter(Boolean) : ['HEAD'];",
      "const out = args[args.indexOf('--report-path') + 1];",
      'const repo = args[1];',
      "const shas = execFileSync('git', ['-C', repo, 'rev-list', '--reverse', ...logOpts], { encoding: 'utf8' }).trim().split('\\n').filter(Boolean);",
      'const leaks = [];',
      'for (const sha of shas) {',
      "  const files = execFileSync('git', ['-C', repo, 'diff-tree', '--no-commit-id', '--name-only', '-r', '--root', sha], { encoding: 'utf8' }).trim().split('\\n').filter(Boolean);",
      '  for (const file of files) {',
      "    if (!file.startsWith('secret')) continue;",
      "    const body = execFileSync('git', ['-C', repo, 'show', `${sha}:${file}`], { encoding: 'utf8' }).trim();",
      "    leaks.push({ RuleID: 'generic-api-key', Description: 'secret', StartLine: 1, EndLine: 1,",
      '      StartColumn: 1, EndColumn: body.length, Match: body, Secret: body, File: file,',
      "      SymlinkFile: '', Commit: sha, Entropy: 4.5, Author: 'T', Email: 't@e.co',",
      "      Date: '2026-12-19T00:00:00Z', Message: 'm', Tags: [], Fingerprint: `${sha}:${file}` });",
      '  }',
      '}',
      'writeFileSync(out, JSON.stringify(leaks));',
    ].join('\n');

    try {
      await mkdir(scratchDir);
      await mkdir(engines);
      await writeFile(path.join(engines, 'gitleaks'), gitleaksScript);
      await chmod(path.join(engines, 'gitleaks'), 0o755);

      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await writeFile(path.join(repoDir, 'base.txt'), 'base\n');
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'base']);

      // Fork A: 3 commits
      await git(repoDir, ['checkout', '-b', 'fork-a']);
      for (let i = 1; i <= 3; i += 1) {
        await writeFile(path.join(repoDir, `a${String(i)}.txt`), `a${String(i)}\n`);
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', `a${String(i)}`]);
      }

      // Fork B: 3 commits from base (with a secret on commit 3)
      await git(repoDir, ['checkout', 'main']);
      for (let i = 1; i <= 3; i += 1) {
        await writeFile(path.join(repoDir, `b${String(i)}.txt`), `b${String(i)}\n`);
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', `b${String(i)}`]);
      }
      await git(repoDir, ['merge', '--no-ff', 'fork-a', '-m', 'merge fork-a']);
      const headSha = await git(repoDir, ['rev-parse', 'HEAD']);

      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('hist-r2', ${repoDir}, array['main'], true)`;
        // Chunk size 2 forces 4 chunks across the two 3-commit forks + merge commit!
        const handler = historyScan({
          scratchDir,
          gitleaks: { command: path.join(engines, 'gitleaks') },
          chunkCommits: 2,
        });
        const res = await handler(
          jobFromRow({
            id: '00000000-0000-4000-8000-0000000000d2',
            kind: 'history.scan',
            payload: { repo: 'hist-r2' },
            state: 'claimed',
            priority: 0,
            run_after: NOW,
            attempts: 1,
            max_attempts: 3,
            lease_seconds: 900,
            claimed_by: null,
            claimed_at: NOW,
            heartbeat_at: NOW,
            result: null,
            error: null,
            dedupe_key: null,
            created_at: NOW,
            finished_at: null,
          }),
          { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal }
        );
        // Must reach head cleanly in 4 chunks (8 total commits: base + 3a + 3b + merge) without oscillating!
        expect(res).toMatchObject({ complete: 1, commits_scanned: 8, chunks: 4 });
        const [row] = await db<
          { history_state: Record<string, { commit: string; frontier?: string[] }> }[]
        >`
          select history_state from repos where name = 'hist-r2'`;
        expect(row?.history_state.main?.commit).toBe(headSha);
        expect(row?.history_state.main?.frontier).toEqual([headSha]);

        // Now add 3 secrets and run with maxFindings: 1 -> must stop with complete: 0 and NOT advance cursor!
        for (let i = 1; i <= 3; i += 1) {
          await writeFile(
            path.join(repoDir, `secret${String(i)}.txt`),
            `secretvalue0000000000${String(i)}\n`
          );
          await git(repoDir, ['add', '.']);
          await git(repoDir, ['commit', '-m', `sec ${String(i)}`]);
        }
        const cappedHandler = historyScan({
          scratchDir,
          gitleaks: { command: path.join(engines, 'gitleaks') },
          chunkCommits: 10,
          maxFindings: 1,
        });
        const capped = await cappedHandler(
          jobFromRow({
            id: '00000000-0000-4000-8000-0000000000d3',
            kind: 'history.scan',
            payload: { repo: 'hist-r2' },
            state: 'claimed',
            priority: 0,
            run_after: NOW,
            attempts: 1,
            max_attempts: 3,
            lease_seconds: 900,
            claimed_by: null,
            claimed_at: NOW,
            heartbeat_at: NOW,
            result: null,
            error: null,
            dedupe_key: null,
            created_at: NOW,
            finished_at: null,
          }),
          { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal }
        );
        expect(capped).toMatchObject({ complete: 0, findings_created: 1 });
        const [afterCap] = await db<{ history_state: Record<string, { commit: string }> }[]>`
          select history_state from repos where name = 'hist-r2'`;
        // Cursor must STILL be at previous headSha (not advanced past unfiled secrets!).
        expect(afterCap?.history_state.main?.commit).toBe(headSha);
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);
});
