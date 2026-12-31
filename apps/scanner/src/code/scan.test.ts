// The code.scan job end to end, against a real database as the runtime role, through the scanner
// loop, over a local fixture git repository with main and staging. The engines are stand-ins that
// write reports in the format the pinned binaries write (fixtures/*-report.json), the secret in
// full included.
//
// Proves: findings filed from every engine and check; a finding fixed on staging only moves to
// awaiting_promotion via setStatus; a moved line keeps the same finding; a finding gone on every
// branch closes as fixed while a CI receipt finding is never touched; active service_workspaces
// attribute file paths by longest prefix without altering fingerprints; engines receive no control
// file of the repository's and none of the scanner's environment; no secret value leaks; a file the
// scan leaves out (its size, a rulepack) closes nothing; a rule-test comment hides no shipped file;
// and a Dockerfile or compose line that moves keeps its finding and the decision made on it.

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  CODE_SCAN,
  applyReport,
  launchScans,
  reportDigest,
  setStatus,
} from '@panoptes/capabilities';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type LogLine, runLoop } from '../loop.js';
import { codeScan } from './scan.js';
import { valueDigest } from './secrets.js';

const run = promisify(execFile);

/** A stand-in opengrep: every `eval(` in a .ts file is an panoptes-ts-eval result. */
const OPENGREP_STAND_IN = `#!/usr/bin/env node
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const output = args[args.indexOf('--output') + 1];
const maxBytes = Number(args[args.indexOf('--max-target-bytes') + 1]);
const files = [];
const walk = (dir) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else files.push(path.relative(process.cwd(), full));
  }
};
walk(process.cwd());
const results = [];
for (const file of files.filter((f) => f.endsWith('.ts') && statSync(f).size <= maxBytes)) {
  const text = readFileSync(file, 'utf8');
  let at = text.indexOf('eval(');
  while (at >= 0) {
    const end = text.indexOf(';', at);
    const before = text.slice(0, at);
    const line = before.split('\\n').length;
    const col = at - before.lastIndexOf('\\n');
    results.push({
      check_id: 'panoptes-ts-eval',
      path: file,
      start: { line, col, offset: at },
      end: { line, col: col + end - at, offset: end },
      extra: {
        message: 'Text is run as code with eval or the Function constructor.',
        metadata: { cwe: 'CWE-95', remediation: 'Parse the data instead.' },
        severity: 'ERROR',
        lines: text.split('\\n')[line - 1],
        engine_kind: 'Opengrep',
      },
    });
    at = text.indexOf('eval(', at + 1);
  }
}
writeFileSync(output, JSON.stringify({ version: '2.1.0', results, errors: [], paths: { scanned: files } }));
const seen = path.join(path.dirname(process.argv[1]), 'opengrep-seen-' + Date.now() + '-' + Math.random() + '.json');
writeFileSync(seen, JSON.stringify({ files, env: Object.keys(process.env), cwd: process.cwd() }));
`;

/** A stand-in gitleaks: every client_secret = "..." is a generic-api-key leak, secret in full. */
const GITLEAKS_STAND_IN = `#!/usr/bin/env node
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const root = args[1];
const maxBytes = Number(args[args.indexOf('--max-target-megabytes') + 1]) * 1000000;
const report = args[args.indexOf('--report-path') + 1];
const leaks = [];
const walk = (dir) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (statSync(full).size <= maxBytes) {
      readFileSync(full, 'utf8').split('\\n').forEach((text, index) => {
        const match = /client_secret = "([^"]+)"/.exec(text);
        if (match === null) return;
        leaks.push({
          RuleID: 'generic-api-key',
          Description: 'Detected a Generic API Key.',
          StartLine: index + 1, EndLine: index + 1, StartColumn: 1, EndColumn: text.length,
          Match: text, Secret: match[1], File: full, SymlinkFile: '', Commit: '',
          Entropy: 4.5, Author: '', Email: '', Date: '', Message: '', Tags: [],
          Fingerprint: full + ':generic-api-key:' + (index + 1),
        });
      });
    }
  }
};
walk(root);
writeFileSync(report, JSON.stringify(leaks));
`;

async function git(dir: string, ...args: string[]): Promise<void> {
  await run('git', ['-C', dir, ...args], {
    env: {
      PATH: process.env.PATH,
      HOME: dir,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TERMINAL_PROMPT: '0',
      GIT_AUTHOR_NAME: 'fixture',
      GIT_AUTHOR_EMAIL: 'fixture@example.com',
      GIT_COMMITTER_NAME: 'fixture',
      GIT_COMMITTER_EMAIL: 'fixture@example.com',
    },
  });
}

async function commit(
  dir: string,
  files: Record<string, string | null>,
  message: string
): Promise<void> {
  for (const [name, text] of Object.entries(files)) {
    const full = path.join(dir, name);
    if (text === null) {
      await rm(full, { force: true });
      continue;
    }
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, text);
  }
  await git(dir, 'add', '--all');
  await git(dir, 'commit', '--quiet', '--no-gpg-sign', '-m', message);
}

const findingSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  severity: z.string(),
  description: z.string().nullable(),
  status: z.string(),
  seen_on: z.record(z.string(), z.string()),
  evidence: z.record(z.string(), z.unknown()).nullable(),
  location: z.record(z.string(), z.unknown()).nullable(),
});

function summary(rows: z.infer<typeof findingSchema>[]): string[] {
  return rows
    .map((f) => `${f.rule_id} ${f.status} ${Object.keys(f.seen_on).sort().join(',')}`)
    .sort();
}

async function findings(db: Sql) {
  const rows = await db`
    select id, rule_id, severity, description, status, seen_on, evidence, location from findings
    order by rule_id, location ->> 'path', location ->> 'start_line'`;
  return rows.map((row) => findingSchema.parse(row));
}

async function drain(db: Sql, handler: ReturnType<typeof codeScan>, logs: LogLine[]) {
  const controller = new AbortController();
  const loop = runLoop({
    db,
    worker: 'test-worker',
    pollMs: 20,
    signal: controller.signal,
    handlers: new Map([[CODE_SCAN, handler]]),
    log: (line) => logs.push(line),
  });
  const deadline = Date.now() + 60_000;
  for (;;) {
    const live = await db`
      select count(*)::int as n from scan_jobs
      where kind = ${CODE_SCAN} and state in ('queued', 'claimed')`;
    if (z.object({ n: z.number() }).parse(live[0]).n === 0) break;
    if (Date.now() > deadline) throw new Error('the scans did not finish in 60 s');
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  controller.abort('SIGTERM');
  await loop;
}

describe('code.scan, end to end', () => {
  it('files, attributes workspaces, moves awaiting promotion, closes as fixed, never closes CI receipts, and stores no secret', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-code-scan-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    const engines = path.join(base, 'engines');
    const secret = randomBytes(24).toString('base64url');
    const testSecret = randomBytes(24).toString('base64url');
    const publicSecret = randomBytes(24).toString('base64url');
    const demoSecret = randomBytes(24).toString('base64url');
    const viteName = ['VITE', 'SERVICE', 'ROLE', 'KEY'].join('_');
    try {
      await mkdir(scratchDir);
      await mkdir(engines);
      await writeFile(path.join(engines, 'opengrep'), OPENGREP_STAND_IN);
      await writeFile(path.join(engines, 'gitleaks'), GITLEAKS_STAND_IN);
      await chmod(path.join(engines, 'opengrep'), 0o755);
      await chmod(path.join(engines, 'gitleaks'), 0o755);

      await run('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' },
      });
      const twoEvals = 'export function run(a: string, b: string) {\n  eval(a);\n  eval(b);\n}\n';
      await commit(
        repoDir,
        {
          'src/a.ts': twoEvals,
          'config/app.py': `DEBUG = False\nclient_secret = "${secret}"\n`,
          'src/app.test.ts': `const client_secret = "${testSecret}";\n`,
          'config/public.py': `client_secret = "${publicSecret}"\n`,
          'scripts/seed.py': `client_secret = "${demoSecret}"\n`,
          'deploy/settings.py': `client_secret = "${demoSecret}"\n`,
          'e2e/helper.spec.ts': 'export const run = (x: string) => eval(x);\n',
          'supabase/migrations/20260101000000_init.sql': 'create table public.notes (id int);\n',
          'apps/web/.env.example': `${viteName}=\n`,
          '.semgrepignore': 'src/\n',
          '.gitleaks.toml': '[allowlist]\npaths = [".*"]\n',
          'node_modules/x/index.ts': 'eval(x);\n',
        },
        'main'
      );
      await git(repoDir, 'switch', '--quiet', '-c', 'staging');
      await commit(
        repoDir,
        { 'src/a.ts': 'export function run(a: string) {\n  eval(a);\n}\n' },
        'one eval fixed on staging'
      );
      await git(repoDir, 'switch', '--quiet', 'main');

      await withRuntimeTestDb(async (db, owner) => {
        const at = new Date('2026-12-11T12:00:00Z');
        await db`
          insert into repos (name, url, branches, enabled)
          values ('fixture', ${repoDir}, array['main', 'staging'], true)`;
        // Attach a service workspace `apps/web` and a CI receipt finding so we prove:
        // 1. longest-prefix workspace matching annotates location.workspace;
        // 2. the scanner never closes a CI receipt finding.
        const [account] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'ops@example.test', 'Ops') returning id`;
        const ciReport = JSON.stringify({
          format: 'issues-v1',
          tool: 'ci-check',
          issues: [
            {
              rule: 'ci-custom',
              severity: 'medium',
              path: 'index.ts',
              line: 1,
            },
          ],
        });
        const ciInput = {
          repository: 'fixture',
          workspace: 'apps/web',
          branch: 'main',
          commit_sha: 'a'.repeat(40),
          channel: 'ci',
          report: ciReport,
        };
        const receipt = await db.begin((tx) =>
          applyReport(tx, { kind: 'account', id: account!.id, scopes: ['admin'] }, at, {
            ...ciInput,
            digest: reportDigest(ciInput),
          })
        );
        const [service] = await owner<{ id: string }[]>`
          insert into services (name, owner_account_id, criticality, sensitivity, changed_by)
          values ('Web', ${account!.id}, 'high', 'internal', ${account!.id}) returning id`;
        await owner`
          insert into service_workspaces (service_id, report_id, repository, workspace, added_by)
          values (${service!.id}, ${receipt.id}, 'fixture', 'apps/web', ${account!.id})`;

        const handler = codeScan({
          scratchDir,
          opengrep: { command: path.join(engines, 'opengrep'), rulesDir: '/unused/rules' },
          gitleaks: { command: path.join(engines, 'gitleaks') },
          publicValues: [
            { sha256: valueDigest(publicSecret), what: 'a value of this run', kind: 'public' },
            { sha256: valueDigest(demoSecret), what: 'a value of this run', kind: 'demo_secret' },
          ],
        });
        const logs: LogLine[] = [];
        const call = () => ({ db, actor: { kind: 'system' as const }, now: new Date() });

        const launched = await launchScans(call(), { repo: 'fixture', kind: 'code' });
        expect(launched.jobs.map((job) => job.kind)).toEqual([CODE_SCAN, CODE_SCAN]);
        await drain(db, handler, logs);

        let filed = await findings(db);
        const scannerFiled = filed.filter((f) => f.rule_id !== 'ci:ci-custom');
        expect(summary(scannerFiled)).toEqual([
          'gitleaks:generic-api-key open main,staging',
          'gitleaks:generic-api-key open main,staging',
          'gitleaks:generic-api-key open main,staging',
          'opengrep:panoptes-ts-eval awaiting_promotion main',
          'opengrep:panoptes-ts-eval open main,staging',
          'panoptes:supabase-rls-missing open main,staging',
          'panoptes:vite-secret-name open main,staging',
        ]);
        // CI finding untouched.
        expect(filed.find((f) => f.rule_id === 'ci:ci-custom')?.status).toBe('open');
        // Workspace attribution via longest-prefix match against service_workspaces.
        const viteFinding = filed.find((f) => f.rule_id === 'panoptes:vite-secret-name');
        expect(viteFinding?.location?.workspace).toBe('apps/web');
        const rootFinding = filed.find(
          (f) => f.rule_id === 'gitleaks:generic-api-key' && f.evidence?.path === 'config/app.py'
        );
        expect(rootFinding?.location?.workspace).toBeUndefined();

        // Each branch's graph is built from the same tree, as the runtime role, and stated complete.
        const built = await db<{ branch: string; tables: number; complete: boolean }[]>`
          select n.branch, count(*)::int as tables,
                 bool_and((r.graph_state -> n.branch ->> 'complete')::boolean) as complete
          from graph_nodes n join repos r on r.name = n.repo
          where n.repo = 'fixture' and n.kind = 'table' group by n.branch order by n.branch`;
        expect(built).toEqual([
          { branch: 'main', tables: 1, complete: true },
          { branch: 'staging', tables: 1, complete: true },
        ]);
        const secretFinding = filed.find(
          (f) => f.rule_id === 'gitleaks:generic-api-key' && f.evidence?.path === 'config/app.py'
        );
        expect(secretFinding?.evidence).toMatchObject({
          secret_prefix: secret.slice(0, 4),
          secret_length: secret.length,
          path: 'config/app.py',
          start_line: 2,
        });
        expect(secretFinding?.severity).toBe('medium');
        expect(secretFinding?.description).toContain('Severity medium');
        const testFinding = filed.find(
          (f) => f.rule_id === 'gitleaks:generic-api-key' && f.evidence?.path === 'src/app.test.ts'
        );
        expect(testFinding?.severity).toBe('low');
        expect(testFinding?.description).toContain('Severity low: it is in a test file');
        const demoFinding = filed.find(
          (f) =>
            f.rule_id === 'gitleaks:generic-api-key' && f.evidence?.path === 'deploy/settings.py'
        );
        expect(demoFinding?.severity).toBe('high');
        expect(demoFinding?.description).toContain("Supabase's published demo credential");

        const firstResults = z
          .array(z.object({ result: z.record(z.string(), z.unknown()) }))
          .parse(
            await db`select result from scan_jobs where kind = ${CODE_SCAN} and state = 'done'`
          );
        for (const { result } of firstResults) {
          expect(result).toMatchObject({ secrets_public: 2, opengrep_not_shipped: 1 });
        }
        await owner`update findings set severity = 'high' where id = ${secretFinding?.id ?? ''}`;

        // Engines saw no control file of the repository's, none of node_modules, minimal env.
        const seen = (await readdir(engines)).filter((name) => name.startsWith('opengrep-seen-'));
        expect(seen).toHaveLength(2);
        for (const name of seen) {
          const observed = z
            .object({ files: z.array(z.string()), env: z.array(z.string()) })
            .parse(JSON.parse(await readFile(path.join(engines, name), 'utf8')));
          expect(observed.files).not.toContain('.semgrepignore');
          expect(observed.files).not.toContain('.gitleaks.toml');
          expect(observed.files.some((file) => file.includes('node_modules'))).toBe(false);
          expect(observed.files).toContain('.panoptes-opengrep-ignore');
          expect(observed.env.filter((key) => !key.startsWith('__CF_')).sort()).toEqual([
            'HOME',
            'LANG',
            'LC_ALL',
            'PATH',
            'TMPDIR',
          ]);
        }

        // main moves eval(a) down two lines, drops eval(b) and enables row-level security.
        await commit(
          repoDir,
          {
            'src/a.ts': 'export function run(a: string) {\n\n\n  eval(a);\n}\n',
            'supabase/migrations/20260102000000_rls.sql':
              'alter table public.notes enable row level security;\n',
          },
          'fix main'
        );
        await launchScans(call(), { repo: 'fixture', kind: 'code' });
        await drain(db, handler, logs);

        filed = await findings(db);
        const afterScanner = filed.filter((f) => f.rule_id !== 'ci:ci-custom');
        expect(summary(afterScanner)).toEqual([
          'gitleaks:generic-api-key open main,staging',
          'gitleaks:generic-api-key open main,staging',
          'gitleaks:generic-api-key open main,staging',
          'opengrep:panoptes-ts-eval fixed ',
          'opengrep:panoptes-ts-eval open main,staging',
          'panoptes:supabase-rls-missing open staging',
          'panoptes:vite-secret-name open main,staging',
        ]);
        expect(filed.find((f) => f.rule_id === 'ci:ci-custom')?.status).toBe('open');
        const moved = filed.find(
          (f) => f.status === 'open' && f.rule_id === 'opengrep:panoptes-ts-eval'
        );
        expect(moved?.location?.start_line).toBe(moved?.location?.branch === 'main' ? 4 : 2);
        const comments = await db`select body from finding_comments`;
        expect(comments.map((row) => String(row.body))).toEqual(
          expect.arrayContaining([expect.stringContaining('Closed as fixed by the scanner')])
        );
        const states = z
          .object({ scan_state: z.record(z.string(), z.object({ complete: z.boolean() }).loose()) })
          .parse((await db`select scan_state from repos where name = 'fixture'`)[0]);
        expect(states.scan_state.main?.complete).toBe(true);
        expect(states.scan_state.staging?.complete).toBe(true);

        const ai = z
          .object({ ai_state: z.record(z.string(), z.unknown()) })
          .parse((await db`select ai_state from repos where name = 'fixture'`)[0]);
        expect(ai.ai_state.main).toMatchObject({
          commit: expect.any(String) as unknown,
          projects: [
            {
              root: { untrusted: true, text: 'supabase' },
              functions: [],
              keys: [],
              tools: [],
              switches: [],
              gaps: [],
            },
          ],
        });
        const results = await db`
          select result from scan_jobs where kind = ${CODE_SCAN} and state = 'done' order by finished_at`;
        expect(results).toHaveLength(4);
        const regraded = filed.find((f) => f.id === secretFinding?.id);
        expect(regraded?.severity).toBe('medium');

        // No secret anywhere in any table or log lines.
        const tables = await owner<{ name: string }[]>`
          select table_name as name from information_schema.tables
          where table_schema = 'public' and table_type = 'BASE TABLE'`;
        for (const { name } of tables) {
          for (const value of [secret, testSecret, publicSecret, demoSecret]) {
            const hits = await owner<{ n: number }[]>`
              select count(*)::int as n from ${owner(name)} t where strpos(t::text, ${value}) > 0`;
            expect({ table: name, hits: hits[0]?.n }).toEqual({ table: name, hits: 0 });
          }
        }
        for (const value of [secret, testSecret, publicSecret, demoSecret]) {
          expect(JSON.stringify(logs)).not.toContain(value);
        }
      });
      expect(await readdir(scratchDir)).toEqual([]);
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);

  it('applies workspace suppressions, records hit_count, reopens on revoke, and persists mcp_tools in ai_state', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-scan-sup-'));
    const scratchDir = path.join(base, 'scratch');
    const repoDir = path.join(base, 'repo');
    await mkdir(scratchDir, { mode: 0o700 });
    await mkdir(repoDir, { mode: 0o700 });
    const now = new Date('2026-12-18T12:00:00.000Z');
    try {
      await git(repoDir, 'init', '--quiet', '--initial-branch=main');
      await commit(
        repoDir,
        {
          'packages/mcp/src/registry.ts': [
            'export const TOOLS = [',
            '  {',
            "    name: 'acme_ensure_project',",
            "    description: 'Create or reconcile a project.',",
            '    inputSchema: {',
            "      type: 'object',",
            '      properties: {',
            "        name: { type: 'string' },",
            '      },',
            '    },',
            '  },',
            '];',
          ].join('\n'),
          'packages/cli/src/credential-store.ts': [
            "import { writeFileSync } from 'node:fs';",
            "const CREDENTIALS_FILE = 'credentials.json';",
            'export function storeKey(apiKey: string) {',
            '  writeFileSync(CREDENTIALS_FILE, JSON.stringify({ apiKey }));',
            '}',
          ].join('\n'),
        },
        'seed mcp and cli fixtures'
      );
      await withScannerTestDb(async (db, owner) => {
        await owner`
          insert into repos (name, url, branches, enabled)
          values ('mcp-demo', ${repoDir}, array['main'], true)`;
        const [suppressRule] = await owner<{ id: string }[]>`
          insert into finding_suppressions
            (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at)
          values
            ('Suppress schema noise', 'mcp-demo', 'scanner', 'panoptes:mcp-tool-schema-unbounded',
             'packages/mcp/**', 'suppress_at_scan', 'Reviewed temporary schema',
             ${new Date(now.getTime() + 86_400_000)})
          returning id`;
        const [autoFpRule] = await owner<{ id: string }[]>`
          insert into finding_suppressions
            (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at)
          values
            ('Auto FP unconfirmed write', 'mcp-demo', 'scanner', 'panoptes:mcp-write-tool-unconfirmed',
             'packages/mcp/**', 'auto_false_positive', 'Guarded by external gateway',
             ${new Date(now.getTime() + 86_400_000)})
          returning id`;
        const [lowerRule] = await owner<{ id: string }[]>`
          insert into finding_suppressions
            (name, repo_name, source, rule_pattern, path_glob, action, target_severity, reason, expires_at)
          values
            ('Lower CLI cred store', 'mcp-demo', 'scanner', 'panoptes:cli-plaintext-credential-store',
             'packages/cli/**', 'lower_severity', 'low', 'Keychain migration in progress',
             ${new Date(now.getTime() + 86_400_000)})
          returning id`;

        const handler = codeScan({ scratchDir, now: () => now });
        const queueOne = async () => {
          await owner`
            insert into scan_jobs (kind, payload, run_after)
            values (${CODE_SCAN}, ${owner.json({ repo: 'mcp-demo', branch: 'main' })}, ${now})`;
        };
        await queueOne();
        await drain(db, handler, []);

        const filed = await findings(db);
        expect(filed.map((f) => [f.rule_id, f.status, f.severity]).sort()).toEqual([
          ['panoptes:cli-plaintext-credential-store', 'open', 'low'],
          ['panoptes:mcp-write-tool-unconfirmed', 'false_positive', 'medium'],
        ]);

        // hit_count incremented via panoptes_scanner's column-scoped grant.
        const hits = await owner<{ id: string; hit_count: number; last_hit_at: Date | null }[]>`
          select id, hit_count, last_hit_at from finding_suppressions order by name`;
        for (const id of [suppressRule!.id, autoFpRule!.id, lowerRule!.id]) {
          expect(hits.find((h) => h.id === id)).toMatchObject({ hit_count: 1, last_hit_at: now });
        }

        // repos.ai_state.main.mcp_tools persisted cleanly.
        const ai = z
          .object({ ai_state: z.record(z.string(), z.unknown()) })
          .parse((await db`select ai_state from repos where name = 'mcp-demo'`)[0]);
        expect(ai.ai_state.main).toMatchObject({
          mcp_tools: [
            {
              name: { untrusted: true, text: 'acme_ensure_project' },
              server: { untrusted: true, text: 'packages/mcp' },
              access: 'write',
              path: { untrusted: true, text: 'packages/mcp/src/registry.ts' },
              has_additional_properties_false: false,
              has_confirmation_guard: false,
            },
          ],
        });

        // Revoking auto_false_positive rule reopens the finding on the next scan.
        await owner`update finding_suppressions set revoked_at = ${now} where id = ${autoFpRule!.id}`;
        await queueOne();
        await drain(db, handler, []);
        const afterRevoke = await findings(db);
        expect(
          afterRevoke.find((f) => f.rule_id === 'panoptes:mcp-write-tool-unconfirmed')?.status
        ).toBe('open');

        // Adding suppress_at_scan for an ALREADY-OPEN finding must transition it to
        // false_positive with workspace_rule provenance (NEVER closing it as fixed!),
        // and revoking that suppress_at_scan rule reopens it cleanly.
        const [suppressExistingRule] = await owner<{ id: string }[]>`
          insert into finding_suppressions
            (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at)
          values
            ('Suppress existing open write', 'mcp-demo', 'scanner',
             'panoptes:mcp-write-tool-unconfirmed', 'packages/mcp/**', 'suppress_at_scan',
             'Deferred migration', ${new Date(now.getTime() + 86_400_000)})
          returning id`;
        await queueOne();
        await drain(db, handler, []);
        const [suppressedOpen] = await owner<
          { status: string; evidence: Record<string, unknown> }[]
        >`
          select status, evidence from findings
          where rule_id = 'panoptes:mcp-write-tool-unconfirmed'`;
        expect(suppressedOpen?.status).toBe('false_positive');
        expect(suppressedOpen?.evidence).toMatchObject({
          suppressed_by: 'workspace_rule',
          suppression_rule_id: suppressExistingRule!.id,
          suppression_action: 'suppress_at_scan',
        });

        await owner`
          update finding_suppressions set revoked_at = ${now}
          where id = ${suppressExistingRule!.id}`;
        await queueOne();
        await drain(db, handler, []);
        const [reopenedAfterSuppress] = await owner<{ status: string }[]>`
          select status from findings
          where rule_id = 'panoptes:mcp-write-tool-unconfirmed'`;
        expect(reopenedAfterSuppress?.status).toBe('open');
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);

  it('judges package-lock.json licences by the stored policy and ignore rules, as panoptes_scanner', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-scan-licence-'));
    const scratchDir = path.join(base, 'scratch');
    const repoDir = path.join(base, 'repo');
    await mkdir(scratchDir, { mode: 0o700 });
    await mkdir(repoDir, { mode: 0o700 });
    const now = new Date('2026-12-18T12:00:00.000Z');
    try {
      await git(repoDir, 'init', '--quiet', '--initial-branch=main');
      await commit(
        repoDir,
        {
          'package-lock.json': JSON.stringify(
            {
              name: 'app',
              lockfileVersion: 3,
              packages: {
                '': { name: 'app' },
                'node_modules/gpl-lib': { version: '1.0.0', license: 'GPLv3' },
                'node_modules/busl-lib': { version: '1.0.0', license: 'BUSL-1.1' },
                'node_modules/agpl-lib': { version: '1.0.0', license: 'AGPL-3.0-only' },
              },
            },
            null,
            2
          ),
        },
        'lockfile'
      );
      await withScannerTestDb(async (db, owner) => {
        await owner`
          insert into repos (name, url, branches, enabled, sync_state)
          values ('licence-demo', ${repoDir}, array['main'], true, '{}'::jsonb)`;
        let clock = now;
        const handler = codeScan({ scratchDir, now: () => clock });
        const scan = async (): Promise<string[]> => {
          clock = new Date(clock.getTime() + 60_000);
          await owner`
            insert into scan_jobs (kind, payload, run_after)
            values (${CODE_SCAN}, ${owner.json({ repo: 'licence-demo', branch: 'main' })}, ${clock})`;
          await drain(db, handler, []);
          const rows = await owner<{ package: string }[]>`
            select evidence ->> 'package' as package from findings
            where rule_id = 'panoptes:licence-copyleft' and status = 'open' order by 1`;
          return rows.map((row) => row.package);
        };
        const stateOf = async (name: string) =>
          (
            await owner`
              select status, suppressed_reason, verified_absent_at, closure_evidence,
                     seen_on ? 'main' as on_main
              from findings where evidence ->> 'package' = ${name}`
          )[0];
        expect(await scan()).toEqual(['agpl-lib', 'busl-lib', 'gpl-lib']);

        await owner`
          insert into license_policies (
            scope_kind, scope_target, distribution_context, permissive_action,
            weak_copyleft_action, strong_copyleft_action, network_copyleft_action,
            prohibited_action, unknown_action)
          values ('org', '*', 'saas_internal', 'allow', 'allow', 'allow', 'deny', 'deny', 'warn')`;
        const [rule] = await owner<{ id: string }[]>`
          insert into license_ignore_rules (repo_pattern, package_pattern, rationale, created_at,
                                            expires_at)
          values ('licence-*', 'agpl-lib', 'Runs unmodified', ${now},
                  ${new Date(now.getTime() + 86_400_000)}) returning id`;
        expect(await scan()).toEqual(['busl-lib']);
        // Both packages are still in the lockfile, so neither finding is fixed.
        const waived = { verified_absent_at: null, closure_evidence: null, on_main: true };
        expect(await stateOf('agpl-lib')).toEqual({
          ...waived,
          status: 'accepted_risk',
          suppressed_reason: `License ignore rule ${rule!.id} waives AGPL-3.0-only until 2026-12-19.`,
        });
        expect(await stateOf('gpl-lib')).toEqual({
          ...waived,
          status: 'accepted_risk',
          suppressed_reason:
            'The org license policy allows GPL-3.0-only: strong_copyleft under saas_internal policy.',
        });
        expect(
          await owner`
            select hit_count, last_hit_at, last_evaluated_at, evaluated_on
            from license_ignore_rules`
        ).toEqual([
          { hit_count: 1, last_hit_at: clock, last_evaluated_at: null, evaluated_on: {} },
        ]);

        // A second scan leaves them, the end of the rule reopens one, and a removal fixes both.
        expect(await scan()).toEqual(['busl-lib']);
        expect(await stateOf('agpl-lib')).toMatchObject({ status: 'accepted_risk' });
        await owner`update license_ignore_rules set revoked_at = ${clock}`;
        expect(await scan()).toEqual(['agpl-lib', 'busl-lib']);
        expect(await stateOf('agpl-lib')).toMatchObject({ suppressed_reason: null });
        const notes = await owner<{ body: string }[]>`
          select c.body from finding_comments c join findings f on f.id = c.finding_id
          where f.evidence ->> 'package' = 'agpl-lib' order by c.created_at`;
        expect(notes.map((row) => row.body.split(':')[0])).toEqual([
          `accepted_risk - License ignore rule ${rule!.id} waives AGPL-3.0-only until 2026-12-19.`,
          'Reopened on branch main',
        ]);
        await commit(
          repoDir,
          { 'package-lock.json': '{"lockfileVersion": 3, "packages": {}}' },
          'drop'
        );
        expect(await scan()).toEqual([]);
        for (const name of ['agpl-lib', 'gpl-lib']) {
          expect(await stateOf(name), name).toMatchObject({
            status: 'fixed',
            on_main: false,
            closure_evidence: { branches_verified: ['main'] },
          });
        }
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);

  it('keeps a waived licence finding until no branch holds the package', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-scan-waiver-'));
    const scratchDir = path.join(base, 'scratch');
    const repoDir = path.join(base, 'repo');
    await mkdir(scratchDir, { mode: 0o700 });
    await mkdir(repoDir, { mode: 0o700 });
    let clock = new Date('2026-12-18T12:00:00.000Z');
    const lock = (packages: Record<string, string>) => ({
      'package-lock.json': JSON.stringify({
        name: 'app',
        lockfileVersion: 3,
        packages: Object.fromEntries(
          Object.entries(packages).map(([name, license]) => [
            `node_modules/${name}`,
            { version: '1.0.0', license },
          ])
        ),
      }),
    });
    try {
      await git(repoDir, 'init', '--quiet', '--initial-branch=main');
      await commit(repoDir, lock({ same: 'AGPL-3.0-only', split: 'AGPL-3.0-only' }), 'main');
      await git(repoDir, 'checkout', '--quiet', '-b', 'staging');
      await commit(repoDir, lock({ same: 'AGPL-3.0-only', split: 'SSPL-1.0' }), 'staging');
      await withScannerTestDb(async (db, owner) => {
        await owner`
          insert into repos (name, url, branches, enabled, sync_state)
          values ('waiver-demo', ${repoDir}, array['main', 'staging'], true, '{}'::jsonb)`;
        const handler = codeScan({ scratchDir, now: () => clock });
        const scan = async (branch: string): Promise<Record<string, string>> => {
          clock = new Date(clock.getTime() + 60_000);
          await owner`
            insert into scan_jobs (kind, payload, run_after)
            values (${CODE_SCAN}, ${owner.json({ repo: 'waiver-demo', branch })}, ${clock})`;
          await drain(db, handler, []);
          const rows = await owner<{ package: string; status: string }[]>`
            select evidence ->> 'package' as package, status from findings
            where rule_id = 'panoptes:licence-copyleft'`;
          return Object.fromEntries(rows.map((row) => [row.package, row.status]));
        };
        await scan('main');
        expect(await scan('staging')).toEqual({ same: 'open', split: 'open' });
        await owner`
          insert into license_ignore_rules (license_pattern, rationale, created_at, expires_at)
          values ('AGPL-3.0-only', 'Runs unmodified', ${clock},
                  ${new Date(clock.getTime() + 86_400_000)})`;
        // The rule covers what staging last reported of one package and not of the other.
        expect(await scan('main')).toEqual({ same: 'accepted_risk', split: 'open' });
        expect(await scan('staging')).toEqual({ same: 'accepted_risk', split: 'open' });

        await commit(repoDir, lock({}), 'drop on staging');
        expect(await scan('staging')).toEqual({
          same: 'accepted_risk',
          split: 'awaiting_promotion',
        });
        expect(await scan('main')).toEqual({ same: 'accepted_risk', split: 'accepted_risk' });
        await git(repoDir, 'checkout', '--quiet', 'main');
        await commit(repoDir, lock({}), 'drop on main');
        expect(await scan('main')).toEqual({ same: 'fixed', split: 'fixed' });
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);
});

/**
 * A repository (`main` and any other branch named) that both stand-in engines scan, with a clock that moves on between
 * scans. `scan` commits the files on the branch it is given, scans it and returns every finding as
 * `rule status path:line`.
 */
async function withWatchedRepo(
  branches: string[],
  test: (repo: {
    db: Sql;
    scan: (files: Record<string, string | null>, branch?: string) => Promise<string[]>;
  }) => Promise<void>
): Promise<void> {
  const base = await mkdtemp(path.join(tmpdir(), 'panoptes-scan-unread-'));
  const repoDir = path.join(base, 'repo');
  const scratchDir = path.join(base, 'scratch');
  const engines = path.join(base, 'engines');
  try {
    for (const dir of [repoDir, scratchDir, engines]) await mkdir(dir, { mode: 0o700 });
    await writeFile(path.join(engines, 'opengrep'), OPENGREP_STAND_IN, { mode: 0o755 });
    await writeFile(path.join(engines, 'gitleaks'), GITLEAKS_STAND_IN, { mode: 0o755 });
    await git(repoDir, 'init', '--quiet', '--initial-branch=main');
    await commit(repoDir, { 'src/ok.ts': 'export {};\n' }, 'start');
    for (const branch of branches.filter((name) => name !== 'main')) {
      await git(repoDir, 'branch', branch);
    }
    await withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (name, url, branches, enabled)
        values ('northwind-ledger', ${repoDir}, ${branches}, true)`;
      let clock = new Date('2026-12-18T12:00:00.000Z');
      const handler = codeScan({
        scratchDir,
        now: () => clock,
        opengrep: { command: path.join(engines, 'opengrep'), rulesDir: '/unused/rules' },
        gitleaks: { command: path.join(engines, 'gitleaks') },
      });
      const scan = async (files: Record<string, string | null>, branch = 'main') => {
        clock = new Date(clock.getTime() + 60_000);
        await git(repoDir, 'switch', '--quiet', branch);
        await commit(repoDir, files, 'next');
        await db`
          insert into scan_jobs (kind, payload, run_after)
          values (${CODE_SCAN}, ${db.json({ repo: 'northwind-ledger', branch })}, ${clock})`;
        await drain(db, handler, []);
        const failed = await db`select id from scan_jobs where state <> 'done'`;
        expect(failed).toEqual([]);
        return (await findings(db))
          .map(
            (f) =>
              `${f.rule_id} ${f.status} ${String(f.location?.path)}:${String(f.location?.start_line)}`
          )
          .sort();
      };
      await test({ db, scan });
    });
  } finally {
    await rm(base, { recursive: true, force: true });
  }
}

describe('code.scan, files it does not read', () => {
  const source = 'export function run(a: string) {\n  eval(a);\n}\n';
  const settings = `DEBUG = False\nclient_secret = "${randomBytes(24).toString('base64url')}"\n`;
  const padding = `DATA = "${'a'.repeat(2_200_000)}"\n`;

  it('reads shipped source that carries a rule-test comment, on its first commit and later', async () => {
    await withWatchedRepo(['main'], async ({ scan }) => {
      const open = [
        'gitleaks:generic-api-key open config/app.py:2',
        'opengrep:panoptes-ts-eval open src/a.ts:2',
      ];
      expect(
        await scan({
          'src/a.ts': `${source}// ruleid: x\n`,
          'config/app.py': `${settings}# ruleid: x\n`,
        })
      ).toEqual(open);
      expect(await scan({ 'src/a.ts': source, 'config/app.py': settings })).toEqual(open);
      expect(
        await scan({
          'src/a.ts': `${source}// ruleid: x\n`,
          'config/app.py': `${settings}# ruleid: x\n`,
        })
      ).toEqual(open);
    });
  }, 120_000);

  it('holds the findings of a file past the size limit until the file is read or gone', async () => {
    await withWatchedRepo(['main'], async ({ scan }) => {
      const files = { 'config/app.py': settings, 'config/jobs.py': settings };
      const open = [
        'gitleaks:generic-api-key open config/app.py:2',
        'gitleaks:generic-api-key open config/jobs.py:2',
      ];
      expect(await scan(files)).toEqual(open);
      expect(
        await scan({
          'config/app.py': `${settings}${padding}`,
          'config/jobs.py': `${settings}${padding}`,
        })
      ).toEqual(open);
      expect(await scan({ 'config/app.py': 'DEBUG = False\n', 'config/jobs.py': null })).toEqual([
        'gitleaks:generic-api-key fixed config/app.py:2',
        'gitleaks:generic-api-key fixed config/jobs.py:2',
      ]);
    });
  }, 120_000);

  it('holds the findings of a file left out as a rulepack', async () => {
    await withWatchedRepo(['main'], async ({ scan }) => {
      const config = settings.replace('DEBUG = False', '# production');
      const open = ['gitleaks:generic-api-key open config/prod.yaml:2'];
      expect(await scan({ 'config/prod.yaml': config })).toEqual(open);
      const rulepack = 'rules:\n  - id: x\n    languages: [generic]\n    pattern: x\n';
      expect(await scan({ 'config/prod.yaml': `${config}${rulepack}` })).toEqual(open);
    });
  }, 120_000);

  it('closes a finding of a branch no longer watched only once the file is read', async () => {
    await withWatchedRepo(['main', 'staging'], async ({ db, scan }) => {
      const open = ['gitleaks:generic-api-key open config/app.py:2'];
      expect(await scan({ 'config/app.py': settings }, 'staging')).toEqual(open);
      await db`update repos set branches = array['main'] where name = 'northwind-ledger'`;
      expect(await scan({ 'config/app.py': `${settings}${padding}` })).toEqual(open);
      expect(await scan({ 'config/app.py': 'DEBUG = False\n' })).toEqual([
        'gitleaks:generic-api-key fixed config/app.py:2',
      ]);
    });
  }, 120_000);

  it('holds engine findings in a file the engines pass over, and still runs the checks on it', async () => {
    await withWatchedRepo(['main'], async ({ scan }) => {
      const filler = `# ${'a'.repeat(98)}\n`.repeat(20_300);
      const compose = (socket: string) =>
        `services:\n  proxy:\n    image: proxy:1.0.0\n    volumes:\n${socket}      - data:/data\n`;
      const socket = '      - /var/run/docker.sock:/var/run/docker.sock\n';
      const held = [
        'gitleaks:generic-api-key open config/app.py:2',
        'opengrep:panoptes-ts-eval open src/a.ts:2',
      ];
      expect(await scan({ 'config/app.py': settings, 'src/a.ts': source })).toEqual(held);
      expect(
        await scan({
          'config/app.py': `${settings}${filler}`,
          'src/a.ts': `${source}${filler.replaceAll('#', '//')}`,
          'compose.yaml': `${compose(socket)}${filler}`,
        })
      ).toEqual([...held, 'panoptes:compose-docker-socket open compose.yaml:5']);
      expect(await scan({ 'compose.yaml': `${compose('')}${filler}` })).toEqual([
        ...held,
        'panoptes:compose-docker-socket fixed compose.yaml:5',
      ]);
    });
  }, 120_000);

  it('neither promotes nor closes a finding while another watched branch left its file out', async () => {
    const clean = { 'config/app.py': 'DEBUG = False\n' };
    const large = { 'config/app.py': `${settings}${padding}` };
    const open = ['gitleaks:generic-api-key open config/app.py:2'];
    await withWatchedRepo(['main', 'staging'], async ({ db, scan }) => {
      expect(await scan({ 'config/app.py': settings })).toEqual(open);
      expect(await scan(large, 'staging')).toEqual(open);
      expect(await scan(clean)).toEqual(open);
      expect(await scan(clean, 'staging')).toEqual([
        'gitleaks:generic-api-key fixed config/app.py:2',
      ]);
      const [closed] = await db<{ branches: string[] }[]>`
        select closure_evidence -> 'branches_verified' as branches from findings`;
      expect(closed?.branches).toEqual(['main', 'staging']);
    });
    // The same with staging scanned first.
    await withWatchedRepo(['main', 'staging'], async ({ scan }) => {
      expect(await scan(large, 'staging')).toEqual([]);
      expect(await scan({ 'config/app.py': settings })).toEqual(open);
      expect(await scan(clean)).toEqual(open);
    });
  }, 120_000);

  it('keeps a branch on a finding while that branch leaves its file out', async () => {
    await withWatchedRepo(['main', 'staging'], async ({ db, scan }) => {
      const open = ['gitleaks:generic-api-key open config/app.py:2'];
      expect(await scan({ 'config/app.py': settings })).toEqual(open);
      expect(await scan({ 'config/app.py': settings }, 'staging')).toEqual(open);
      expect(await scan({ 'config/app.py': `${settings}${padding}` }, 'staging')).toEqual(open);
      const [row] = await findings(db);
      expect(Object.keys(row!.seen_on).sort()).toEqual(['main', 'staging']);
    });
  }, 120_000);

  it('does not count another branch as clean without its list of unread files', async () => {
    const clean = { 'config/app.py': 'DEBUG = False\n' };
    const open = ['gitleaks:generic-api-key open config/app.py:2'];
    const awaiting = ['gitleaks:generic-api-key awaiting_promotion config/app.py:2'];
    const fixed = ['gitleaks:generic-api-key fixed config/app.py:2'];
    // An entry written before the scanner kept the list.
    await withWatchedRepo(['main', 'staging'], async ({ db, scan }) => {
      expect(await scan({ 'config/app.py': settings })).toEqual(open);
      expect(await scan({ 'src/b.ts': 'export {};\n' }, 'staging')).toEqual(awaiting);
      await db`
        update repos set scan_state = scan_state #- '{staging,unread_files}'
        where name = 'northwind-ledger'`;
      expect(await scan(clean)).toEqual(awaiting);
      expect(await scan({ 'src/b.ts': 'export const b = 1;\n' }, 'staging')).toEqual(fixed);
    });
    // More files left out than the list holds.
    await withWatchedRepo(['main', 'staging'], async ({ scan }) => {
      const rulepack = 'rules:\n  - id: x\n    languages: [generic]\n    pattern: x\n';
      const packs = Array.from({ length: 501 }, (_, index) => `packs/${String(index)}.yaml`);
      expect(await scan({ 'config/app.py': settings })).toEqual(open);
      expect(
        await scan(Object.fromEntries(packs.map((name) => [name, rulepack])), 'staging')
      ).toEqual(awaiting);
      expect(await scan(clean)).toEqual(awaiting);
      expect(await scan({ [packs[0]!]: null }, 'staging')).toEqual(fixed);
    });
  }, 120_000);
});

describe('code.scan, lines that move', () => {
  it('keeps a piped download and a socket mount, and the decision made on them', async () => {
    await withWatchedRepo(['main'], async ({ db, scan }) => {
      const docker =
        'FROM node:24.1.0-alpine\nRUN curl -fsSL https://example.com/i.sh | sh\nUSER node\n';
      const compose =
        'services:\n  proxy:\n    image: proxy:1.0.0\n    volumes:\n' +
        '      - /var/run/docker.sock:/var/run/docker.sock\n';
      expect(await scan({ Dockerfile: docker, 'compose.yaml': compose })).toEqual([
        'panoptes:compose-docker-socket open compose.yaml:5',
        'panoptes:docker-download-piped open Dockerfile:2',
      ]);
      const [piped] = await db<{ id: string }[]>`
        select id from findings where rule_id = 'panoptes:docker-download-piped'`;
      await db.begin((tx) =>
        setStatus(
          tx,
          [piped!.id],
          'false_positive',
          'Pinned by the mirror.',
          { kind: 'system' },
          new Date('2026-12-18T12:01:30.000Z')
        )
      );
      expect(
        await scan({ Dockerfile: `# a note\n${docker}`, 'compose.yaml': `# a note\n${compose}` })
      ).toEqual([
        'panoptes:compose-docker-socket open compose.yaml:6',
        'panoptes:docker-download-piped false_positive Dockerfile:3',
      ]);
    });
  }, 120_000);
});
