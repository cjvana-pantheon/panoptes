// The history.scan job end to end, against a real database as the runtime role, over a local
// fixture repository with main and staging. gitleaks is a stand-in that does what `gitleaks git
// --log-opts=...` does: reads `git log -p` over the range it is given from the fetched repository
// and reports each added `client_secret = "..."` line with its commit, date and file.

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { HISTORY_SCAN, launchScans } from '@panoptes/capabilities';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type LogLine, runLoop } from '../loop.js';
import { historyScan } from './history.js';

const run = promisify(execFile);

const GITLEAKS_STAND_IN = `#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
if (args[0] !== 'git') process.exit(2);
const repo = args[1];
const opts = (args.find((a) => a.startsWith('--log-opts=')) ?? '').slice('--log-opts='.length);
const report = args[args.indexOf('--report-path') + 1];
const out = execFileSync('git', ['-C', repo, 'log', '-p', '-U0', '--format=COMMIT %H %cI', ...opts.split(' ').filter(Boolean)], { encoding: 'utf8' });
const leaks = [];
let commit = '', date = '', file = '', line = 0;
for (const text of out.split('\\n')) {
  const head = /^COMMIT ([0-9a-f]{40}) (\\S+)$/.exec(text);
  if (head) { commit = head[1]; date = head[2]; continue; }
  if (text.startsWith('+++ b/')) { file = text.slice(6); continue; }
  const hunk = /^@@ -\\S+ \\+(\\d+)/.exec(text);
  if (hunk) { line = Number(hunk[1]); continue; }
  if (text.startsWith('+') && !text.startsWith('+++')) {
    const match = /client_secret = "([^"]+)"/.exec(text);
    if (match) {
      leaks.push({ RuleID: 'generic-api-key', Description: 'Detected a Generic API Key.',
        StartLine: line, EndLine: line, StartColumn: 1, EndColumn: text.length, Match: text,
        Secret: match[1], File: file, SymlinkFile: '', Commit: commit, Entropy: 4.5,
        Author: 'fixture', Email: 'fixture@example.com', Date: date, Message: 'm', Tags: [],
        Fingerprint: commit + ':' + file + ':generic-api-key:' + line });
    }
    line += 1;
  }
}
writeFileSync(report, JSON.stringify(leaks));
writeFileSync(path.join(path.dirname(process.argv[1]), 'seen-' + Date.now() + '-' + Math.random() + '.json'), JSON.stringify({ opts }));
`;

const GIT_ENV = {
  PATH: process.env.PATH,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_TERMINAL_PROMPT: '0',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.com',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.com',
};

async function git(dir: string, ...args: string[]): Promise<string> {
  return (await run('git', ['-C', dir, ...args], { env: GIT_ENV })).stdout.trim();
}

async function commit(
  dir: string,
  files: Record<string, string | null>,
  message: string
): Promise<string> {
  for (const [name, text] of Object.entries(files)) {
    const full = path.join(dir, name);
    if (text === null) await rm(full, { force: true });
    else {
      await mkdir(path.dirname(full), { recursive: true });
      await writeFile(full, text);
    }
  }
  await git(dir, 'add', '--all');
  await git(dir, 'commit', '--quiet', '--no-gpg-sign', '-m', message);
  return git(dir, 'rev-parse', 'HEAD');
}

const rowSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  status: z.string(),
  severity: z.string(),
  title: z.string(),
  description: z.string().nullable(),
  seen_on: z.record(z.string(), z.string()),
  evidence: z.record(z.string(), z.unknown()).nullable(),
});

async function findings(db: Sql) {
  return (
    await db`
      select id, rule_id, status, severity, title, description, seen_on, evidence from findings
      order by evidence ->> 'path'`
  ).map((row) => rowSchema.parse(row));
}

async function drain(db: Sql, handler: ReturnType<typeof historyScan>): Promise<void> {
  const controller = new AbortController();
  const logs: LogLine[] = [];
  const loop = runLoop({
    db,
    worker: 'test-worker',
    pollMs: 20,
    signal: controller.signal,
    handlers: new Map([[HISTORY_SCAN, handler]]),
    log: (line) => logs.push(line),
  });
  const deadline = Date.now() + 60_000;
  for (;;) {
    const live = await db`
      select count(*)::int as n from scan_jobs
      where kind = ${HISTORY_SCAN} and state in ('queued', 'claimed')`;
    if (z.object({ n: z.number() }).parse(live[0]).n === 0) break;
    if (Date.now() > deadline) throw new Error('the scan did not finish in 60 s');
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  controller.abort('SIGTERM');
  await loop;
  const failed =
    await db`select error from scan_jobs where kind = ${HISTORY_SCAN} and state = 'failed'`;
  expect(failed).toEqual([]);
}

async function lastResult(db: Sql): Promise<Record<string, unknown>> {
  return z.object({ result: z.record(z.string(), z.unknown()) }).parse(
    (
      await db`
          select result from scan_jobs where kind = ${HISTORY_SCAN} and state = 'done'
          order by finished_at desc limit 1`
    )[0]
  ).result;
}

describe('history.scan, end to end', () => {
  it('tells history from tree, reads only new commits in chunks, and stores no secret', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-history-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    const engines = path.join(base, 'engines');
    const secret = (): string => randomBytes(20).toString('hex');
    const [gone, kept, staged, later, rewritten, replaced] = [
      secret(),
      secret(),
      secret(),
      secret(),
      secret(),
      secret(),
    ];
    try {
      await mkdir(scratchDir);
      await mkdir(engines);
      await writeFile(path.join(engines, 'gitleaks'), GITLEAKS_STAND_IN);
      await chmod(path.join(engines, 'gitleaks'), 0o755);
      await run('git', ['init', '--quiet', '--initial-branch=main', repoDir], { env: GIT_ENV });
      await commit(
        repoDir,
        {
          'config/app.py': `client_secret = "${gone}"\n`,
          'config/live.py': `DEBUG = False\nclient_secret = "${kept}"\n`,
          'config/rotated.py': `client_secret = "${replaced}"\n`,
        },
        'add the config'
      );
      const mainHead = await commit(
        repoDir,
        { 'config/app.py': null, 'config/rotated.py': 'client_secret = os.environ["KEY"]\n' },
        'remove app.py, read the key from the environment'
      );
      await git(repoDir, 'switch', '--quiet', '-c', 'staging');
      const stagingHead = await commit(
        repoDir,
        { 'config/stage.py': `client_secret = "${staged}"\n` },
        'staging only'
      );
      await git(repoDir, 'switch', '--quiet', 'main');

      await withRuntimeTestDb(async (db, owner) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('fixture', ${repoDir}, array['main', 'staging'], true)`;
        const handler = historyScan({
          scratchDir,
          gitleaks: { command: path.join(engines, 'gitleaks') },
          chunkCommits: 1,
        });
        const call = () => ({ db, actor: { kind: 'system' as const }, now: new Date() });
        const launched = await launchScans(call(), { repo: 'fixture', kind: 'history' });
        expect(launched.jobs.map((job) => job.kind)).toEqual([HISTORY_SCAN]);
        await drain(db, handler);

        let rows = await findings(db);
        expect(rows.map((row) => [row.rule_id, row.evidence?.path, row.evidence?.in_tree])).toEqual(
          [
            ['history:generic-api-key', 'config/app.py', false],
            ['history:generic-api-key', 'config/live.py', true],
            ['history:generic-api-key', 'config/rotated.py', false],
            ['history:generic-api-key', 'config/stage.py', true],
          ]
        );
        const goneRow = rows[0];
        expect(goneRow?.description).toContain('rotate it; removing the file does not help');
        expect(goneRow?.evidence).toMatchObject({
          secret_prefix: gone.slice(0, 4),
          secret_length: gone.length,
          branch: 'main',
        });
        expect(goneRow?.evidence?.commit).toMatch(/^[0-9a-f]{40}$/);
        expect(goneRow?.evidence?.commit_date).toMatch(/^\d{4}-\d\d-\d\dT/);
        expect(Object.keys(goneRow?.seen_on ?? {})).toEqual(['main']);
        expect(rows[1]?.description).not.toContain('removing the file does not help');
        expect(Object.keys(rows[3]?.seen_on ?? {})).toEqual(['staging']);
        expect(await lastResult(db)).toMatchObject({
          branches: 2,
          commits_scanned: 3,
          chunks: 3,
          secrets_found: 4,
          in_tree: 2,
          history_only: 2,
          findings_created: 4,
          full_rescans: 0,
          complete: 1,
        });
        const state = z
          .object({ history_state: z.record(z.string(), z.object({ commit: z.string() }).loose()) })
          .parse((await db`select history_state from repos where name = 'fixture'`)[0]);
        expect(state.history_state.main?.commit).toBe(mainHead);
        expect(state.history_state.staging?.commit).toBe(stagingHead);

        // A new commit on main: next run reads it alone, excluding both cursors.
        for (const name of await readdir(engines)) {
          if (name.startsWith('seen-')) await rm(path.join(engines, name));
        }
        await commit(repoDir, { 'config/new.py': `client_secret = "${later}"\n` }, 'new');
        await launchScans(call(), { repo: 'fixture', kind: 'history' });
        await drain(db, handler);
        const seen = await Promise.all(
          (await readdir(engines))
            .filter((name) => name.startsWith('seen-'))
            .map(async (name) =>
              z
                .object({ opts: z.string() })
                .parse(JSON.parse(await readFile(path.join(engines, name), 'utf8')))
            )
        );
        expect(seen).toHaveLength(1);
        expect(seen[0]?.opts).toContain(`^${mainHead}`);
        expect(seen[0]?.opts).toContain(`^${stagingHead}`);
        expect(await lastResult(db)).toMatchObject({
          commits_scanned: 1,
          findings_created: 1,
          full_rescans: 0,
        });
        rows = await findings(db);
        expect(rows.map((row) => row.status)).toEqual(['open', 'open', 'open', 'open', 'open']);

        // staging rewritten: full rescan of staging.
        await git(repoDir, 'switch', '--quiet', 'staging');
        await git(repoDir, 'reset', '--quiet', '--hard', 'main');
        await commit(repoDir, { 'config/re.py': `client_secret = "${rewritten}"\n` }, 'rewritten');
        await git(repoDir, 'switch', '--quiet', 'main');
        await launchScans(call(), { repo: 'fixture', kind: 'history' });
        await drain(db, handler);
        expect(await lastResult(db)).toMatchObject({ full_rescans: 1, findings_created: 1 });

        // No secret anywhere in the database.
        const tables = await owner<{ name: string }[]>`
          select table_name as name from information_schema.tables
          where table_schema = 'public' and table_type = 'BASE TABLE'`;
        for (const { name } of tables) {
          for (const value of [gone, kept, staged, later, rewritten, replaced]) {
            const hits = await owner<{ n: number }[]>`
              select count(*)::int as n from ${owner(name)} t where strpos(t::text, ${value}) > 0`;
            expect({ table: name, hits: hits[0]?.n }).toEqual({ table: name, hits: 0 });
          }
        }
      });
      expect(await readdir(scratchDir)).toEqual([]);
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);

  it('skips persisting suppression hits when hitting maxFindings cap and preserves human false_positive provenance', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-history-sup-'));
    try {
      const repoDir = path.join(base, 'repo');
      const scratchDir = path.join(base, 'scratch');
      const engines = path.join(base, 'engines');
      await mkdir(repoDir, { recursive: true });
      await mkdir(scratchDir, { recursive: true });
      await mkdir(engines, { recursive: true });
      const gitleaksBin = path.join(engines, 'gitleaks');
      await writeFile(gitleaksBin, GITLEAKS_STAND_IN);
      await chmod(gitleaksBin, 0o755);

      await git(repoDir, 'init', '-q', '-b', 'main');
      const s1 = 'sk_hist_' + randomBytes(16).toString('hex');
      const s2 = 'sk_hist_' + randomBytes(16).toString('hex');
      await commit(
        repoDir,
        {
          'config/a.py': `client_secret = "${s1}"\n`,
          'config/b.py': `client_secret = "${s2}"\n`,
        },
        'two secrets'
      );

      await withRuntimeTestDb(async (db, owner) => {
        const now = new Date('2026-12-19T08:00:00Z');
        await db`
          insert into repos (name, url, branches, enabled)
          values ('hist-sup', ${repoDir}, array['main'], true)`;
        const [rule] = await owner<{ id: string }[]>`
          insert into finding_suppressions
            (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at)
          values
            ('Auto FP history', 'hist-sup', 'scanner', 'history:generic-api-key', 'config/**',
             'auto_false_positive', 'Rotated test secrets', ${new Date(now.getTime() + 86_400_000)})
          returning id`;

        const call = () => ({ db, actor: { kind: 'system' as const }, now });
        // Run 1 with maxFindings = 1 hits cap mid-chunk -> history_state does not advance and
        // suppression hit_count MUST remain 0 so retry does not double-count.
        const cappedHandler = historyScan({
          scratchDir,
          gitleaks: { command: gitleaksBin },
          maxFindings: 1,
          now: () => now,
        });
        await launchScans(call(), { repo: 'hist-sup', kind: 'history' });
        await drain(db, cappedHandler);
        const [afterCap] = await owner<{ hit_count: number }[]>`
          select hit_count from finding_suppressions where id = ${rule!.id}`;
        expect(afterCap?.hit_count).toBe(0);

        // Mark the already-filed finding as a HUMAN false_positive before retrying the chunk.
        const [existing] = await owner<{ id: string }[]>`
          select id from findings where rule_id = 'history:generic-api-key' limit 1`;
        await owner`
          update findings
          set status = 'false_positive',
              evidence = evidence - 'suppressed_by' - 'suppression_rule_id'
          where id = ${existing!.id}`;
        await owner`
          insert into finding_comments (finding_id, author_kind, body, created_at)
          values (${existing!.id}, 'account', 'false_positive - human verified', ${now})`;

        // Run 2 with full cap completes chunk -> hit_count increments once per matched secret (2),
        // and the human false_positive finding keeps NO suppressed_by='workspace_rule' tag.
        const fullHandler = historyScan({
          scratchDir,
          gitleaks: { command: gitleaksBin },
          maxFindings: 100,
          now: () => now,
        });
        await launchScans(call(), { repo: 'hist-sup', kind: 'history' });
        await drain(db, fullHandler);
        const [afterFull] = await owner<{ hit_count: number }[]>`
          select hit_count from finding_suppressions where id = ${rule!.id}`;
        expect(afterFull?.hit_count).toBe(2);

        const [humanFp] = await owner<{ status: string; evidence: Record<string, unknown> }[]>`
          select status, evidence from findings where id = ${existing!.id}`;
        expect(humanFp?.status).toBe('false_positive');
        expect(humanFp?.evidence.suppressed_by).toBeUndefined();
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 120_000);
});
