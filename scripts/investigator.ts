// Run from a trusted checkout on the operator's workstation. Only this process holds the
// service credential. The CLI uses its own sign-in and an empty working directory.
import { canStart, launchPairedCodex, localQuota } from './codex-client.js';
import { devicePath, limitsSchema, pairComputer, type PairingOrigins } from './pair-computer.js';
import { constants } from 'node:fs';
import { mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { isCommand } from './entrypoint.mjs';
import {
  assignmentSchema,
  briefSchema,
  casePrompt as promptFor,
  casePrivacyFlags,
  caseToolRestrictions,
  CaseTranscript,
  DraftReplyError,
  type CaseEvidence,
} from '@panoptes/core';
import { z } from 'zod';

export { promptFor };
const sample: CaseEvidence = {
  severity: 'medium',
  alerts: 1,
  events: 4,
  truncated: false,
  signals: [
    { minute: 0, action: 'sign_in_failed', actor: 'user', outcome: 'failure', count: 3 },
    { minute: 1, action: 'sign_in', actor: 'user', outcome: 'success', count: 1 },
  ],
};

export function serviceOrigin(value: string): string {
  const url = new URL(value);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/' ||
    !(
      url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))
    )
  )
    throw new Error('invalid service origin');
  return url.origin;
}

type Failure = 'unavailable' | 'invalid' | 'timeout' | 'interrupted';
class RunnerError extends Error {
  constructor(readonly category: Failure) {
    super(category);
  }
}
function runCli(cwd: string, args: string[], stdin: string, signal: AbortSignal, ms: number) {
  return new Promise<{ out: string; err: string }>((resolve, reject) => {
    if (signal.aborted) return reject(new RunnerError('interrupted'));
    const { child: p, terminate } = launchPairedCodex(cwd, args);
    let out = '',
      err = '',
      failure: Failure | null = null;
    const stop = (reason: Failure) => {
      failure ??= reason;
      terminate();
    };
    const cancel = () => stop('interrupted');
    const timer = setTimeout(() => stop('timeout'), ms);
    signal.addEventListener('abort', cancel, { once: true });
    if (signal.aborted) cancel();
    p.stdout.on('error', () => stop('unavailable'));
    p.stderr.on('error', () => stop('unavailable'));
    p.stdout.setEncoding('utf8');
    p.stderr.setEncoding('utf8');
    p.stdout.on('data', (s: string) => {
      if (out.length + s.length > 512000) stop('invalid');
      else out += s;
    });
    p.stderr.on('data', (s: string) => {
      if (err.length < 4096) err += s.slice(0, 4096);
    });
    p.stdin.on('error', () => {});
    p.on('error', () => {
      failure ??= 'unavailable';
    });
    p.once('close', (code) => {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      if (failure || code !== 0) reject(new RunnerError(failure ?? 'unavailable'));
      else resolve({ out, err });
    });
    p.stdin.end(stdin);
  });
}

export function readTranscript(raw: string, signalCount = 50) {
  if (raw.length > 512000) throw new RunnerError('invalid');
  const reader = new CaseTranscript(signalCount);
  try {
    for (const line of raw.split('\n').filter(Boolean)) reader.push(JSON.parse(line));
    return reader.finish();
  } catch (error) {
    throw new RunnerError(
      error instanceof DraftReplyError && error.reason === 'remote' ? 'unavailable' : 'invalid'
    );
  }
}

async function checkAuth(dir: string, signal: AbortSignal) {
  const { out, err } = await runCli(dir, ['login', 'status'], '', signal, 15000);
  if (![...out.split('\n'), ...err.split('\n')].some((s) => s.trim() === 'Logged in using ChatGPT'))
    throw new RunnerError('unavailable');
}
async function generate(dir: string, input: CaseEvidence, signal: AbortSignal) {
  const schema = path.join(dir, 'brief.json');
  const shape = z.toJSONSchema(briefSchema, { target: 'draft-7' });
  await writeFile(schema, JSON.stringify(shape), { mode: 0o600 });
  const { out } = await runCli(
    dir,
    [
      'exec',
      '--ignore-user-config',
      '--ephemeral',
      '--skip-git-repo-check',
      '--sandbox',
      'read-only',
      '--color',
      'never',
      '--json',
      '-c',
      'forced_login_method="chatgpt"',
      '-c',
      'approval_policy="never"',
      '-c',
      'web_search="disabled"',
      '-c',
      'project_doc_max_bytes=0',
      ...casePrivacyFlags,
      ...caseToolRestrictions,
      '--output-schema',
      schema,
      '-',
    ],
    promptFor(input),
    signal,
    150000
  );
  return readTranscript(out, input.signals.length);
}

async function readToken(file: string) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const meta = await handle.stat();
    if (
      !meta.isFile() ||
      meta.nlink !== 1 ||
      meta.size > 128 ||
      (meta.mode & 0o077) !== 0 ||
      (process.getuid && meta.uid !== process.getuid())
    )
      throw new Error('unsafe token file');
    const token = (await handle.readFile('utf8')).trim();
    if (!/^panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/.test(token))
      throw new Error('invalid token file');
    return token;
  } finally {
    await handle.close();
  }
}

export function investigatorOrigins(env: Readonly<NodeJS.ProcessEnv>): PairingOrigins {
  const api = env.PANOPTES_INVESTIGATOR_ORIGIN;
  const browser = env.PANOPTES_INVESTIGATOR_BROWSER_ORIGIN;
  if (browser === undefined) {
    const origin = serviceOrigin(api ?? 'http://127.0.0.1:58080');
    return { api: origin, browser: origin };
  }

  // A split connection needs an explicit forward. Never infer the API from
  // the browser destination or silently fall back to a different local desk.
  const url = URL.parse(browser);
  if (
    !api ||
    !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(api) ||
    URL.parse(api)?.origin !== api ||
    !url ||
    url.protocol !== 'https:' ||
    url.origin !== browser ||
    url.port === '0'
  )
    throw new Error('Invalid pairing origins');
  return { api, browser };
}
async function login(dir: string, signal: AbortSignal) {
  try {
    await checkAuth(dir, signal);
    return;
  } catch {
    if (signal.aborted) throw new RunnerError('interrupted');
  }
  console.log('Complete Sign in with ChatGPT in your browser.');
  await runCli(dir, ['login', '-c', 'forced_login_method="chatgpt"'], '', signal, 300000);
  await checkAuth(dir, signal);
}

async function one(dir: string, mode: string, signal: AbortSignal, target?: PairingOrigins) {
  if (mode === '--check' || mode === '--smoke') {
    await checkAuth(dir, signal);
    if (mode === '--check') {
      const remaining = await localQuota(dir, signal);
      console.log(
        'Codex ChatGPT login verified. No draft requested.',
        remaining === null ? 'Plan limits unavailable.' : 'Plan limit check succeeded.'
      );
      return;
    }
    const r = await generate(dir, sample, signal);
    console.log('Codex ChatGPT synthetic brief validated.', {
      input: r.input_tokens,
      output: r.output_tokens,
      citations: r.brief.evidence.length,
    });
    return;
  }
  if (!target) throw new Error('Missing investigator origin');
  const origin = target.api;
  const token = await readToken(devicePath(target)).catch((error: unknown) => {
    if (
      target.api !== target.browser &&
      error instanceof Error &&
      'code' in error &&
      error.code === 'ENOENT'
    )
      throw new MissingPairing();
    throw error;
  });
  async function post(name: 'take' | 'finish' | 'sync', body: object) {
    const response = await fetch(origin + '/api/v1/capabilities/investigator.' + name, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (response.status === 401 || response.status === 403) throw new Disconnected();
    if (!response.ok) throw new Error('call refused');
    return z.object({ result: z.unknown() }).parse(await response.json()).result;
  }
  try {
    await checkAuth(dir, signal);
  } catch (e) {
    await post('sync', { state: 'unavailable' });
    throw e;
  }
  const limits = limitsSchema.parse(await post('sync', { state: 'online' }));
  if (!limits.available) {
    if (mode === '--once') console.log('Drafts paused or personal limit reached.');
    return;
  }
  let remaining;
  try {
    remaining = await localQuota(dir, signal);
  } catch (e) {
    await post('sync', { state: 'unavailable' });
    throw e;
  }
  if (!canStart(limits.reserve_percent, remaining)) {
    await post('sync', { state: remaining === null ? 'unavailable' : 'limited' });
    if (mode === '--once')
      console.log('No draft started. Check your usage reserve and ChatGPT plan limits.');
    return;
  }
  if (signal.aborted) return;
  const assignment = assignmentSchema
    .nullable()
    .parse(await post('take', { revision: limits.revision }));
  if (!assignment) {
    if (mode === '--once') console.log('No eligible case or usage settings changed.');
    return;
  }
  let result;
  try {
    // Check that this grant and the settings used for the claim are still current.
    // The claim itself may have used the last attempt. Availability now governs
    // the next reservation. Pausing or changing limits always advances revision.
    const current = limitsSchema.parse(await post('sync', { state: 'online' }));
    if (
      signal.aborted ||
      current.revision !== limits.revision ||
      current.reserve_percent !== limits.reserve_percent
    )
      throw new RunnerError('interrupted');
    result = await generate(dir, assignment.evidence, signal);
  } catch (e) {
    if (e instanceof Disconnected) throw e;
    await post('finish', {
      id: assignment.id,
      failure: e instanceof RunnerError ? e.category : 'unavailable',
    });
    throw e;
  }
  const saved = z
    .object({ outcome: z.enum(['draft', 'stale', 'failed']) })
    .parse(await post('finish', { id: assignment.id, ...result }));
  console.log('Investigation', saved.outcome, {
    input: result.input_tokens,
    output: result.output_tokens,
  });
}

class MissingPairing extends Error {}
class Disconnected extends Error {}
async function main() {
  const stop = new AbortController();
  process.once('SIGINT', () => stop.abort());
  process.once('SIGTERM', () => stop.abort());
  const args = process.argv.slice(2).filter((arg) => arg !== '--');
  const mode = args[0];
  if (
    args.length !== 1 ||
    !mode ||
    !['--once', '--watch', '--check', '--smoke', '--connect'].includes(mode)
  ) {
    console.error('Choose --connect, --check, --smoke (synthetic), --once, or --watch.');
    process.exitCode = 2;
    return;
  }
  const watch = mode === '--watch' || mode === '--connect';
  let target: PairingOrigins | undefined;
  if (watch || mode === '--once') {
    try {
      target = investigatorOrigins(process.env);
    } catch {
      console.error('Check PANOPTES_INVESTIGATOR_ORIGIN and PANOPTES_INVESTIGATOR_BROWSER_ORIGIN.');
      process.exitCode = 1;
      return;
    }
  }
  if (mode === '--connect' && target) {
    const dir = await mkdtemp(path.join(tmpdir(), 'signin-'));
    try {
      try {
        await pairComputer(target, stop.signal);
      } catch (error) {
        if (target.api === target.browser) throw error;
        console.error(
          'Pairing did not finish. Check the private connection and both addresses, then run pnpm investigator --connect again.'
        );
        process.exitCode = 1;
        return;
      }
      await login(dir, stop.signal);
      console.log(
        'ChatGPT connected. Leave this terminal open to process drafts. Use Ctrl+C to stop.'
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
  do {
    const dir = await mkdtemp(path.join(tmpdir(), 'brief-'));
    let failed = false;
    try {
      await one(dir, mode, stop.signal, target);
    } catch (e) {
      if (e instanceof MissingPairing) {
        console.error('No pairing for these addresses. Check both origins or pair with --connect.');
        process.exitCode = 1;
        return;
      }
      if (e instanceof Disconnected) {
        console.log('Computer disconnected. Pair again with --connect.');
        process.exitCode = 1;
        return;
      }
      failed = true;
      if (!stop.signal.aborted)
        console.error(
          'Investigator could not finish.',
          e instanceof RunnerError ? e.category : 'Check your connection and Codex login.'
        );
      if (!watch && !stop.signal.aborted) process.exitCode = 1;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
    if (!watch || stop.signal.aborted) break;
    await delay(failed ? 120000 : 60000, undefined, { signal: stop.signal }).catch(() => {});
  } while (!stop.signal.aborted);
}
if (isCommand(import.meta))
  await main().catch(() => {
    console.error(
      'Unable to connect. Check your local Codex installation, login and server address, then retry.'
    );
    process.exitCode = 1;
  });
