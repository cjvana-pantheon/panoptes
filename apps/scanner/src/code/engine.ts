// Runs one scan engine as a child process and reads the report it writes. The child gets a small
// environment built here (never the worker's: no database URL, no GitHub token), a home and a
// temporary directory inside the scan's scratch directory, a time limit, and the job's abort
// signal. It runs in a process group of its own, and on the time limit or an abort the whole group
// is killed, so no helper it started outlives the job. Its standard output and error are read and
// thrown away: they can quote the scanned files (a secret among them), so no line of them reaches
// a log, a job error or an event. The report is read only up to REPORT_MAX_BYTES.

import { spawn } from 'node:child_process';
import { open } from 'node:fs/promises';
import { runActionlint } from '../thirdparty/actionlint.js';
import { runKingfisher } from '../thirdparty/kingfisher.js';
import { runOsvScanner } from '../thirdparty/osv.js';
import { runTrivy } from '../thirdparty/trivy.js';
import type { NormalizedThirdPartyFinding, ThirdPartyOutcome } from '../thirdparty/types.js';
import { runZizmor } from '../thirdparty/zizmor.js';
import type { PublicValue } from './secrets.js';

/** The largest report the platform reads. */
export const REPORT_MAX_BYTES = 64 * 1024 * 1024;
/** Default stdout capture limit for third-party scanners that emit JSON on stdout. */
export const CAPTURE_MAX_BYTES = 16 * 1024 * 1024;

export interface EngineRun {
  /** The program, a path or a name looked up on PATH. */
  command: string;
  args: readonly string[];
  cwd: string;
  /** Where the engine may write its own files (HOME and TMPDIR). */
  home: string;
  timeoutMs: number;
  signal: AbortSignal;
  /**
   * Optional pure in-memory stderr classifier returning a fixed canonical tag (never raw stderr).
   * Stderr bytes are inspected transiently up to a small cap and immediately discarded.
   */
  classifyStderr?: (text: string) => string | undefined;
}

export interface EngineCaptureRun extends EngineRun {
  /** Maximum stdout bytes captured before the process group is killed. */
  maxOutputBytes?: number;
}

export type EngineExit =
  | { kind: 'exited'; code: number; stderrTag?: string }
  | { kind: 'missing' }
  | { kind: 'timed_out' }
  | { kind: 'aborted' }
  | { kind: 'killed' };

export type EngineCaptureExit =
  | { kind: 'exited'; code: number; stdout: string }
  | { kind: 'missing' }
  | { kind: 'timed_out' }
  | { kind: 'aborted' }
  | { kind: 'killed' }
  | { kind: 'oversize'; bytes: number };

/** The environment every engine runs with. */
export function engineEnvironment(home: string): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: home,
    TMPDIR: home,
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
  };
}

function killGroup(pid: number | undefined): void {
  if (pid === undefined) return;
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    // The group is already gone.
  }
}

/** Runs the engine to its end and says how it ended. Never rejects. */
export function runEngine(run: EngineRun): Promise<EngineExit> {
  return new Promise((resolve) => {
    if (run.signal.aborted) {
      resolve({ kind: 'aborted' });
      return;
    }
    let settled = false;
    let reason: 'timed_out' | 'aborted' | undefined;
    const child = spawn(run.command, [...run.args], {
      cwd: run.cwd,
      env: engineEnvironment(run.home),
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });
    const stop = (why: 'timed_out' | 'aborted'): void => {
      reason ??= why;
      killGroup(child.pid);
    };
    const timer = setTimeout(() => stop('timed_out'), run.timeoutMs);
    const onAbort = (): void => stop('aborted');
    run.signal.addEventListener('abort', onAbort, { once: true });
    const finish = (exit: EngineExit): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run.signal.removeEventListener('abort', onAbort);
      resolve(exit);
    };
    // Read and dropped: see the file comment. When classifyStderr is provided, inspect at most
    // 8 KiB in memory purely to derive a fixed safe reason tag (never returning raw stderr).
    child.stdout.resume();
    let stderrTag: string | undefined;
    if (run.classifyStderr !== undefined) {
      let inspected = 0;
      let windowText = '';
      const classify = run.classifyStderr;
      child.stderr.on('data', (chunk: Buffer) => {
        if (stderrTag !== undefined || inspected >= 8_192) return;
        const slice = chunk.subarray(0, Math.min(chunk.length, 8_192 - inspected));
        inspected += slice.length;
        windowText += slice.toString('utf8');
        stderrTag = classify(windowText);
        if (stderrTag !== undefined || inspected >= 8_192) windowText = '';
      });
    } else {
      child.stderr.resume();
    }
    child.on('error', (error) => {
      const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';
      finish(missing ? { kind: 'missing' } : { kind: 'killed' });
    });
    child.on('close', (code) => {
      // A helper the engine started may still hold the group; it goes with the engine.
      killGroup(child.pid);
      if (reason !== undefined) finish({ kind: reason });
      else if (code === null) finish({ kind: 'killed' });
      else
        finish(
          stderrTag === undefined ? { kind: 'exited', code } : { kind: 'exited', code, stderrTag }
        );
    });
  });
}

/**
 * Runs an engine and captures bounded stdout while discarding stderr (stderr may quote secrets or
 * scanned code). Kills the process group on timeout, abort, or stdout exceeding `maxOutputBytes`.
 */
export function runEngineCapture(run: EngineCaptureRun): Promise<EngineCaptureExit> {
  const maxBytes = run.maxOutputBytes ?? CAPTURE_MAX_BYTES;
  return new Promise((resolve) => {
    if (run.signal.aborted) {
      resolve({ kind: 'aborted' });
      return;
    }
    let settled = false;
    let reason: 'timed_out' | 'aborted' | 'oversize' | undefined;
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    const child = spawn(run.command, [...run.args], {
      cwd: run.cwd,
      env: engineEnvironment(run.home),
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });
    const stop = (why: 'timed_out' | 'aborted' | 'oversize'): void => {
      reason ??= why;
      killGroup(child.pid);
    };
    const timer = setTimeout(() => stop('timed_out'), run.timeoutMs);
    const onAbort = (): void => stop('aborted');
    run.signal.addEventListener('abort', onAbort, { once: true });
    const finish = (exit: EngineCaptureExit): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run.signal.removeEventListener('abort', onAbort);
      resolve(exit);
    };

    child.stdout.on('data', (chunk: Buffer) => {
      if (reason !== undefined) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        stop('oversize');
        return;
      }
      chunks.push(chunk);
    });
    child.stderr.resume();
    child.on('error', (error) => {
      const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';
      finish(missing ? { kind: 'missing' } : { kind: 'killed' });
    });
    child.on('close', (code) => {
      killGroup(child.pid);
      if (reason === 'oversize') finish({ kind: 'oversize', bytes: totalBytes });
      else if (reason !== undefined) finish({ kind: reason });
      else if (code === null) finish({ kind: 'killed' });
      else finish({ kind: 'exited', code, stdout: Buffer.concat(chunks).toString('utf8') });
    });
  });
}

export interface OptionalCodeEnginesConfig {
  trivy?: { command: string; dbUpdate?: boolean; timeoutMs?: number };
  kingfisher?: { command: string; publicValues?: readonly PublicValue[]; timeoutMs?: number };
  osv?: { command: string; offline?: boolean; timeoutMs?: number };
  zizmor?: { command: string; timeoutMs?: number };
  actionlint?: { command: string; timeoutMs?: number };
}

export type OptionalCodeEngineName = 'trivy' | 'kingfisher' | 'osv' | 'zizmor' | 'actionlint';

export interface OptionalEngineRunDetail {
  configured: boolean;
  outcome: ThirdPartyOutcome;
  reason: string | null;
  findingsCount: number;
  malformed: number;
  startedAt: Date;
  finishedAt: Date;
}

export interface OptionalCodeEnginesResult {
  outcomes: Record<OptionalCodeEngineName, ThirdPartyOutcome>;
  details: Record<OptionalCodeEngineName, OptionalEngineRunDetail>;
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
}

/**
 * Runs enabled optional third-party repository scanners (Trivy, Kingfisher, OSV-Scanner, Zizmor,
 * Actionlint) over a written scan tree with bounded execution and graceful `not_run` reporting.
 */
export async function runOptionalCodeEngines(
  config: OptionalCodeEnginesConfig,
  dirs: { tree: string; home: string; out: string },
  ctx: { signal: AbortSignal; heartbeat: () => Promise<void>; now?: () => Date }
): Promise<OptionalCodeEnginesResult> {
  const clock = ctx.now ?? ((): Date => new Date());
  const baseAt = clock();
  const emptyDetail = (): OptionalEngineRunDetail => ({
    configured: false,
    outcome: 'not_run',
    reason: 'not_configured',
    findingsCount: 0,
    malformed: 0,
    startedAt: baseAt,
    finishedAt: baseAt,
  });
  const outcomes: Record<OptionalCodeEngineName, ThirdPartyOutcome> = {
    trivy: 'not_run',
    kingfisher: 'not_run',
    osv: 'not_run',
    zizmor: 'not_run',
    actionlint: 'not_run',
  };
  const details: Record<OptionalCodeEngineName, OptionalEngineRunDetail> = {
    trivy: emptyDetail(),
    kingfisher: emptyDetail(),
    osv: emptyDetail(),
    zizmor: emptyDetail(),
    actionlint: emptyDetail(),
  };
  const findings: NormalizedThirdPartyFinding[] = [];
  let malformed = 0;

  if (config.trivy !== undefined) {
    const startedAt = clock();
    const res = await runTrivy({
      command: config.trivy.command,
      target: dirs.tree,
      mode: 'fs',
      home: dirs.home,
      outDir: dirs.out,
      ...(config.trivy.dbUpdate === undefined ? {} : { dbUpdate: config.trivy.dbUpdate }),
      ...(config.trivy.timeoutMs === undefined ? {} : { timeoutMs: config.trivy.timeoutMs }),
      signal: ctx.signal,
    });
    const finishedAt = clock();
    outcomes.trivy = res.outcome;
    details.trivy = {
      configured: true,
      outcome: res.outcome,
      reason: res.reason ?? null,
      findingsCount: res.findings.length,
      malformed: res.malformed,
      startedAt,
      finishedAt,
    };
    findings.push(...res.findings);
    malformed += res.malformed;
    await ctx.heartbeat();
  }

  if (config.kingfisher !== undefined) {
    const startedAt = clock();
    const res = await runKingfisher({
      command: config.kingfisher.command,
      treeDir: dirs.tree,
      home: dirs.home,
      outDir: dirs.out,
      ...(config.kingfisher.publicValues === undefined
        ? {}
        : { publicValues: config.kingfisher.publicValues }),
      ...(config.kingfisher.timeoutMs === undefined
        ? {}
        : { timeoutMs: config.kingfisher.timeoutMs }),
      signal: ctx.signal,
    });
    const finishedAt = clock();
    outcomes.kingfisher = res.outcome;
    details.kingfisher = {
      configured: true,
      outcome: res.outcome,
      reason: res.reason ?? null,
      findingsCount: res.findings.length,
      malformed: res.malformed,
      startedAt,
      finishedAt,
    };
    findings.push(...res.findings);
    malformed += res.malformed;
    await ctx.heartbeat();
  }

  if (config.osv !== undefined) {
    const startedAt = clock();
    const res = await runOsvScanner({
      command: config.osv.command,
      targetDir: dirs.tree,
      home: dirs.home,
      ...(config.osv.offline === undefined ? {} : { offline: config.osv.offline }),
      ...(config.osv.timeoutMs === undefined ? {} : { timeoutMs: config.osv.timeoutMs }),
      signal: ctx.signal,
    });
    const finishedAt = clock();
    outcomes.osv = res.outcome;
    details.osv = {
      configured: true,
      outcome: res.outcome,
      reason: res.reason ?? null,
      findingsCount: res.findings.length,
      malformed: res.malformed,
      startedAt,
      finishedAt,
    };
    findings.push(...res.findings);
    malformed += res.malformed;
    await ctx.heartbeat();
  }

  if (config.zizmor !== undefined) {
    const startedAt = clock();
    const res = await runZizmor({
      command: config.zizmor.command,
      treeDir: dirs.tree,
      home: dirs.home,
      ...(config.zizmor.timeoutMs === undefined ? {} : { timeoutMs: config.zizmor.timeoutMs }),
      signal: ctx.signal,
    });
    const finishedAt = clock();
    outcomes.zizmor = res.outcome;
    details.zizmor = {
      configured: true,
      outcome: res.outcome,
      reason: res.reason ?? null,
      findingsCount: res.findings.length,
      malformed: res.malformed,
      startedAt,
      finishedAt,
    };
    findings.push(...res.findings);
    malformed += res.malformed;
    await ctx.heartbeat();
  }

  if (config.actionlint !== undefined) {
    const startedAt = clock();
    const res = await runActionlint({
      command: config.actionlint.command,
      treeDir: dirs.tree,
      home: dirs.home,
      ...(config.actionlint.timeoutMs === undefined
        ? {}
        : { timeoutMs: config.actionlint.timeoutMs }),
      signal: ctx.signal,
    });
    const finishedAt = clock();
    outcomes.actionlint = res.outcome;
    details.actionlint = {
      configured: true,
      outcome: res.outcome,
      reason: res.reason ?? null,
      findingsCount: res.findings.length,
      malformed: res.malformed,
      startedAt,
      finishedAt,
    };
    findings.push(...res.findings);
    malformed += res.malformed;
    await ctx.heartbeat();
  }

  return { outcomes, details, findings, malformed };
}

/** A report that could not be read: missing, too large, or not JSON. */
export class ReportUnreadable extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportUnreadable';
  }
}

/** Reads and parses the JSON report at `file`, refusing one over REPORT_MAX_BYTES. */
export async function readReport(file: string, maxBytes = REPORT_MAX_BYTES): Promise<unknown> {
  let handle;
  let size: number;
  try {
    handle = await open(file, 'r');
    size = (await handle.stat()).size;
  } catch {
    await handle?.close().catch(() => undefined);
    throw new ReportUnreadable('the engine wrote no report');
  }
  try {
    if (size > maxBytes) throw new ReportUnreadable('the engine report is over the size limit');
    try {
      const report: unknown = JSON.parse(await handle.readFile('utf8'));
      return report;
    } catch {
      // The parser's message can quote the report, which can quote the scanned files.
      throw new ReportUnreadable('the engine report is not JSON');
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
}
