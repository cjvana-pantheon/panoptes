// The main thread's side of parse-worker.ts: one worker thread per job, asked for one file at a
// time, with a time limit on each answer and a memory limit on the thread. When a file passes
// either, or the job is stopped, the thread is ended and the next file gets a new one. The event
// loop is never held by a parser, so a file built to be slow costs the job that file and no more.

import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import type { ManifestNeed } from './coverage.js';
import type { ParsedItem } from './parse.js';
import type { ParseReply, ParseRequest } from './parse-worker.js';

/** How long the worker may take over one file. */
export const PARSE_TIMEOUT_MS = 60_000;
/** The most memory the worker's heap may hold, in megabytes. */
export const PARSE_HEAP_MB = 768;

/** Thrown for a file the worker could not read, read too slowly, or ran out of memory on. */
export class FileNotRead extends Error {
  constructor(readonly why: 'refused' | 'too_slow' | 'thread_ended' | 'stopped') {
    super(
      why === 'too_slow'
        ? 'the file took longer to read than the scanner allows'
        : why === 'thread_ended'
          ? 'the file needs more memory to read than the scanner allows'
          : why === 'stopped'
            ? 'the read was stopped'
            : 'the file could not be read'
    );
  }
}

export interface FileReader {
  /** The cleaned items a lockfile or manifest declares. */
  items(filePath: string, text: string, manifest?: string): Promise<ParsedItem[]>;
  /** What a package.json or pyproject.toml asks of the lockfiles around it. */
  need(filePath: string, text: string): Promise<ManifestNeed>;
  /** Whether a CMake file fetches a dependency at build time. */
  fetches(text: string): Promise<boolean>;
  /** Ends the worker thread. Call it when the job ends, whatever happened. */
  close(): Promise<void>;
}

export interface FileReaderOptions {
  /** The job's signal: once aborted, the thread is ended and every read rejects. */
  signal: AbortSignal;
  timeoutMs?: number;
  heapMb?: number;
}

const SOURCE_ENV_KEYS = [
  'PATH',
  'HOME',
  'TMPDIR',
  'TEMP',
  'TMP',
  'NODE_OPTIONS',
  'TSX_TSCONFIG_PATH',
] as const;

function safeSourceEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of SOURCE_ENV_KEYS) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

/**
 * Where the worker's code is. Bundled (the image), it is `parse-worker.js` beside the scanner's
 * `main.js`. From source (the tests), it is the TypeScript file beside this one, loaded through
 * tsx, the loader the repository's own scripts run under.
 */
function startWorker(heapMb: number): Worker {
  const fromSource = fileURLToPath(import.meta.url).endsWith('.ts');
  const started = new Worker(
    new URL(fromSource ? './parse-worker.ts' : './parse-worker.js', import.meta.url),
    {
      execArgv: fromSource ? ['--import', 'tsx'] : [],
      resourceLimits: { maxOldGenerationSizeMb: heapMb },
      // Nothing of the scanner's secrets or runtime config is passed to the parser worker.
      // From source, tsx only needs minimal path/temp variables.
      env: fromSource ? safeSourceEnv() : {},
      stdin: false,
      stdout: true,
      stderr: true,
    }
  );
  // Whatever a parser prints is dropped, and the thread never keeps the scanner from exiting.
  // An idle error listener ensures an unexpected thread exit never becomes an uncaught exception
  // between requests while ask() attaches its own per-request listener.
  started.on('error', () => undefined);
  started.stdout.resume();
  started.stderr.resume();
  started.unref();
  return started;
}

export function fileReader(options: FileReaderOptions): FileReader {
  const timeoutMs = options.timeoutMs ?? PARSE_TIMEOUT_MS;
  const heapMb = options.heapMb ?? PARSE_HEAP_MB;
  let worker: Worker | undefined;
  let terminating: Promise<unknown> | undefined;
  let nextId = 0;
  let closed = false;

  const end = async (): Promise<void> => {
    const ending = worker;
    worker = undefined;
    if (ending !== undefined) await ending.terminate().catch(() => undefined);
    if (terminating !== undefined) await terminating;
  };

  const ask = async (request: ParseRequest): Promise<ParseReply> => {
    if (terminating !== undefined) await terminating;
    if (closed || options.signal.aborted) throw new FileNotRead('stopped');
    if (worker === undefined) {
      const started = startWorker(heapMb);
      started.once('exit', () => {
        if (worker === started) worker = undefined;
      });
      worker = started;
    }
    const thread = worker;
    return new Promise<ParseReply>((resolve, reject) => {
      let settled = false;
      const finish = (act: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        options.signal.removeEventListener('abort', onAbort);
        thread.off('message', onMessage);
        thread.off('error', onGone);
        thread.off('exit', onGone);
        act();
      };
      const giveUp = (why: 'too_slow' | 'thread_ended' | 'stopped'): void => {
        finish(() => {
          if (worker === thread) worker = undefined;
          const stop = thread.terminate().catch(() => undefined);
          terminating = stop;
          void stop.finally(() => {
            if (terminating === stop) terminating = undefined;
          });
          reject(new FileNotRead(why));
        });
      };
      const onMessage = (reply: ParseReply): void => {
        if (reply.id === request.id) finish(() => resolve(reply));
      };
      const onGone = (): void => giveUp(closed ? 'stopped' : 'thread_ended');
      const onAbort = (): void => giveUp('stopped');
      const timer = setTimeout(() => giveUp('too_slow'), timeoutMs);
      thread.on('message', onMessage);
      thread.once('error', onGone);
      thread.once('exit', onGone);
      options.signal.addEventListener('abort', onAbort, { once: true });
      thread.postMessage(request);
    });
  };

  const refused = (): never => {
    throw new FileNotRead('refused');
  };

  return {
    async items(filePath, text, manifest) {
      nextId += 1;
      const reply = await ask({
        id: nextId,
        ask: 'items',
        path: filePath,
        text,
        ...(manifest === undefined ? {} : { manifest }),
      });
      return reply.ok && 'items' in reply ? reply.items : refused();
    },
    async need(filePath, text) {
      nextId += 1;
      const reply = await ask({ id: nextId, ask: 'need', path: filePath, text });
      return reply.ok && 'need' in reply ? reply.need : refused();
    },
    async fetches(text) {
      nextId += 1;
      const reply = await ask({ id: nextId, ask: 'fetches', text });
      return reply.ok && 'fetches' in reply ? reply.fetches : refused();
    },
    async close() {
      closed = true;
      await end();
    },
  };
}
