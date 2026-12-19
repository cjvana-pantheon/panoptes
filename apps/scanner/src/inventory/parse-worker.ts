// The worker thread that reads repository files for the inventory sync. Every parser runs here and
// never on the scanner's main thread: a lockfile is repository content, parsing one is synchronous,
// and a file built to be slow (or one that is merely very large) would otherwise hold the event
// loop, and with it the heartbeat, the job's time limit, the health mark and a stop request. The
// main thread waits for the answer with a time limit and ends this thread when it runs out (see
// parse-pool.ts). The thread has its own memory limit, so a file that needs too much ends the
// thread and not the scanner.
//
// It answers three questions about one file's text: the items it declares, whether a manifest
// declares dependencies a lockfile should pin, and whether a CMake file fetches a dependency at
// build time. Nothing here touches the database, the network or the file system.

import { parentPort } from 'node:worker_threads';
import { type ManifestNeed, cmakeFetches, manifestNeed } from './coverage.js';
import { type ParsedItem, cleanItems, parserFor } from './parse.js';

export type ParseRequest =
  | { id: number; ask: 'items'; path: string; text: string; manifest?: string }
  | { id: number; ask: 'need'; path: string; text: string }
  | { id: number; ask: 'fetches'; text: string };

export type ParseReply =
  | { id: number; ok: true; items: ParsedItem[] }
  | { id: number; ok: true; need: ManifestNeed }
  | { id: number; ok: true; fetches: boolean }
  // The file could not be read. No detail leaves the thread: a parser's message can quote the file.
  | { id: number; ok: false };

/** One request answered on the calling thread. The worker loop and the tests both use it. */
export function answer(request: ParseRequest): ParseReply {
  try {
    if (request.ask === 'need')
      return { id: request.id, ok: true, need: manifestNeed(request.path, request.text) };
    if (request.ask === 'fetches')
      return { id: request.id, ok: true, fetches: cmakeFetches(request.text) };
    const parser = parserFor(request.path);
    if (parser === undefined) return { id: request.id, ok: false };
    const context = request.manifest === undefined ? undefined : { manifest: request.manifest };
    return { id: request.id, ok: true, items: cleanItems(parser(request.text, context)) };
  } catch {
    return { id: request.id, ok: false };
  }
}

if (parentPort !== null) {
  const port = parentPort;
  port.on('message', (request: ParseRequest) => {
    port.postMessage(answer(request));
  });
}
