// The host replaces complete snapshots atomically. Read one descriptor through
// EOF and keep the allocation bounded even if a file changes after stat.
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { join } from 'node:path';
import {
  PROVIDER_FRESH_MS,
  PROVIDER_SNAPSHOT_LIMIT,
  providerSnapshotSchema,
  type ProviderError,
  type ProviderSnapshot,
} from '@panoptes/core';
import { ReadError } from './read.js';
import type { LocalFeed } from './settings.js';

async function readFileBytes(path: string): Promise<Buffer> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile()) throw new ReadError('malformed');
    if (info.size > PROVIDER_SNAPSHOT_LIMIT) throw new ReadError('too_large');
    const bytes = Buffer.alloc(info.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const { bytesRead } = await file.read(bytes, used, bytes.length - used);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used !== info.size) throw new ReadError('malformed');
    return bytes.subarray(0, used);
  } finally {
    await file.close();
  }
}

function fileError(error: unknown): never {
  if (error instanceof ReadError) throw error;
  const code = error instanceof Error && 'code' in error ? error.code : undefined;
  if (code === 'ENOENT') throw new ReadError('not_found');
  if (code === 'EPERM' || code === 'EACCES') throw new ReadError('not_permitted');
  if (code === 'ELOOP' || code === 'ENOTDIR') throw new ReadError('malformed');
  throw new ReadError('unreachable');
}

// Only a validated, correctly scoped failure envelope carries a trusted time.
// File access, decoding and validation failures have no observation clock.
export class SnapshotFailure extends ReadError {
  constructor(
    kind: ProviderError,
    readonly observedAt: Date
  ) {
    super(kind);
  }
}

export async function localSnapshot(feed: LocalFeed, directory: string, now: Date) {
  // The filename comes from the worker-generated scope, never from the payload.
  const bytes = await readFileBytes(join(directory, feed.source + '.json')).catch(fileError);
  let snapshot: ProviderSnapshot;
  try {
    const input = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    snapshot = providerSnapshotSchema.parse(JSON.parse(input));
  } catch {
    throw new ReadError('malformed');
  }
  const through = new Date(snapshot.observed_at);
  const age = now.getTime() - through.getTime();
  if (
    snapshot.provider !== feed.provider ||
    snapshot.source !== feed.source ||
    !Number.isFinite(age) ||
    age > PROVIDER_FRESH_MS ||
    age < -60_000
  )
    throw new ReadError('malformed');
  if ('error' in snapshot) throw new SnapshotFailure(snapshot.error, through);
  const resource = snapshot.provider === 'dependabot' ? snapshot.repository : snapshot.site.id;
  if (resource !== feed.resource) throw new ReadError('malformed');
  return { snapshot, through };
}
