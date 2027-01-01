// Two size limits. A file over SCAN_FILE_MAX_BYTES is not written. opengrep and gitleaks pass over
// a smaller one without a word, so a file between the two is written for everything else that reads
// the tree and listed, or a finding of theirs in it would count as gone.

import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { FetchedBranch } from '../inventory/git.js';
import { gitleaksArgs } from './gitleaks.js';
import { opengrepArgs } from './opengrep.js';
import { ENGINE_FILE_MAX_BYTES, SCAN_FILE_MAX_BYTES, writeTree } from './tree.js';

function valueOf(args: string[], flag: string): number {
  return Number(args[args.indexOf(flag) + 1]);
}

/** A fetched branch that holds these texts. */
function branchOf(files: Record<string, string>): FetchedBranch {
  const blobs = Object.entries(files).map(([name, text], index) => ({
    path: name,
    oid: String(index).padStart(40, '0'),
    data: Buffer.from(text),
  }));
  const read = (oid: string): Promise<Buffer> =>
    Promise.resolve(blobs.find((blob) => blob.oid === oid)!.data);
  return {
    commit: 'a'.repeat(40),
    files: blobs.map((blob) => ({ path: blob.path, oid: blob.oid, size: blob.data.length })),
    read,
    readBlobs: async (oids, maxBytes, onBlob) => {
      for (const oid of oids) {
        const data = await read(oid);
        if (data.length > maxBytes) throw new Error('a blob is over the limit');
        await onBlob(oid, data);
      }
    },
    checkout: () => Promise.reject(new Error('static tree tests never execute repository builds')),
    cleanup: () => Promise.resolve(),
  };
}

describe('the size limits of a scanned file', () => {
  it('knows the size past which opengrep or gitleaks passes over a file', () => {
    const opengrep = valueOf(
      opengrepArgs({ rulesDir: '/rules', reportPath: '/out/opengrep.json' }),
      '--max-target-bytes'
    );
    // gitleaks counts a megabyte as 1,000,000 bytes.
    const gitleaks =
      valueOf(
        gitleaksArgs({ treeDir: '/tree', reportPath: '/out/gitleaks.json', ignoreDir: '/ignore' }),
        '--max-target-megabytes'
      ) * 1_000_000;
    expect(ENGINE_FILE_MAX_BYTES).toBe(Math.min(opengrep, gitleaks));
  });

  it('writes a file up to 2 MiB for every reader and lists the ones not fully read', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-tree-'));
    try {
      const written = await writeTree(
        branchOf({
          'at-engine-limit.txt': 'a'.repeat(2_000_000),
          'bundle.yaml': 'a'.repeat(2_050_000),
          'at-tree-limit.txt': 'a'.repeat(SCAN_FILE_MAX_BYTES),
          'dump.sql': 'a'.repeat(SCAN_FILE_MAX_BYTES + 1),
          'packs/custom.yaml': 'rules:\n  - id: x\n    languages: [generic]\n    pattern: x\n',
        }),
        dir,
        new AbortController().signal
      );
      expect(SCAN_FILE_MAX_BYTES).toBe(2 * 1024 * 1024);
      expect(written.paths).toEqual(['at-engine-limit.txt', 'bundle.yaml', 'at-tree-limit.txt']);
      expect((await readdir(dir)).sort()).toEqual([
        'at-engine-limit.txt',
        'at-tree-limit.txt',
        'bundle.yaml',
      ]);
      expect(written.unread).toEqual({
        all: ['dump.sql', 'packs/custom.yaml'],
        engines: ['bundle.yaml', 'at-tree-limit.txt'],
      });
      expect(written.truncated).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
