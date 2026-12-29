// SPDX-License-Identifier: MIT
// The token file check and the read have to see the same file, so node:fs is wrapped here to act
// between them. Every call still reaches the real file system.

import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { loadTokenFile } from './agent.js';

const hooks = vi.hoisted(() => ({ afterCheck: undefined as (() => void) | undefined }));

vi.mock('node:fs', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs')>();
  const thenHook =
    <A extends unknown[], R>(call: (...args: A) => R) =>
    (...args: A): R => {
      const result = call(...args);
      const hook = hooks.afterCheck;
      hooks.afterCheck = undefined;
      hook?.();
      return result;
    };
  return { ...real, statSync: thenHook(real.statSync), fstatSync: thenHook(real.fstatSync) };
});

const checked = 'pnt_edr_synthetic_checked_token_0123456789';
const swapped = 'pnt_edr_synthetic_swapped_token_0123456789';
let dir: string;
let tokenPath: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'panoptes-tok-'));
  tokenPath = join(dir, 'edr.token');
  writeFileSync(tokenPath, `${checked}\n`);
  chmodSync(tokenPath, 0o400);
});

afterEach(() => {
  hooks.afterCheck = undefined;
  rmSync(dir, { recursive: true, force: true });
});

it('reads the token from the file whose permissions it checked, even if the path is swapped', () => {
  const other = join(dir, 'other.token');
  writeFileSync(other, `${swapped}\n`);
  chmodSync(other, 0o644);
  let ran = false;
  hooks.afterCheck = () => {
    ran = true;
    renameSync(other, tokenPath);
  };

  expect(loadTokenFile(tokenPath)).toBe(checked);
  expect(ran).toBe(true);
});

it('rejects a named pipe at the token path without waiting for a writer', () => {
  const pipe = join(dir, 'edr.pipe');
  execFileSync('mkfifo', ['-m', '0400', pipe]);
  expect(() => loadTokenFile(pipe)).toThrow(/must be a regular file/);
});

it('says what is wrong when the token file is missing', () => {
  expect(() => loadTokenFile(join(dir, 'missing.token'))).toThrow(/Unable to open EDR token file/);
});
