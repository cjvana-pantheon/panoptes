#!/usr/bin/env node
// Unified zero-DB CLI entrypoint for Panoptes's 5 flagship novel scanners
// (agent-guard, auth-parity, intent-drift, attack-delta, hndl-pqc).
// Loads apps/scanner/src/bin/scan.ts via tsx in source checkouts or the bundled
// dist/bin/scan.js artifact in built/container installations.

import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isCommand } from './entrypoint.mjs';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');
const SCAN_SRC_ENTRY = resolve(REPO_ROOT, 'apps', 'scanner', 'src', 'bin', 'scan.ts');
const SCAN_DIST_ENTRY = resolve(REPO_ROOT, 'apps', 'scanner', 'dist', 'bin', 'scan.js');
const CONTAINER_DIST_ENTRY = '/opt/desk/scanner/bin/scan.js';

let runnerPromise = null;
let tsxRegistered = false;

export const CLI_VERSION = '1.0.0';

function isInVitestWorker() {
  return typeof globalThis.__vitest_worker__ !== 'undefined';
}

async function ensureTsxRegistered() {
  if (tsxRegistered || isInVitestWorker()) return true;
  try {
    const tsx = await import('tsx/esm/api');
    if (typeof tsx.register === 'function') {
      tsx.register();
      tsxRegistered = true;
      return true;
    }
  } catch {
    // tsx is a devDependency and may not exist in production/container installs.
  }
  return false;
}

export async function loadScanRunner() {
  if (runnerPromise !== null) return runnerPromise;
  runnerPromise = (async () => {
    if (existsSync(SCAN_SRC_ENTRY)) {
      const canLoadTs = isInVitestWorker() || (await ensureTsxRegistered());
      if (canLoadTs) {
        return import(pathToFileURL(SCAN_SRC_ENTRY).href);
      }
    }
    if (existsSync(SCAN_DIST_ENTRY)) {
      return import(pathToFileURL(SCAN_DIST_ENTRY).href);
    }
    if (existsSync(CONTAINER_DIST_ENTRY)) {
      return import(pathToFileURL(CONTAINER_DIST_ENTRY).href);
    }
    throw new Error(
      `Unable to locate Panoptes scan runner at ${SCAN_SRC_ENTRY}, ${SCAN_DIST_ENTRY}, or ${CONTAINER_DIST_ENTRY}. Run "pnpm --filter @panoptes/scanner run build" first.`
    );
  })();
  return runnerPromise;
}

export async function runScanCli(argv = process.argv.slice(2), io = {}) {
  const runner = await loadScanRunner();
  return runner.runScanCli(argv, io);
}

export async function runUnifiedScan(options) {
  const runner = await loadScanRunner();
  return runner.runUnifiedScan(options);
}

if (isCommand(import.meta)) {
  process.exitCode = await runScanCli(process.argv.slice(2));
}
