#!/usr/bin/env node
// Writes the CI license gate's report from an OSV-Scanner report (see thirdparty/license-gate.ts).
// It exits 0 whenever a report was written, whatever the report says: the gate script on the CI
// host decides, and treats a missing report as a check that did not run.

import { closeSync, fstatSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { licenseGateReport } from '../thirdparty/license-gate.js';

const MAX_INPUT_BYTES = 256 * 1024 * 1024;

/** The parsed file, or undefined when it is missing, too large or not JSON. */
function readJson(file: string): unknown {
  let fd: number;
  try {
    fd = openSync(file, 'r');
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_INPUT_BYTES) return undefined;
    return JSON.parse(readFileSync(fd, 'utf8')) as unknown;
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

const { values } = parseArgs({
  options: {
    osv: { type: 'string' },
    policy: { type: 'string' },
    repo: { type: 'string' },
    root: { type: 'string', default: '/work' },
    workspace: { type: 'string', default: '.' },
    out: { type: 'string' },
  },
});
if (values.osv === undefined || values.out === undefined) {
  process.stderr.write(
    'Usage: license-gate --osv <osv-scanner.json> --out <report.json> [--policy <policy.json>] [--repo <owner/repo>] [--root <dir>] [--workspace <path in the repository>]\n'
  );
  process.exitCode = 2;
} else {
  const report = licenseGateReport({
    report: readJson(values.osv),
    // A policy that was asked for and can't be read must not become the built-in one.
    policy: values.policy === undefined ? undefined : (readJson(values.policy) ?? null),
    repo: values.repo ?? null,
    rootDir: values.root,
    workspace: values.workspace,
    now: new Date(),
  });
  writeFileSync(values.out, `${JSON.stringify(report, null, 2)}\n`);
}
