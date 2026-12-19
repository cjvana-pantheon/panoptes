import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { isVerifiedAuditRecord } from './buttonmash-compat.mjs';
import { isCommand } from './entrypoint.mjs';

const ZERO_SEVERITIES = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

// A zero process exit alone is insufficient: missing, partial, dry, or
// permissively configured reports must never pass CI.
export function verifyButtonmashResult(result, exitCode) {
  assert.equal(String(exitCode), '0', 'Buttonmash process must exit successfully');
  assert.equal(result?.schemaVersion, 1, 'Unsupported or missing report schema');
  assert.equal(result.tool?.name, 'buttonmash', 'Not a Buttonmash report');
  assert.equal(result.run?.exitCode, 0, 'Report must explicitly pass');
  assert.equal(result.run?.complete, true, 'Crawl must complete');
  assert.equal(result.run?.dryRun, false, 'Dry runs cannot pass');
  assert.equal(result.config?.failOn, 'info', 'Every severity must fail');
  assert.equal(result.config?.failOnNew, false, 'Known findings must also fail');

  const detectors = result.resolvedConfig?.detectors;
  assert.equal(detectors?.consoleErrors, true, 'Console errors must be detected');
  assert.equal(detectors?.consoleWarnings, true, 'Console warnings must be detected');
  assert.equal(detectors?.httpErrors, true, 'HTTP errors must be detected');
  assert.equal(detectors?.useDefaultIgnore, false, 'Default warning suppression must be disabled');
  assert.deepEqual(detectors?.ignorePatterns, [], 'Findings must not be suppressed');
  assert.deepEqual(detectors?.ignoreHttpStatuses, [], 'HTTP errors must not be suppressed');

  if (result.auditRecords !== undefined) {
    assert.ok(Array.isArray(result.auditRecords), 'Audit records must be an array');
    assert.ok(
      result.auditRecords.every(isVerifiedAuditRecord),
      'Unverified audit record cannot leave findings'
    );
  }

  assert.deepEqual(result.findings, [], 'All findings, including info warnings, must fail');
  assert.deepEqual(
    result.stats?.findingsBySeverity,
    ZERO_SEVERITIES,
    'All severity totals must explicitly be zero'
  );

  for (const stat of ['actionsTaken', 'pagesVisited', 'statesDiscovered']) {
    assert.ok(
      Number.isSafeInteger(result.stats?.[stat]) && result.stats[stat] > 0,
      `No ${stat} evidence`
    );
  }

  assert.ok(Array.isArray(result.actions), 'Action evidence is missing');
  assert.equal(
    result.actions.length,
    result.stats.actionsTaken,
    'Action count disagrees with report'
  );
  assert.ok(
    result.actions.every((action) => action && !action.error),
    'Failed actions cannot pass'
  );
}

export function formatButtonmashSummary(result, status = 'pass', errorMessage = null) {
  const stats = result?.stats ?? {};
  const findingsCount = Array.isArray(result?.findings) ? result.findings.length : 0;
  const durationSec =
    typeof result?.run?.durationMs === 'number'
      ? `${(result.run.durationMs / 1000).toFixed(1)}s`
      : 'n/a';
  const lines = [
    '## Buttonmash UI Chaos Crawl',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Status | ${status === 'pass' ? 'PASS' : 'FAIL'} |`,
    `| Pages visited | ${stats.pagesVisited ?? 0} |`,
    `| States discovered | ${stats.statesDiscovered ?? 0} |`,
    `| Actions taken | ${stats.actionsTaken ?? 0} |`,
    `| Findings | ${findingsCount} |`,
    `| Guardrail audits | ${Array.isArray(result?.auditRecords) ? result.auditRecords.length : 0} |`,
    `| Duration | ${durationSec} |`,
    `| Seed | \`${result?.run?.seed ?? result?.config?.seed ?? 'unknown'}\` |`,
    '',
  ];
  if (errorMessage) {
    lines.push(`**Failure detail:** ${errorMessage}`, '');
  }
  return lines.join('\n');
}

function main() {
  const reportPath = process.argv[2];
  if (!reportPath || process.argv.includes('--help') || process.argv.includes('-h')) {
    console.log('Usage: node scripts/buttonmash-result.mjs <path-to-results.json>');
    process.exitCode = reportPath ? 0 : 2;
    return;
  }

  let result = null;
  try {
    result = JSON.parse(readFileSync(reportPath, 'utf8'));
    verifyButtonmashResult(result, process.env.BUTTONMASH_EXIT_CODE ?? '0');
    if (process.env.GITHUB_OUTPUT) {
      appendFileSync(process.env.GITHUB_OUTPUT, 'verdict=pass\n');
    }
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, formatButtonmashSummary(result, 'pass'));
    }
    console.log(
      `Buttonmash passed: ${result.stats.pagesVisited} pages, ${result.stats.statesDiscovered} states, ${result.stats.actionsTaken} actions, 0 findings.`
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(
        process.env.GITHUB_STEP_SUMMARY,
        formatButtonmashSummary(result, 'fail', message)
      );
    }
    console.error(`Buttonmash result rejected: ${message}`);
    process.exitCode = 1;
  }
}

if (isCommand(import.meta)) {
  main();
}
