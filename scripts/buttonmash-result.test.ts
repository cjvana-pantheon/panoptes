import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import { patchButtonmashCli } from './buttonmash-compat.mjs';
import { formatButtonmashSummary, verifyButtonmashResult } from './buttonmash-result.mjs';

function makePassingReport() {
  return {
    schemaVersion: 1,
    tool: { name: 'buttonmash', version: '0.5.0' },
    run: { exitCode: 0, complete: true, dryRun: false, durationMs: 42_500, seed: 'ci' },
    config: { failOn: 'info', failOnNew: false, seed: 'ci' },
    resolvedConfig: {
      detectors: {
        consoleErrors: true,
        consoleWarnings: true,
        httpErrors: true,
        useDefaultIgnore: false,
        ignorePatterns: [] as string[],
        ignoreHttpStatuses: [] as number[],
      },
    },
    findings: [] as unknown[],
    stats: {
      actionsTaken: 2,
      pagesVisited: 12,
      statesDiscovered: 18,
      findingsBySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    },
    actions: [
      { index: 0, kind: 'click', url: 'http://127.0.0.1:58080/' },
      { index: 1, kind: 'click', url: 'http://127.0.0.1:58080/cases' },
    ] as { index: number; kind: string; url: string; error?: string }[],
  };
}

describe('verifyButtonmashResult', () => {
  it('accepts a complete zero-finding report with strict detectors', () => {
    const report = makePassingReport();
    expect(() => verifyButtonmashResult(report, '0')).not.toThrow();
    const summary = formatButtonmashSummary(report, 'pass');
    expect(summary).toContain('| Status | PASS |');
    expect(summary).toContain('| Pages visited | 12 |');
    expect(summary).toContain('| Actions taken | 2 |');
    expect(summary).toContain('| Findings | 0 |');
  });

  it('rejects non-zero exit codes', () => {
    expect(() => verifyButtonmashResult(makePassingReport(), '1')).toThrow(
      /must exit successfully/
    );
  });

  it('rejects incomplete crawls and dry runs', () => {
    const incomplete = makePassingReport();
    incomplete.run.complete = false;
    expect(() => verifyButtonmashResult(incomplete, 0)).toThrow(/Crawl must complete/);

    const dry = makePassingReport();
    dry.run.dryRun = true;
    expect(() => verifyButtonmashResult(dry, 0)).toThrow(/Dry runs cannot pass/);
  });

  it('rejects weakened detector or failOn thresholds', () => {
    const laxFail = makePassingReport();
    laxFail.config.failOn = 'high';
    expect(() => verifyButtonmashResult(laxFail, 0)).toThrow(/Every severity must fail/);

    const noWarnings = makePassingReport();
    noWarnings.resolvedConfig.detectors.consoleWarnings = false;
    expect(() => verifyButtonmashResult(noWarnings, 0)).toThrow(
      /Console warnings must be detected/
    );

    const suppressed = makePassingReport();
    suppressed.resolvedConfig.detectors.ignorePatterns = ['warning'];
    expect(() => verifyButtonmashResult(suppressed, 0)).toThrow(/must not be suppressed/);

    const ignoredStatus = makePassingReport();
    ignoredStatus.resolvedConfig.detectors.ignoreHttpStatuses = [404];
    expect(() => verifyButtonmashResult(ignoredStatus, 0)).toThrow(
      /HTTP errors must not be suppressed/
    );
  });

  it('rejects any findings, missing traversal stats, or failed actions', () => {
    const withFinding = makePassingReport();
    withFinding.findings = [{ severity: 'info', title: 'Console warning' }];
    expect(() => verifyButtonmashResult(withFinding, 0)).toThrow(/All findings/);

    const noPages = makePassingReport();
    noPages.stats.pagesVisited = 0;
    expect(() => verifyButtonmashResult(noPages, 0)).toThrow(/No pagesVisited evidence/);

    const failedAction = makePassingReport();
    failedAction.actions[1] = {
      index: 1,
      kind: 'click',
      url: 'http://127.0.0.1:58080/cases',
      error: 'timeout',
    };
    expect(() => verifyButtonmashResult(failedAction, 0)).toThrow(/Failed actions cannot pass/);
  });

  it('accepts verified guardrail audit records and rejects unverified ones', () => {
    const withValidAudit = {
      ...makePassingReport(),
      auditRecords: [
        {
          kind: 'guardrail',
          severity: 'info',
          detail: 'skipped destructive control (verb:sign out): Sign out',
        },
        {
          kind: 'guardrail',
          severity: 'info',
          detail: 'skipped form (auth/login form): Save sink',
        },
      ],
    };
    expect(() => verifyButtonmashResult(withValidAudit, 0)).not.toThrow();

    const withFakeAudit = {
      ...makePassingReport(),
      auditRecords: [
        {
          kind: 'console-warning',
          severity: 'info',
          detail: 'Warning: React hydration mismatch',
        },
      ],
    };
    expect(() => verifyButtonmashResult(withFakeAudit, 0)).toThrow(/Unverified audit record/);
  });
});

describe('patchButtonmashCli', () => {
  const cli = patchButtonmashCli(
    readFileSync(new URL('../node_modules/buttonmash/dist/cli.js', import.meta.url), 'utf8')
  );
  const source = /^async function fillField\(.*?^}$/ms.exec(cli)?.[0];

  async function filled(
    field: { kind: string; placeholder: string; required?: boolean },
    refused: boolean
  ) {
    const values: string[] = [];
    const canaries: string[] = [];
    const fillField = vm.runInNewContext(`(${source ?? ''})`, {
      locate: () => ({
        evaluate: () => Promise.resolve(refused),
        fill: (value: string) => Promise.resolve(void values.push(value)),
      }),
      valueForField: () => ({ value: 'Seed 1', canary: 'cnry00000000zz' }),
      addCanary: (_state: unknown, canary: string) => canaries.push(canary),
    }) as (ctx: unknown, field: unknown, attempt: number) => Promise<boolean>;
    const cfg = { budget: { interactionTimeoutMs: 1 }, explore: { forms: { maxRetries: 2 } } };
    for (const attempt of [0, 1, 2]) expect(await fillField({ cfg }, field, attempt)).toBe(true);
    return { values, canaries: canaries.length };
  }

  it('gives a refused text field its own example, on the last try only', async () => {
    const field = { kind: 'text', placeholder: 'CVE-2026-90001' };
    expect(await filled(field, true)).toEqual({
      values: ['Seed 1', 'Seed 1', 'CVE-2026-90001'],
      canaries: 2,
    });
  });

  it('leaves a refused optional field without an example empty, on the last try only', async () => {
    const emptied = { values: ['Seed 1', 'Seed 1', ''], canaries: 2 };
    expect(await filled({ kind: 'textarea', placeholder: '' }, true)).toEqual(emptied);
  });

  it('keeps generated values for a field that was accepted, is required without an example or is not text', async () => {
    const generated = { values: ['Seed 1', 'Seed 1', 'Seed 1'], canaries: 3 };
    expect(await filled({ kind: 'text', placeholder: 'SEC' }, false)).toEqual(generated);
    expect(await filled({ kind: 'textarea', placeholder: '' }, false)).toEqual(generated);
    expect(await filled({ kind: 'text', placeholder: '', required: true }, true)).toEqual(
      generated
    );
    expect(await filled({ kind: 'number', placeholder: '5' }, true)).toEqual(generated);
  });
});
