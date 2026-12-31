// Rule-test comments (`ruleid:`, `ok:`) are the scanned repository's to write, so they leave a file
// out of a scan only where nothing ships: test and fixture paths, and examples or samples at the
// repository's root.

import { describe, expect, it } from 'vitest';
import { isStaticAnalysisRuleBuffer, isStaticAnalysisRuleTestContent } from './classification.js';

const COMMENTS = ['# ruleid: x', '// ruleid: x', '# ok: panoptes-ts-eval'];

function leftOut(file: string, comment: string): boolean {
  const text = `value = 1\n${comment}\n`;
  const byText = isStaticAnalysisRuleTestContent(file, text);
  expect(isStaticAnalysisRuleBuffer(file, Buffer.from(text)), file).toBe(byText);
  return byText;
}

describe('rule-test comments', () => {
  it.each([
    'src/server.ts',
    'config/settings.py',
    'infra/main.tf',
    '.env',
    'yarn.lock',
    'apps/web/examples/server.ts',
    'packages/samples/index.ts',
    'examples.ts',
    'my-examples/server.ts',
  ])('do not leave %s out', (file) => {
    for (const comment of COMMENTS) expect(leftOut(file, comment), comment).toBe(false);
  });

  it.each([
    'examples/eval_case.ts',
    'example/eval_case.ts',
    'samples/eval_case.py',
    './Samples/eval_case.py',
    'tests/rules/eval_case.py',
    'apps/web/src/eval.test.ts',
  ])('leave %s out', (file) => {
    for (const comment of COMMENTS) expect(leftOut(file, comment), comment).toBe(true);
  });
});
