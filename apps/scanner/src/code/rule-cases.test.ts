// The platform's opengrep rules over their cases. fixtures/rule-cases/ holds source files kept as
// .txt (so neither tsc nor ESLint reads them), each scanned at the path casePath gives, with
// `ruleid:` comments naming the rules that must report the next line and `ok:` comments naming the
// rules that must not. fixtures/opengrep-rule-cases-report.json is the report the pinned opengrep
// wrote in the worker image over those files, with the code scan's own arguments (opengrepArgs) and
// the rules in rules/opengrep; it is written again whenever a rule or a case changes.

import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { CHECKS } from './checks/platform.js';
import { parseOpengrepReport } from './opengrep.js';

const CASES = path.join(import.meta.dirname, 'fixtures', 'rule-cases');
const REPORT = path.join(import.meta.dirname, 'fixtures', 'opengrep-rule-cases-report.json');

/** Where a case file is scanned: workflows under .github/workflows, everything else under src. */
function casePath(file: string): string {
  const name = file.replace(/\.txt$/, '');
  return /\.ya?ml$/.test(name) ? `.github/workflows/${name}` : `src/${name}`;
}

const ANNOTATION = /^\s*(?:\/\/|#)\s*(ruleid|ok):\s*(.+?)\s*$/;

interface Expectation {
  kind: 'ruleid' | 'ok';
  rule: string;
  at: string;
}

async function expectations(): Promise<Expectation[]> {
  const found: Expectation[] = [];
  for (const file of (await readdir(CASES)).filter((name) => name.endsWith('.txt')).sort()) {
    const lines = (await readFile(path.join(CASES, file), 'utf8')).split('\n');
    lines.forEach((text, index) => {
      const match = ANNOTATION.exec(text);
      if (match?.[1] === undefined || match[2] === undefined) return;
      const kind = match[1] === 'ruleid' ? 'ruleid' : 'ok';
      for (const rule of match[2].split(/[\s,]+/).filter((id) => id !== '')) {
        // The next line, 1-based: the comment is at index, the line it names at index + 1.
        found.push({ kind, rule, at: `${casePath(file)}:${index + 2}` });
      }
    });
  }
  return found;
}

describe('the rule ids marks may name', () => {
  it('maps every Aikido id the acme marks use to a rule or a check', async () => {
    const rulesDir = path.join(import.meta.dirname, '..', '..', '..', '..', 'rules', 'opengrep');
    const mapped = new Set<string>();
    for (const file of (await readdir(rulesDir)).filter((name) => name.endsWith('.yaml'))) {
      const parsed = z
        .object({
          rules: z.array(
            z.object({ metadata: z.object({ mark_ids: z.array(z.string()).optional() }) })
          ),
        })
        .parse(parse(await readFile(path.join(rulesDir, file), 'utf8')));
      for (const rule of parsed.rules)
        for (const id of rule.metadata.mark_ids ?? []) mapped.add(id);
    }
    for (const check of Object.values(CHECKS)) for (const id of check.markIds ?? []) mapped.add(id);
    for (const id of [
      'AIK_supabase_sdk_storage_path_traversal',
      'AIK_ts_node_timing_attack',
      'AIK_js_xss_location',
      'AIK_ts_generic_path_traversal',
      'AIK_js_ssrf',
      'AIK_react-dangerouslysetinnerhtml',
      'AIK_ts_sql_injection_template_literal',
      'AIK_node_sqli_injection',
      'AIK_yaml_github-workflow-pull-request-target',
      'AIK_yaml_github-workflow-binary-integrity-check-missing',
    ]) {
      expect({ id, mapped: mapped.has(id) }).toEqual({ id, mapped: true });
    }
  });
});

describe('the opengrep rules over their cases', () => {
  it('report every ruleid line and no ok line, and nothing else for the rules they name', async () => {
    const report = parseOpengrepReport(JSON.parse(await readFile(REPORT, 'utf8')));
    expect(report.errors).toBe(0);
    expect(report.malformed).toBe(0);
    const expected = await expectations();
    const rules = new Set(expected.map((item) => item.rule));
    const reported = report.hits
      .filter((hit) => rules.has(hit.rule))
      .map((hit) => `${hit.rule} ${hit.path}:${hit.startLine}`);
    const wanted = expected
      .filter((item) => item.kind === 'ruleid')
      .map((item) => `${item.rule} ${item.at}`);
    expect([...new Set(reported)].sort()).toEqual([...new Set(wanted)].sort());
    for (const item of expected.filter((entry) => entry.kind === 'ok')) {
      expect(reported).not.toContain(`${item.rule} ${item.at}`);
    }
    // The report carries each rule's mark ids from its metadata.
    expect(report.hits.find((hit) => hit.rule === 'panoptes-ts-ssrf')?.markIds).toEqual([
      'AIK_js_ssrf',
    ]);
    // Every rule has at least one case of each kind.
    for (const rule of rules) {
      expect(expected.some((item) => item.rule === rule && item.kind === 'ruleid')).toBe(true);
      expect(expected.some((item) => item.rule === rule && item.kind === 'ok')).toBe(true);
    }
  });
});
