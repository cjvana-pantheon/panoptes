// Each toxic combination over the seeded code corpus (corpus.ts): the case it must find and the one
// it must not; and the paths' scores, steps and the lowering by a reviewed mark.

import { type ChainRecord, computeChains } from '@panoptes/capabilities';
import { describe, expect, it } from 'vitest';
import { runChecks } from '../code/checks/platform.js';
import type { MigrationModel } from '../code/checks/migrations.js';
import { GRAPH_CORPUS_FILES, GRAPH_CORPUS_FINDINGS, GRAPH_CORPUS_INVENTORY } from './corpus.js';
import { extractGraph } from './extract.js';

async function corpusChains(): Promise<ChainRecord[]> {
  const paths = Object.keys(GRAPH_CORPUS_FILES);
  const read = (file: string): Promise<string | undefined> =>
    Promise.resolve(GRAPH_CORPUS_FILES[file]);
  const models: MigrationModel[] = [];
  await runChecks({ paths, read, models });
  const graph = await extractGraph({
    paths,
    read,
    models,
    inventory: GRAPH_CORPUS_INVENTORY,
    domains: ['example.org'],
  });
  return computeChains({ nodes: graph.nodes, edges: graph.edges, findings: GRAPH_CORPUS_FINDINGS })
    .chains;
}

const combos = (chains: ChainRecord[], rule: string): ChainRecord[] =>
  chains.filter((chain) => chain.kind === 'combination' && chain.rule === rule);
const through = (chains: ChainRecord[], natural: string): boolean =>
  chains.some((chain) => chain.nodes.includes(natural));

describe('toxic combinations over the seeded corpus', () => {
  it('anon-definer-writes-target: finds the anonymous definer that writes billing', async () => {
    const found = combos(await corpusChains(), 'anon-definer-writes-target');
    expect(through(found, 'function:public.add_credit')).toBe(true);
    expect(found.find((c) => c.nodes.includes('function:public.add_credit'))?.target).toBe(
      'table:public.billing_accounts'
    );
    // Not found: a caller check, and a function anon may not execute.
    expect(through(found, 'function:public.add_credit_checked')).toBe(false);
    expect(through(found, 'function:public.close_account')).toBe(false);
  });

  it('jwt-off-service-role-target: finds open-hook, not stripe-hook or a JWT-checked one', async () => {
    const found = combos(await corpusChains(), 'jwt-off-service-role-target');
    expect(through(found, 'edge_function:open-hook')).toBe(true);
    expect(through(found, 'edge_function:stripe-hook')).toBe(false);
    expect(through(found, 'edge_function:signed-in')).toBe(false);
  });

  it('target-table-exposed: finds api_keys (RLS off), not user_tokens or a plain table', async () => {
    const found = combos(await corpusChains(), 'target-table-exposed');
    expect(found.map((c) => c.target)).toContain('table:public.api_keys');
    expect(found.map((c) => c.target)).not.toContain('table:public.user_tokens');
    expect(found.map((c) => c.target)).not.toContain('table:public.notes');
  });

  it('contributor-workflow-secret: finds the pull_request_target workflow, not pull_request', async () => {
    const found = combos(await corpusChains(), 'contributor-workflow-secret');
    expect(through(found, 'workflow:.github/workflows/pr-target.yml')).toBe(true);
    expect(
      found.find((c) => c.nodes.includes('workflow:.github/workflows/pr-target.yml'))?.target
    ).toBe('secret:NETLIFY_AUTH_TOKEN');
    expect(through(found, 'workflow:.github/workflows/pr.yml')).toBe(false);
    // workflow_run, holding a secret of no deploy or provider class.
    expect(through(found, 'workflow:.github/workflows/run.yml')).toBe(false);
  });

  it('exploited-dependency-sensitive-app: finds the malicious package in the payment app only', async () => {
    const found = combos(await corpusChains(), 'exploited-dependency-sensitive-app');
    expect(found.map((c) => `${c.nodes[1] ?? ''} ${c.target}`)).toEqual([
      'package:npm:evil-pkg app:apps/pay',
    ]);
  });

  it('tree-secret-is-workflow-secret: finds the open one, not another name or a false positive', async () => {
    const found = combos(await corpusChains(), 'tree-secret-is-workflow-secret');
    expect(found.map((c) => c.target)).toEqual(['secret:NETLIFY_AUTH_TOKEN']);
    const ids = found.flatMap((c) => c.steps.flatMap((step) => step.finding_ids));
    expect(ids).toContain('00000000-0000-4000-8000-0000000000a4');
    expect(ids).not.toContain('00000000-0000-4000-8000-0000000000a6');
  });
});

describe('tree-secret-is-workflow-secret on a test value (phase 6B, Part 0)', () => {
  // The first live run rated critical one secret finding the scanner rated low, in a test file,
  // 18 characters long, whose variable has the name of a workflow secret.
  const graphWith = (severity: string, path: string) =>
    computeChains({
      nodes: [
        { natural: 'entry:repository_reader', kind: 'entry', label: 'Anyone', attrs: {} },
        {
          natural: 'workflow:.github/workflows/deploy.yml',
          kind: 'workflow',
          label: 'deploy',
          attrs: {},
        },
        {
          natural: 'secret:SIGNING_KEY',
          kind: 'secret',
          label: 'SIGNING_KEY',
          attrs: { class: 'signing' },
          target: { value: 10, reason: 'signs releases' },
        },
      ],
      edges: [
        {
          kind: 'holds',
          from: 'workflow:.github/workflows/deploy.yml',
          to: 'secret:SIGNING_KEY',
          strength: 1,
          inferred: false,
          evidence: { path: '.github/workflows/deploy.yml', line: 9 },
          attrs: {},
        },
      ],
      findings: [
        {
          id: '00000000-0000-4000-8000-0000000000b1',
          source: 'scanner',
          rule_id: 'gitleaks:generic-api-key',
          status: 'open',
          severity,
          title: 'A generic-api-key secret is in the tree',
          evidence: { path, start_line: 4, variable: 'SIGNING_KEY' },
          location: { path, start_line: 4 },
        },
      ],
    }).chains.filter((chain) => chain.rule === 'tree-secret-is-workflow-secret');

  it('stays as rated for a value outside tests that the scanner did not rate low', () => {
    expect(graphWith('high', 'scripts/release.env').map((c) => [c.severity, c.lowered])).toEqual([
      ['critical', null],
    ]);
  });

  it('is low for a value in a test, fixture or example path, and says why', () => {
    for (const path of [
      'src/release.test.ts',
      'tests/keys.ts',
      'packages/a/fixtures/env.json',
      'examples/deploy.sh',
      '.env.example',
    ]) {
      const [chain] = graphWith('high', path);
      expect(chain?.severity, path).toBe('low');
      expect(chain?.lowered, path).toBe(
        'the value is in a test, fixture or example path, so it is likely not the real secret'
      );
    }
  });

  it('is low for a value the scanner rated low, and says why', () => {
    const [chain] = graphWith('low', 'scripts/release.env');
    expect(chain?.severity).toBe('low');
    expect(chain?.lowered).toBe('the scanner rated this value low');
  });
});

describe('paths', () => {
  it('scores a path by its weakest step and its target, with readable steps', async () => {
    const chains = await corpusChains();
    const path = chains.find(
      (c) =>
        c.kind === 'path' &&
        c.entry === 'entry:anonymous' &&
        c.target === 'table:public.api_keys' &&
        c.nodes.length === 3
    );
    expect(path?.nodes).toEqual(['entry:anonymous', 'role:anon', 'table:public.api_keys']);
    // Default privileges (0.8) on a table holding keys (9).
    expect(path?.score).toBeCloseTo(7.2, 5);
    expect(path?.severity).toBe('high');
    expect(path?.steps.map((step) => step.text)).toEqual([
      'An anonymous visitor uses the anon role.',
      'anon may read public.api_keys: granted by default privileges, row-level security off.',
      'public.api_keys holds keys, tokens or secrets.',
    ]);
    expect(path?.steps[1]?.evidence?.path).toBe('supabase/migrations/20260101000000_init.sql');
    expect(path?.steps[1]?.evidence?.line).toBe(8);
  });

  it('lowers a path through a step a reviewed mark covers, and says why', async () => {
    const chains = await corpusChains();
    // The grant to anon is marked; authenticated holds EXECUTE by default, unmarked.
    const marked = chains.find(
      (c) =>
        c.kind === 'path' &&
        c.nodes.includes('role:anon') &&
        c.nodes.includes('function:public.open_share')
    );
    expect(marked?.lowered).toBe('share links open without signing in');
    expect(marked?.severity).toBe('low');
    const unmarked = chains.find(
      (c) => c.kind === 'path' && c.nodes.includes('function:public.add_credit')
    );
    expect(unmarked?.lowered).toBeNull();
    expect(unmarked?.severity).toBe('high');
  });

  it('never follows a guarded step: no path reaches user_tokens through its conditional policy', async () => {
    const chains = await corpusChains();
    expect(chains.some((c) => c.kind === 'path' && c.target === 'table:public.user_tokens')).toBe(
      false
    );
  });
});
