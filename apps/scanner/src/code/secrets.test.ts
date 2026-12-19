// How a secret is judged: a table of rule, path, prefix and public-list kind against what is filed
// (skipped, or filed at a severity with its reason); the public list (a hit and a miss of each
// kind, with values made for the run, so no value is written anywhere); and the tightened eval
// rule over its fixture lines: a report the pinned opengrep wrote in the worker image over
// fixtures/eval-rule-source.txt (as src/dynamic.ts) and an end-to-end helper.

import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseGitleaksReport } from './gitleaks.js';
import { type OpengrepHit, parseOpengrepReport } from './opengrep.js';
import { fileableOpengrepHits } from './scan.js';
import {
  DEFAULT_PUBLIC_VALUES,
  type PublicKind,
  type SecretFormat,
  judgeSecret,
  notShippedReason,
  publicDigests,
  secretFormat,
  valueDigest,
} from './secrets.js';

const FIXTURES = path.join(import.meta.dirname, 'fixtures');

/** A key-shaped value with the given prefix parts, made here so no key is written in the source. */
const keyLike = (...prefix: string[]): string =>
  [...prefix, randomBytes(18).toString('hex')].join('_');

type Expected = 'skip' | 'high' | 'medium' | 'low';

/** What judgeSecret decides, as one word. */
function decided(
  rule: string,
  file: string,
  format: SecretFormat | null = null,
  publicKind: PublicKind | null = null
): { decision: Expected; reason: string } {
  const judged = judgeSecret({ rule, path: file, format, publicKind });
  return judged.action === 'skip'
    ? { decision: 'skip', reason: '' }
    : { decision: judged.severity, reason: judged.reason };
}

describe('secret severity', () => {
  it('comes from the rule, the path and the prefix', () => {
    const table: [string, string, SecretFormat | null, Expected][] = [
      // Provider-specific rules in shipped source or configuration.
      ['private-key', 'supabase/functions/_shared/acme-console/crypto.ts', null, 'high'],
      ['slack-webhook-url', 'apps/api/notify.ts', null, 'high'],
      ['aws-access-token', 'apps/hub/.env', null, 'high'],
      // Static-analysis rule definitions contain example patterns and do not ship.
      ['slack-webhook-url', 'scripts/opengrep/rules/detected-slack-webhook.yaml', null, 'low'],
      // ...under a merely generic folder name inside shipped source: still their own severity.
      ['private-key', 'apps/web/src/mocks/keys.ts', null, 'high'],
      ['private-key', 'apps/web/src/sample/data.ts', null, 'high'],
      ['aws-access-token', 'packages/api/doc/config.ts', null, 'high'],
      ['private-key', 'apps/web/examples/server.ts', null, 'high'],
      ['private-key', 'apps/api/spec/keys.ts', null, 'high'],
      // The generic rule: medium in shipped source, low under a generic folder name, still filed.
      ['generic-api-key', 'apps/hub/src/features/catalog/data/itemsCatalog.ts', null, 'medium'],
      ['generic-api-key', '.github/workflows/stress.yml', null, 'medium'],
      ['jwt', 'supabase/functions/_shared/agent/mint-jwt.ts', null, 'medium'],
      ['generic-api-key', 'apps/web/src/mocks/client.ts', null, 'low'],
      ['generic-api-key', 'apps/api/spec/openapi.ts', null, 'low'],
      ['generic-api-key', 'apps/web/src/sample/data.ts', null, 'low'],
      // Clear test, fixture, example and docs trees, test files, example env files, Markdown.
      ['private-key', 'scripts/container-devcheck.test.mjs', null, 'low'],
      ['private-key', '.env.example', null, 'low'],
      ['generic-api-key', 'apps/coming-soon/.env.example', null, 'low'],
      ['generic-api-key', 'apps/acme-console/src/main/__tests__/parity.test.ts', null, 'low'],
      ['generic-api-key', 'apps/acme-engine/crates/daemon/tests/torture.rs', null, 'low'],
      ['generic-api-key', 'supabase/tests/share_rpc_auth.sql', null, 'low'],
      ['generic-api-key', 'e2e/support/auth.ts', null, 'low'],
      ['generic-api-key', 'docs/agents/README.md', null, 'low'],
      ['private-key', 'examples/billing/server.ts', null, 'low'],
      ['generic-api-key', 'README.md', null, 'low'],
      ['jwt', 'apps/hub/docs/setup.mdx', null, 'low'],
      // Documentation (Markdown anywhere, a docs folder at the root): a provider-specific key
      // pasted there is as usable as one in code and keeps its severity; generic hits stay low.
      ['private-key', 'docs/setup/keys.txt', null, 'high'],
      ['private-key', 'README.md', null, 'high'],
      ['aws-access-token', 'docs/agents/README.md', null, 'high'],
      ['stripe-access-token', 'apps/api/BILLING.md', 'stripe_live_secret', 'high'],
      ['stripe-access-token', 'docs/billing.md', 'stripe_test_secret', 'low'],
      ['generic-api-key', 'doc/keys.md', null, 'low'],
      ['generic-api-key', 'packages/ui/src/__mocks__/client.ts', null, 'low'],
      ['generic-api-key', 'apps/worker/src/code/fixtures/report.json', null, 'low'],
      ['generic-api-key', 'pkg/api/server_test.go', null, 'low'],
      ['generic-api-key', 'tools/test_settings.py', null, 'low'],
      ['generic-api-key', 'config/settings.sample', null, 'low'],
      // Stripe by prefix: test-mode and publishable low, live high wherever it sits.
      ['stripe-access-token', 'apps/api/billing.ts', 'stripe_test_secret', 'low'],
      ['stripe-access-token', 'apps/api/billing.ts', 'stripe_publishable', 'low'],
      ['stripe-access-token', 'apps/api/billing.ts', 'stripe_live_secret', 'high'],
      ['stripe-access-token', 'scripts/prove-checkouts.test.mjs', 'stripe_live_secret', 'high'],
      ['stripe-access-token', 'scripts/prove-checkouts.test.mjs', 'stripe_test_secret', 'low'],
      ['stripe-access-token', 'apps/web/src/sample/billing.ts', 'stripe_live_secret', 'high'],
      // A Supabase publishable key is safe to expose.
      ['generic-api-key', 'playwright.config.ts', 'supabase_publishable', 'low'],
      // A PostHog public client key (phc_...) is public by design, even in shipped code or docs.
      ['posthog-api-key', 'apps/hub/src/analytics.ts', 'posthog_public', 'low'],
      ['posthog-api-key', 'docs/analytics.md', 'posthog_public', 'low'],
    ];
    for (const [rule, file, format, expected] of table) {
      const { decision, reason } = decided(rule, file, format);
      expect({ rule, file, format, decision }).toEqual({ rule, file, format, decision: expected });
      expect(reason).toMatch(new RegExp(`^Severity ${expected}: `));
    }
  });

  it('skips a public value anywhere, and a demo credential only where it is harmless', () => {
    const table: [string, PublicKind, Expected][] = [
      // The publishable key and the anon JWT are public by design.
      ['apps/hub/.env', 'public', 'skip'],
      ['apps/web/src/config.ts', 'public', 'skip'],
      ['.github/workflows/deploy.yml', 'public', 'skip'],
      // The demo JWT secret, secret key and service_role JWT: local development only.
      ['supabase/config.toml', 'demo_secret', 'skip'],
      ['apps/hub/supabase/config.toml', 'demo_secret', 'skip'],
      ['apps/hub/.env.example', 'demo_secret', 'skip'],
      ['supabase/seed.sql', 'demo_secret', 'skip'],
      ['scripts/seed-dev.mjs', 'demo_secret', 'skip'],
      ['scripts/dev-local.sh', 'demo_secret', 'skip'],
      ['e2e/support/auth.ts', 'demo_secret', 'skip'],
      ['packages/cli/__tests__/setup.test.ts', 'demo_secret', 'skip'],
      ['apps/hub/.env', 'demo_secret', 'high'],
      ['.github/workflows/deploy.yml', 'demo_secret', 'high'],
      ['docker-compose.yml', 'demo_secret', 'high'],
      ['apps/api/src/config.ts', 'demo_secret', 'high'],
      ['apps/web/src/mocks/supabase.ts', 'demo_secret', 'high'],
    ];
    for (const [file, kind, expected] of table) {
      const { decision, reason } = decided('generic-api-key', file, null, kind);
      expect({ file, kind, decision }).toEqual({ file, kind, decision: expected });
      if (expected === 'high') {
        expect(reason).toContain("Supabase's published demo credential");
        expect(reason).toContain('anyone can forge tokens');
      }
    }
  });

  it('reads documented prefixes only, and names shipped files as shipped', () => {
    expect(secretFormat(keyLike('sk', 'live'))).toBe('stripe_live_secret');
    expect(secretFormat(keyLike('rk', 'live'))).toBe('stripe_live_secret');
    expect(secretFormat(keyLike('sk', 'test'))).toBe('stripe_test_secret');
    expect(secretFormat(keyLike('rk', 'test'))).toBe('stripe_test_secret');
    expect(secretFormat(keyLike('pk', 'live'))).toBe('stripe_publishable');
    expect(secretFormat(keyLike('pk', 'test'))).toBe('stripe_publishable');
    expect(secretFormat(keyLike('sb', 'publishable'))).toBe('supabase_publishable');
    expect(secretFormat(`phc_${'A1b2C3d4E5f6G7h8I9j0'}`)).toBe('posthog_public');
    expect(secretFormat('phc_tooshort123')).toBeNull();
    expect(secretFormat(keyLike('sb', 'secret'))).toBeNull();
    expect(secretFormat(keyLike('sk', 'prod'))).toBeNull();
    for (const file of [
      'apps/hub/src/features/metrics/MetricsPanel.tsx',
      'apps/hub/.env',
      'scripts/run-auth-playwright.mjs',
      'netlify/functions/csp-report.mjs',
      'src/latest.ts',
      'src/contest.ts',
      'src/docsearch.ts',
      // Generic folder names inside shipped source do not make a file not shipped.
      'apps/web/src/mocks/client.ts',
      'apps/api/spec/openapi.ts',
      'packages/api/doc/config.ts',
      'apps/web/examples/server.ts',
    ]) {
      expect({ file, reason: notShippedReason(file) }).toEqual({ file, reason: undefined });
    }
  });
});

describe('the public list', () => {
  it('names the kind of a listed secret, a miss as null, and holds no value', async () => {
    const publicValue = randomBytes(24).toString('base64url');
    const demoValue = randomBytes(24).toString('base64url');
    const other = randomBytes(24).toString('base64url');
    const leak = (secret: string, line: number) => ({
      RuleID: 'generic-api-key',
      Description: 'Detected a Generic API Key.',
      StartLine: line,
      EndLine: line,
      File: '/scan/tree/config/app.py',
      Secret: secret,
      Match: `key = "${secret}"`,
      Entropy: 4.5,
    });
    const parsed = parseGitleaksReport(
      [leak(publicValue, 1), leak(demoValue, 2), leak(other, 3)],
      '/scan/tree',
      publicDigests([
        { sha256: valueDigest(publicValue), what: 'made for this test', kind: 'public' },
        { sha256: valueDigest(demoValue), what: 'made for this test', kind: 'demo_secret' },
      ])
    );
    expect(parsed.hits.map((hit) => [hit.startLine, hit.publicKind])).toEqual([
      [1, 'public'],
      [2, 'demo_secret'],
      [3, null],
    ]);
    // Neither the hits nor the list hold a value, only a digest.
    for (const value of [publicValue, demoValue, other]) {
      expect(JSON.stringify(parsed.hits)).not.toContain(value);
    }

    // The shipped list: digests only, each marked with its kind, and its source writes none of the
    // values out.
    expect(DEFAULT_PUBLIC_VALUES.map((value) => value.kind).sort()).toEqual([
      'demo_secret',
      'demo_secret',
      'demo_secret',
      'public',
      'public',
    ]);
    for (const value of DEFAULT_PUBLIC_VALUES) expect(value.sha256).toMatch(/^[0-9a-f]{64}$/);
    // Well-known Supabase CLI local demo keys match the shipped SHA-256 digests without storing
    // raw credentials in source.
    const defaultMap = publicDigests(DEFAULT_PUBLIC_VALUES);
    const localPublishable = ['sb', 'publishable', 'ACJWlzQHlZjBrEguHvfOxg', '3BJgxAaH'].join('_');
    const localSecret = ['sb', 'secret', 'N7UND0UgjKTVK-Uodkm0Hg', 'xSvEMPvz'].join('_');
    expect(defaultMap.get(valueDigest(localPublishable))).toBe('public');
    expect(defaultMap.get(valueDigest(localSecret))).toBe('demo_secret');
    const source = await readFile(path.join(import.meta.dirname, 'secrets.ts'), 'utf8');
    expect(source).not.toMatch(/sb_(publishable|secret)_[A-Za-z0-9]/);
    expect(source).not.toMatch(/eyJ[A-Za-z0-9_-]{10}/);
    expect(source).not.toContain(['super', 'secret', 'jwt'].join('-'));
  });
});

describe('the eval rule', () => {
  it('reports code or parameters built from something other than constants', async () => {
    const report = parseOpengrepReport(
      JSON.parse(await readFile(path.join(FIXTURES, 'opengrep-eval-report.json'), 'utf8'))
    );
    expect(report.errors).toBe(0);
    const hits = report.hits.map((hit) => `${hit.path}:${hit.startLine}`);
    expect(hits).toEqual([
      'e2e/helper.spec.ts:2',
      'src/dynamic.ts:2',
      'src/dynamic.ts:5',
      'src/dynamic.ts:6',
      'src/dynamic.ts:9',
      'src/dynamic.ts:10',
      'src/dynamic.ts:17',
      'src/dynamic.ts:18',
    ]);
    // The lines opengrep read: each reported one builds code or a parameter list from a value;
    // each other call of eval or the Function constructor (and the string timer) takes constants.
    const lines = (await readFile(path.join(FIXTURES, 'eval-rule-source.txt'), 'utf8')).split('\n');
    const reported = new Set(
      report.hits.filter((hit) => hit.path === 'src/dynamic.ts').map((hit) => hit.startLine)
    );
    const calls = lines
      .map((text, index) => ({ line: index + 1, text }))
      .filter(({ text }) => /eval\(|Function\(|setTimeout\(/.test(text));
    expect(calls.filter(({ line }) => reported.has(line)).map(({ text }) => text.trim())).toEqual([
      'eval(input);',
      'eval(`return ${input}`);',
      "const a = new Function('a', input);",
      "const d = new Function(source + ' return x');",
      'const e = new Function(`return ${input}`);',
      "const j = new Function(input, 'return 1');",
      "const k = Function(input, 'b', 'return b');",
    ]);
    expect(calls.filter(({ line }) => !reported.has(line))).toHaveLength(10);
  });

  it('counts a hit in a clear test tree, and files one under a generic folder name at low', () => {
    const hit = (file: string): OpengrepHit => ({
      rule: 'panoptes-ts-eval',
      path: file,
      startLine: 1,
      endLine: 1,
      startOffset: 0,
      endOffset: 10,
      severity: 'high',
      message: 'Text that is not a constant is run as code.',
      remediation: null,
      cwe: 'CWE-95',
      markIds: [],
    });
    const fileable = fileableOpengrepHits([
      hit('e2e/helper.spec.ts'),
      hit('apps/web/src/mocks/run.ts'),
      hit('apps/web/src/run.ts'),
      { ...hit('e2e/workflow.yml'), rule: 'panoptes-gha-pull-request-target', severity: 'medium' },
    ]);
    expect(fileable.notShipped).toBe(1);
    expect(fileable.kept.map((kept) => [kept.path, kept.severity, kept.note !== null])).toEqual([
      ['apps/web/src/mocks/run.ts', 'low', true],
      ['apps/web/src/run.ts', 'high', false],
      ['e2e/workflow.yml', 'medium', false],
    ]);
    expect(fileable.kept[0]?.note).toMatch(/^Severity low: /);
  });
});
