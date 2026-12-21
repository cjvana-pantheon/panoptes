// What becomes of a secret gitleaks found, from what it is and where it sits, and the values the
// platform knows to be public by design. Decided from common application patterns,
// where every hit was filed high and most were test fixtures, catalogue data or local defaults.
//
// Where a file sits (pathTier):
// - a clear test, fixture, example or docs tree, a test file, an example env file or Markdown does
//   not ship: a secret there is low, and a shipped-only opengrep rule's hit there is counted;
// - a folder with a merely generic name (mock, sample, spec, doc, example below the root) inside
//   shipped source says little: a generic-rule secret there is low, still filed, with the reason;
//   a provider-specific rule keeps its severity.
// A secret's severity (judgeSecret), in order:
// - a Stripe live secret or restricted key is high wherever it sits: its prefix says it is live;
// - in a clear not-shipped tree, low, except that a provider-specific rule's hit in documentation
//   (Markdown anywhere, a docs folder at the root) keeps its severity: people copy from docs;
// - a Stripe test-mode (sandbox) or publishable key, and a Supabase publishable key, low: Stripe's
//   and Supabase's documentation say so of those prefixes;
// - gitleaks' generic rules, which no provider stands behind, medium (low under a generic folder);
// - any other rule (a private key, a cloud key) high.
// The public list holds SHA-256 digests only, never a value; the parser hashes each secret and
// compares. A value public by design (the Supabase CLI's local publishable key and anon JWT) files
// nothing. The CLI's demo JWT secret, secret key and service_role JWT file nothing only in a
// not-shipped tree or local development configuration; anywhere else they are filed high, since
// anyone can forge tokens for a deployment that uses them.

import { createHash } from 'node:crypto';
import { isStaticAnalysisRulePath } from './classification.js';

/** The severities a secret is filed at. */
export type SecretSeverity = 'high' | 'medium' | 'low';

/** What a secret's own text says it is, where its prefix is documented. */
export type SecretFormat =
  | 'stripe_live_secret'
  | 'stripe_test_secret'
  | 'stripe_publishable'
  | 'supabase_publishable'
  | 'posthog_public';

/** The format of a secret by its documented prefix, or null when it has none the platform knows. */
export function secretFormat(secret: string): SecretFormat | null {
  // https://docs.stripe.com/keys: sandbox keys start pk_test_, rk_test_ and sk_test_; live mode
  // keys pk_live_, rk_live_ and sk_live_.
  if (/^(sk|rk)_live_/.test(secret)) return 'stripe_live_secret';
  if (/^(sk|rk)_test_/.test(secret)) return 'stripe_test_secret';
  if (/^pk_(live|test)_/.test(secret)) return 'stripe_publishable';
  // https://supabase.com/docs/guides/api/api-keys: a publishable key (sb_publishable_...) is
  // "safe to expose online", in source code included.
  if (secret.startsWith('sb_publishable_')) return 'supabase_publishable';
  // https://posthog.com/docs/api: project API keys (`phc_...`) are public client-side ingestion
  // keys intended to be embedded in browser and desktop bundles.
  if (/^phc_[A-Za-z0-9]{20,}$/.test(secret)) return 'posthog_public';
  return null;
}

/** gitleaks rules that match a shape, not a provider's key. */
export const GENERIC_SECRET_RULES: ReadonlySet<string> = new Set([
  'generic-api-key',
  'jwt',
  'jwt-base64',
]);

/** Folder names that mark a test or fixture tree at any depth: no shipped code uses these names. */
const TEST_TREES: ReadonlyMap<string, string> = new Map([
  ['test', 'a test'],
  ['tests', 'a test'],
  ['__tests__', 'a test'],
  ['e2e', 'an end-to-end test'],
  ['__mocks__', 'a mock'],
  ['fixtures', 'a fixture'],
  ['__fixtures__', 'a fixture'],
  ['testdata', 'a fixture'],
  ['.storybook', 'a storybook'],
  ['__stories__', 'a storybook'],
]);

/** Folder names that mark a not-shipped tree only at the repository's root. */
const ROOT_TREES: ReadonlyMap<string, string> = new Map([
  ['docs', 'a documentation'],
  ['doc', 'a documentation'],
  ['examples', 'an example'],
  ['example', 'an example'],
  ['samples', 'a sample'],
  ['sample', 'a sample'],
  ['spec', 'a test'],
  ['load-tests', 'a test'],
]);

/** Generic folder names that, below the root, may or may not hold shipped code. */
const GENERIC_FOLDERS: ReadonlyMap<string, string> = new Map([
  ['mock', 'a mock'],
  ['mocks', 'a mock'],
  ['fixture', 'a fixture'],
  ['sample', 'a sample'],
  ['samples', 'a sample'],
  ['example', 'an example'],
  ['examples', 'an example'],
  ['spec', 'a spec'],
  ['specs', 'a spec'],
  ['doc', 'a doc'],
  ['docs', 'a doc'],
]);

/**
 * Where a file sits: a clear not-shipped tree, a merely generic folder, or (undefined) shipped. A
 * not-shipped file that is documentation (Markdown anywhere, a docs folder at the root) says so:
 * a provider-specific secret pasted there keeps its severity (judgeSecret).
 */
export function pathTier(
  filePath: string
):
  | { tier: 'not_shipped'; reason: string; documentation: boolean }
  | { tier: 'generic'; reason: string }
  | undefined {
  const segments = filePath.split('/');
  const name = (segments.at(-1) ?? '').toLowerCase();
  const folders = segments.slice(0, -1).map((segment) => segment.toLowerCase());
  const notShipped = (what: string) => ({
    tier: 'not_shipped' as const,
    reason: `it is in ${what} file, which does not ship`,
    documentation: what === 'a documentation',
  });
  for (const folder of folders) {
    const what = TEST_TREES.get(folder);
    if (what !== undefined) return notShipped(what);
  }
  const root = folders[0] === undefined ? undefined : ROOT_TREES.get(folders[0]);
  if (root !== undefined) return notShipped(root);
  if (isStaticAnalysisRulePath(filePath)) {
    return notShipped('a static-analysis rule definition');
  }
  if (/\.(test|spec)\.[a-z0-9]+$/.test(name) || /_test\.[a-z0-9]+$/.test(name)) {
    return notShipped('a test');
  }
  if (/\.(stories|story)\.[a-z0-9]+$/.test(name)) return notShipped('a storybook');
  if (/^test_.*\.py$/.test(name)) return notShipped('a test');
  if (name.includes('.env') && /(^|\.)(example|sample|template|dist)$/.test(name)) {
    return notShipped('an example env');
  }
  if (/\.(example|sample|template)$/.test(name)) return notShipped('an example');
  if (/\.(md|mdx)$/.test(name)) return notShipped('a documentation');
  for (const folder of folders) {
    const what = GENERIC_FOLDERS.get(folder);
    if (what !== undefined) {
      return {
        tier: 'generic',
        reason: `it is under a folder named like ${what}, which may not ship`,
      };
    }
  }
  return undefined;
}

/** Why a file does not ship (`it is in a test file, ...`), or undefined unless it clearly does not. */
export function notShippedReason(filePath: string): string | undefined {
  const tier = pathTier(filePath);
  return tier?.tier === 'not_shipped' ? tier.reason : undefined;
}

/**
 * Local development configuration, where the Supabase CLI's demo credentials belong: a Supabase
 * project's config.toml, and a seed script or seed file (`seed.sql`, `seed-dev.mjs`, a `seeds`
 * folder). Example env files and test helpers are not-shipped trees already.
 */
export function isLocalDevConfig(filePath: string): boolean {
  const segments = filePath.toLowerCase().split('/');
  const name = segments.at(-1) ?? '';
  if (name === 'config.toml' && segments.at(-2) === 'supabase') return true;
  if (segments.slice(0, -1).some((folder) => folder === 'seed' || folder === 'seeds')) return true;
  if (/(^|[._-])dev-local([._-]|$)/.test(name)) return true;
  return /(^|[._-])seeds?([._-]|$)/.test(name);
}

/** How a value on the public list may be treated. */
export type PublicKind =
  /** Public by design (a publishable key, the anon JWT): skipped wherever it sits. */
  | 'public'
  /** A published demo credential that signs or bypasses: skipped only where it is harmless. */
  | 'demo_secret';

/** What a scan does with one secret: skip it, or file it at a severity with the reason. */
export type SecretJudgement =
  { action: 'skip' } | { action: 'file'; severity: SecretSeverity; reason: string };

/** What becomes of a secret, from its rule, its path, its prefix and its kind on the public list. */
export function judgeSecret(hit: {
  rule: string;
  path: string;
  format: SecretFormat | null;
  publicKind: PublicKind | null;
}): SecretJudgement {
  const tier = pathTier(hit.path);
  const file = (severity: SecretSeverity, reason: string): SecretJudgement => ({
    action: 'file',
    severity,
    reason: `Severity ${severity}: ${reason}.`,
  });
  if (hit.publicKind === 'public') return { action: 'skip' };
  if (hit.publicKind === 'demo_secret') {
    if (tier?.tier === 'not_shipped' || isLocalDevConfig(hit.path)) return { action: 'skip' };
    return file(
      'high',
      "it is Supabase's published demo credential (a default of the Supabase CLI's local " +
        'development stack), outside local development configuration: anyone can forge tokens ' +
        'for a deployment that uses it'
    );
  }
  if (hit.format === 'stripe_live_secret') {
    return file('high', 'its prefix marks a Stripe live-mode secret or restricted key');
  }
  // Documentation is read by people, who copy from it: only a generic rule's hit is lowered there.
  const providerInDocs =
    tier?.tier === 'not_shipped' && tier.documentation && !GENERIC_SECRET_RULES.has(hit.rule);
  if (tier?.tier === 'not_shipped' && !providerInDocs) return file('low', tier.reason);
  if (hit.format === 'stripe_test_secret' || hit.format === 'stripe_publishable') {
    return file('low', 'its prefix marks a Stripe test-mode (sandbox) or publishable key');
  }
  if (hit.format === 'supabase_publishable') {
    return file(
      'low',
      'its prefix marks a Supabase publishable key, which Supabase says is safe to expose'
    );
  }
  if (hit.format === 'posthog_public') {
    return file(
      'low',
      'its prefix marks a PostHog public client project key, which is public by design'
    );
  }
  if (GENERIC_SECRET_RULES.has(hit.rule)) {
    if (tier?.tier === 'generic') {
      return file('low', `gitleaks' generic rule matched, and ${tier.reason}`);
    }
    return file(
      'medium',
      "gitleaks' generic rule matched a value shaped like a key, in shipped source or " +
        'configuration; no provider-specific rule did'
    );
  }
  if (providerInDocs) {
    return file(
      'high',
      'a provider-specific rule matched, in documentation: a key pasted there works as well as ' +
        'one in code, so its severity is kept'
    );
  }
  return file('high', 'a provider-specific rule matched, in shipped source or configuration');
}

/** A value known to the platform, by its SHA-256 (hex), what it is and how it may be treated. */
export interface PublicValue {
  sha256: string;
  what: string;
  kind: PublicKind;
}

/**
 * The Supabase CLI's local development keys, which Supabase publishes (pkg/config/apikeys.go in
 * supabase/cli, the same at v2.50.0, v2.69.0 and develop: the JWT secret, the publishable and secret
 * keys, and the anon and service_role JWTs its generateJWT signs with that secret, iss
 * supabase-demo, exp 1983812996). Only their digests are kept here.
 */
export const DEFAULT_PUBLIC_VALUES: readonly PublicValue[] = Object.freeze([
  {
    sha256: 'a064b502e61d27e94b8717290e5e1b32e36720e9fbdf952ec81a84c07128cb37',
    what: 'Supabase CLI local JWT secret',
    kind: 'demo_secret',
  },
  {
    sha256: '9705102db0d5f99ee08daa19a73e510d9877a2a9add9369da247cbbe6c2a0140',
    what: 'Supabase CLI local publishable key',
    kind: 'public',
  },
  {
    sha256: 'c85debb55f2f204d868cc1552c42faa143b4c675f61363ab040dd50b5b5304cd',
    what: 'Supabase CLI local secret key',
    kind: 'demo_secret',
  },
  {
    sha256: 'bf1725a8f98bea37e88618702e725ba84bd8acdb2647c5e0ed638bfd685791cf',
    what: 'Supabase CLI local anon JWT',
    kind: 'public',
  },
  {
    sha256: '70541e07fd4f900b66e289f5be55c85f9bef1def4924a5b0c518c45ea1688c12',
    what: 'Supabase CLI local service_role JWT',
    kind: 'demo_secret',
  },
]);

/** The SHA-256 of a value, in hex, as the public list holds it. */
export function valueDigest(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** The digests of a public list and each one's kind, for the parser to compare against. */
export function publicDigests(values: readonly PublicValue[]): ReadonlyMap<string, PublicKind> {
  return new Map(values.map((value) => [value.sha256.toLowerCase(), value.kind]));
}
