// Shared deterministic path and content classification helpers used across Panoptes scanners
// to prevent non-shipped test fixtures and static-analysis rule definitions/examples from being
// counted as deployed clients, live endpoints, production crypto assets, or application code.

import path from 'node:path';

const MAX_CONTENT_INSPECT_BYTES = 64 * 1024;

/** Directory names that unambiguously hold tests, fixtures, mocks, or storybook examples. */
export const TEST_OR_FIXTURE_DIRS: ReadonlySet<string> = new Set([
  'test',
  'tests',
  '__tests__',
  'e2e',
  '__mocks__',
  'fixtures',
  '__fixtures__',
  'testdata',
  '.storybook',
  '__stories__',
  'stories',
  'load-tests',
]);

/** Root-level-only test directory names (below the root, `spec/` may hold OpenAPI specs). */
const ROOT_TEST_DIRS: ReadonlySet<string> = new Set(['spec']);

/** Directory names that hold OpenGrep/Semgrep rules or rule test cases at any depth. */
export const STATIC_ANALYSIS_RULE_DIRS: ReadonlySet<string> = new Set([
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
]);

/** Normalizes separators and strips leading `./` or `/` without throwing. */
export function normalizeClassificationPath(filePath: string): string {
  let normalized = filePath.replaceAll('\\', '/');
  while (normalized.startsWith('./')) normalized = normalized.slice(2);
  while (normalized.startsWith('/')) normalized = normalized.slice(1);
  return normalized;
}

function isWorkflowPathLower(lowerPath: string): boolean {
  return (
    (lowerPath.startsWith('.github/workflows/') || lowerPath.includes('/.github/workflows/')) &&
    (lowerPath.endsWith('.yml') || lowerPath.endsWith('.yaml'))
  );
}

function isProtectedInfraOrWorkflowLower(lowerPath: string): boolean {
  if (isWorkflowPathLower(lowerPath)) return true;
  if (lowerPath.startsWith('migrations/') || lowerPath.includes('/migrations/')) return true;
  if (lowerPath === 'supabase/config.toml' || lowerPath.endsWith('/supabase/config.toml')) {
    return true;
  }
  const base = path.posix.basename(lowerPath);
  if (
    base === 'netlify.toml' ||
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base.endsWith('.dockerfile') ||
    base === 'containerfile' ||
    base.startsWith('containerfile.') ||
    base.endsWith('.containerfile') ||
    /^(?:docker-)?compose(?:\.[a-z0-9_-]+)*\.ya?ml$/.test(base)
  ) {
    return true;
  }
  return false;
}

/**
 * Returns true when `filePath` is under a clear test, fixture, e2e, mock, or storybook tree,
 * or has a clear test/spec/story/mock/fixture filename suffix.
 */
export function isTestOrFixturePath(filePath: string): boolean {
  const lower = normalizeClassificationPath(filePath).toLowerCase();
  if (lower.length === 0) return false;
  const segments = lower.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) return false;
  const folders = segments.slice(0, -1);
  const name = segments[segments.length - 1] ?? '';

  for (const folder of folders) {
    if (TEST_OR_FIXTURE_DIRS.has(folder)) return true;
  }
  if (folders[0] !== undefined && ROOT_TEST_DIRS.has(folders[0])) return true;

  if (/\.(?:test|spec)\.[a-z0-9]+$/.test(name)) return true;
  if (/_test\.[a-z0-9]+$/.test(name)) return true;
  if (/^test_.*\.py$/.test(name)) return true;
  if (/\.(?:stories|story)\.[a-z0-9]+$/.test(name)) return true;
  if (/\.(?:mock|fixture)\.[a-z0-9]+$/.test(name)) return true;

  return false;
}

const MOCK_OR_TEST_HELPER_DIRS: ReadonlySet<string> = new Set([
  'mock',
  'mocks',
  '__mocks__',
  'stub',
  'stubs',
  '__stubs__',
  'fake',
  'fakes',
  '__fakes__',
  'test-helpers',
  'test_helpers',
  'test-utils',
  'test_utils',
  'testing',
]);

const MOCK_OR_TEST_HELPER_SUFFIX_RE =
  /(?:[._-](?:mock|mocks|stub|stubs|fake|fakes|fixture|fixtures)|(?:test[-_]?helper|test[-_]?util)s?)\.[a-z0-9]+$/i;
const MOCK_OR_TEST_HELPER_PREFIX_RE =
  /^(?:mock|fake|stub)(?:[-_.]|$)|^(?:mock|fake|stub)[A-Z]|^(?:test[-_]?helper|test[-_]?util|testHelper|testUtil)/;

/**
 * Returns true when `filePath` is a test, fixture, mock, stub, fake, or test-helper file
 * that should be excluded from production PQC/HNDL cryptographic inventory and scoring.
 */
export function isMockOrTestHelperPath(filePath: string): boolean {
  if (isTestOrFixturePath(filePath)) return true;
  const normalized = normalizeClassificationPath(filePath);
  if (normalized.length === 0) return false;
  const segments = normalized.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) return false;
  const folders = segments.slice(0, -1);
  const rawName = segments[segments.length - 1] ?? '';
  for (const folder of folders) {
    if (MOCK_OR_TEST_HELPER_DIRS.has(folder.toLowerCase())) return true;
  }
  if (MOCK_OR_TEST_HELPER_SUFFIX_RE.test(rawName)) return true;
  if (MOCK_OR_TEST_HELPER_PREFIX_RE.test(rawName)) return true;
  return false;
}

/**
 * Returns true when `filePath` sits inside a known OpenGrep/Semgrep rule or rule-case directory,
 * such as `.semgrep/`, `.opengrep/`, `rules/opengrep/`, `rules/semgrep/`, `opengrep-rules/`,
 * `semgrep-rules/`, `scripts/opengrep/rules/`, or `rule-cases/`.
 */
export function isStaticAnalysisRulePath(filePath: string): boolean {
  const lower = normalizeClassificationPath(filePath).toLowerCase();
  if (lower.length === 0) return false;
  const segments = lower.split('/').filter((s) => s.length > 0);
  const folders = segments.slice(0, -1);

  for (let i = 0; i < folders.length; i += 1) {
    const folder = folders[i] ?? '';
    if (STATIC_ANALYSIS_RULE_DIRS.has(folder)) return true;
    const next = folders[i + 1];
    if (next === undefined) continue;
    if (folder === 'rules' && (next === 'opengrep' || next === 'semgrep')) return true;
    if ((folder === 'opengrep' || folder === 'semgrep') && next === 'rules') return true;
  }

  return false;
}

const YAML_TOP_RULES_RE = /^rules\s*:\s*(?:#.*)?$/m;
const YAML_K8S_APIVERSION_RE = /^apiVersion\s*:/m;
const YAML_K8S_KIND_RE = /^kind\s*:/m;
const YAML_RULE_PATTERN_KEY_RE =
  /^[ \t]+(?:-\s+)?(?:pattern|patterns|pattern-either|pattern-regex|pattern-sources|pattern-sinks|metavariable-regex)\s*:/m;
const YAML_RULE_LANGUAGES_RE = /^[ \t]+(?:-\s+)?languages\s*:/m;
const YAML_RULE_ID_RE = /^[ \t]+(?:-\s+)?id\s*:/m;
const YAML_RULE_META_RE = /^[ \t]+(?:-\s+)?(?:severity|message)\s*:/m;

/**
 * Returns true when a YAML file's content is an OpenGrep/Semgrep rule definition (`rules:` with
 * `pattern:`/`patterns:`/`pattern-either:`/`pattern-regex:`/`pattern-sources:` and rule metadata).
 * Never matches `.github/workflows/*.yml`, Kubernetes manifests, or Docker Compose files.
 */
export function isStaticAnalysisRuleYaml(filePath: string, content: string): boolean {
  const lower = normalizeClassificationPath(filePath).toLowerCase();
  if (!lower.endsWith('.yaml') && !lower.endsWith('.yml')) return false;
  if (isProtectedInfraOrWorkflowLower(lower)) return false;

  const raw = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const sample =
    raw.length > MAX_CONTENT_INSPECT_BYTES ? raw.slice(0, MAX_CONTENT_INSPECT_BYTES) : raw;
  if (!sample.includes('rules:')) return false;
  if (YAML_K8S_APIVERSION_RE.test(sample) && YAML_K8S_KIND_RE.test(sample)) return false;
  if (!YAML_TOP_RULES_RE.test(sample)) return false;
  if (!YAML_RULE_PATTERN_KEY_RE.test(sample)) return false;

  return (
    YAML_RULE_LANGUAGES_RE.test(sample) ||
    (YAML_RULE_ID_RE.test(sample) && YAML_RULE_META_RE.test(sample))
  );
}

// Semgrep/OpenGrep rule-test comment annotations: `# ruleid: ...`, `// ruleid: ...`,
// `/* ruleid: ... */`, `-- ruleid: ...`, `<!-- ruleid: ... -->`, and `todoruleid:`.
const RULEID_ANNOTATION_RE =
  /^\s*(?:\/\/|#|\/\*|--|<!--)\s*(?:todo)?ruleid:\s*[A-Za-z0-9_.:-]+(?:[\s,]+[A-Za-z0-9_.:-]+)*(?:\s*(?:\*\/|-->))?\s*$/;

// Negative-case `ok:` annotations naming a panoptes/semgrep/opengrep rule id.
const OK_RULE_ANNOTATION_RE =
  /^\s*(?:\/\/|#|\/\*|--|<!--)\s*(?:todo)?ok:\s*(?:panoptes-[a-z0-9-]+|(?:semgrep|opengrep)[._-][a-z0-9_.-]+)(?:[\s,]+(?:panoptes-[a-z0-9-]+|(?:semgrep|opengrep)[._-][a-z0-9_.-]+))*(?:\s*(?:\*\/|-->))?\s*$/i;

/** Example folders that do not ship, at the repository's root only (as in secrets.ts). */
const ROOT_EXAMPLE_RE = /^(?:examples?|samples?)\//;

/**
 * Returns true when a file's content carries OpenGrep/Semgrep rule-test annotations
 * (`# ruleid:`, `// ruleid:`, `todoruleid:`, or rule-scoped `ok:`) and the file does not ship: it is
 * under a test or fixture path, or a root `examples/` or `samples/` folder. Anywhere else the
 * comment is the scanned repository's to write and hides nothing.
 * Never skips real GitHub workflows, SQL migrations, Dockerfiles, compose, or deploy configs.
 */
export function isStaticAnalysisRuleTestContent(filePath: string, content: string): boolean {
  const lower = normalizeClassificationPath(filePath).toLowerCase();
  if (isProtectedInfraOrWorkflowLower(lower)) return false;
  if (!content.includes('ruleid:') && !content.includes('ok:')) return false;
  if (!isTestOrFixturePath(lower) && !ROOT_EXAMPLE_RE.test(lower)) return false;

  const sample =
    content.length > MAX_CONTENT_INSPECT_BYTES
      ? content.slice(0, MAX_CONTENT_INSPECT_BYTES)
      : content;
  for (const rawLine of sample.split('\n')) {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line.length > 512) continue;
    if (RULEID_ANNOTATION_RE.test(line) || OK_RULE_ANNOTATION_RE.test(line)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true when a file's content is an OpenGrep/Semgrep YAML rulepack or rule-test example.
 */
export function isStaticAnalysisRuleContent(filePath: string, content: string): boolean {
  return (
    isStaticAnalysisRuleYaml(filePath, content) ||
    isStaticAnalysisRuleTestContent(filePath, content)
  );
}

/**
 * Fast-path buffer classifier for tree writers (`tree.ts`, `pulls/scan.ts`) that avoids decoding
 * unrelated source files or binaries.
 */
export function isStaticAnalysisRuleBuffer(filePath: string, data: Buffer): boolean {
  if (data.length === 0) return false;
  const head =
    data.length > MAX_CONTENT_INSPECT_BYTES ? data.subarray(0, MAX_CONTENT_INSPECT_BYTES) : data;
  if (head.includes(0)) return false;

  const lower = normalizeClassificationPath(filePath).toLowerCase();
  if (isProtectedInfraOrWorkflowLower(lower)) return false;

  const isYaml = lower.endsWith('.yaml') || lower.endsWith('.yml');
  const maybeRuleYaml = isYaml && head.includes('rules:') && head.includes('pattern');
  const maybeRuleTest = head.includes('ruleid:') || head.includes('ok:');
  if (!maybeRuleYaml && !maybeRuleTest) return false;

  const text = head.toString('utf8');
  return isStaticAnalysisRuleContent(filePath, text);
}
