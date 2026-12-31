// The platform's checks of GitHub Actions workflows (.github/workflows/*.yml and *.yaml), read with
// a YAML parser that keeps line numbers. One finding per workflow and check, with every line it
// applies to:
// - workflow-action-unpinned: a third-party action (an owner other than actions or github) used at
//   a tag or branch, not a full commit id, so whoever controls that tag controls the step;
// - workflow-checkout-credentials: actions/checkout leaves the job's token in .git/config (no
//   persist-credentials: false), and a later step of the job runs repository code (a run step or a
//   local action) while the token may write (a write scope, write-all, or no permissions at all, in
//   which case the repository's default token setting decides);
// - workflow-permissions: no top-level permissions key, or permissions: write-all anywhere;
// - workflow-download-unverified: a run step that pipes a download to a shell, or downloads a file
//   and installs or unpacks it with no checksum or signature check in the same step.
// The workflow_run and pull_request_target triggers are opengrep rules (rules/opengrep). A workflow
// the parser cannot read is skipped. Everything read is repository content.

import { LineCounter, type Node, isMap, isNode, isScalar, isSeq, parseDocument } from 'yaml';
import type { CheckFinding } from './platform.js';

export const WORKFLOW_CHECK_IDS = [
  'workflow-action-unpinned',
  'workflow-checkout-credentials',
  'workflow-permissions',
  'workflow-download-unverified',
  'workflow-prt-untrusted-checkout',
  'workflow-secrets-inherit',
  'workflow-oidc-overscoped',
  'workflow-release-action-unpinned',
] as const;
export type WorkflowCheckId = (typeof WORKFLOW_CHECK_IDS)[number];

const WORKFLOW_PATH = /^\.github\/workflows\/[^/]+\.ya?ml$/;
const FULL_COMMIT = /^[0-9a-f]{40}$/;
/** Action owners that are GitHub's own. */
const FIRST_PARTY = new Set(['actions', 'github']);
/** Workflow filenames that typically hold release, deploy, publish or desktop signing secrets. */
const RELEASE_WORKFLOW_NAME = /(?:release|deploy|publish|desktop)/i;
/** Permissions scopes that indicate release, publish, or OIDC cloud-credential authority. */
const RELEASE_WRITE_SCOPES = new Set(['contents', 'packages', 'attestations', 'id-token']);
const PR_HEAD =
  /\b(?:github\.event\.pull_request\.(?:head\.[a-zA-Z0-9_.-]+|merge_commit_sha)|github\.head_ref)\b/;
const PR_NUMBER = /\bgithub\.event\.(?:pull_request\.)?number\b/;

/**
 * Untrusted PR head ref or fork repository expressions dangerous under pull_request_target:
 * `${{ ... }}` around PR_HEAD, or `refs/pull/${{ ... }}/head` (or `/merge`) around PR_NUMBER. Read
 * one `}` at a time, because one pattern for it all tries every start with every end.
 */
function untrustedPrRef(text: string): boolean {
  const parts = text.split('}');
  const holds = (part: string, open: string, name: RegExp): boolean => {
    const at = part.indexOf(open);
    return at >= 0 && name.test(part.slice(at + open.length));
  };
  return parts.some((part, index) => {
    const after = parts[index + 2];
    if (parts[index + 1] !== '' || after === undefined) return false;
    return (
      holds(part, '${{', PR_HEAD) ||
      (/^\/(?:head|merge)/.test(after) && holds(part, 'refs/pull/${{', PR_NUMBER))
    );
  });
}

// These three only say whether a line or step matches. So each is written to read a part of the text
// once: back from the shell to the download, or no further than the next command of the same name.
/** A download piped straight into a shell. */
const PIPED_TO_SHELL =
  /(?<=\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?)sh\b/;
/** A download written to a file. */
const DOWNLOAD_TO_FILE =
  /\b(curl\b(?:(?!\bcurl\b)[^\n])*(\s-[a-zA-Z]*[oO]\b|\s--output\b|\s--remote-name\b)|wget\b(?![^\n]*?(?:\bwget\b|\s-O\s*-)))/;
/** Running, installing or unpacking what was downloaded. */
const INSTALL =
  /(\btar\s+-?[a-zA-Z]*x|\bunzip\b|\bdpkg\s+-i\b|\brpm\s+-[a-zA-Z]*i|\binstall\s+-|\bchmod\s+(?!\s)(?:(?!\bchmod\s)[^\n])*\+x\b|\bmv\s+\S+\s+\S*\/bin\b|\bapt(-get)?\s+install\s+\.\/|\b(ba)?sh\s+\S+\.sh\b|\bsource\s+\S+)/;
/** A checksum or signature check. */
const VERIFY =
  /\b(sha(1|224|256|384|512)sum|shasum|b2sum|md5sum)\b|\bgpg\s+(--verify|-v)\b|\bcosign\s+verify|\bminisign\s+-V|\bopenssl\s+dgst\b|\bslsa-verifier\b|--checksum\b|\bgh\s+attestation\s+verify\b/;

interface Problem {
  line: number;
  detail?: string;
}

function scalarText(node: unknown): string | undefined {
  if (!isScalar(node)) return undefined;
  const value = node.value;
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
    ? String(value)
    : undefined;
}

/** The value node of `key` in a map node, and the key node, or undefined. */
function entry(map: unknown, key: string): { key: Node; value: unknown } | undefined {
  if (!isMap(map)) return undefined;
  for (const pair of map.items) {
    if (isScalar(pair.key) && pair.key.value === key) return { key: pair.key, value: pair.value };
  }
  return undefined;
}

/** Whether a permissions value lets the token write: write-all, or any scope set to write. */
function writes(permissions: unknown): boolean {
  const text = scalarText(permissions);
  if (text !== undefined) return text === 'write-all';
  if (!isMap(permissions)) return false;
  return permissions.items.some((pair) => scalarText(pair.value) === 'write');
}

/** Whether a permissions node grants any release/deploy write scope (or write-all). */
function hasReleaseWritePermissions(permissions: unknown): boolean {
  const text = scalarText(permissions);
  if (text !== undefined) return text === 'write-all';
  if (!isMap(permissions)) return false;
  return permissions.items.some((pair) => {
    const scope = scalarText(pair.key)?.toLowerCase();
    return (
      scope !== undefined &&
      RELEASE_WRITE_SCOPES.has(scope) &&
      scalarText(pair.value)?.toLowerCase() === 'write'
    );
  });
}

/** Whether a workflow `on` trigger includes a specific GitHub event name. */
function hasTrigger(root: Node, triggerName: string): boolean {
  const onEntry = entry(root, 'on')?.value;
  if (onEntry === undefined) return false;
  const scalar = scalarText(onEntry);
  if (scalar !== undefined) return scalar === triggerName;
  if (isSeq(onEntry)) {
    return onEntry.items.some((item) => scalarText(item) === triggerName);
  }
  if (isMap(onEntry)) {
    return onEntry.items.some((pair) => scalarText(pair.key) === triggerName);
  }
  return false;
}

/** The checks over one workflow file's text, as findings. */
export function checkWorkflowText(file: string, text: string): CheckFinding[] {
  const counter = new LineCounter();
  const doc = parseDocument(text, { lineCounter: counter, prettyErrors: false, uniqueKeys: false });
  if (doc.errors.length > 0 || !isMap(doc.contents)) return [];
  const root = doc.contents;
  const lines = text.split('\n');
  const rangeOf = (node: unknown) => (isNode(node) ? node.range : undefined);
  const lineOf = (node: unknown): number => {
    const range = rangeOf(node);
    return range === undefined || range === null ? 1 : counter.linePos(range[0]).line;
  };
  /** The file's lines a node spans, 1-based, with their text. */
  const spanned = (node: unknown): { line: number; text: string }[] => {
    const range = rangeOf(node);
    if (range === undefined || range === null) return [];
    const first = counter.linePos(range[0]).line;
    const last = counter.linePos(Math.max(range[0], range[2] - 1)).line;
    const out: { line: number; text: string }[] = [];
    for (let line = first; line <= last; line += 1) {
      out.push({ line, text: lines[line - 1] ?? '' });
    }
    return out;
  };

  const unpinned: Problem[] = [];
  const credentials: Problem[] = [];
  const permissions: Problem[] = [];
  const downloads: Problem[] = [];
  const prtUntrustedCheckout: Problem[] = [];
  const secretsInherit: Problem[] = [];
  const oidcOverscoped: Problem[] = [];
  const releaseUnpinned: Problem[] = [];

  const hasPrtTrigger = hasTrigger(root, 'pull_request_target');
  const fileBase = file.slice(file.lastIndexOf('/') + 1);
  const top = entry(root, 'permissions');
  if (top === undefined) {
    const first = root.items[0]?.key;
    permissions.push({ line: lineOf(first), detail: 'no top-level permissions' });
  } else if (scalarText(top.value) === 'write-all') {
    permissions.push({ line: lineOf(top.value), detail: 'write-all' });
  } else if (isMap(top.value)) {
    const idToken = entry(top.value, 'id-token');
    if (idToken !== undefined && scalarText(idToken.value)?.toLowerCase() === 'write') {
      oidcOverscoped.push({ line: lineOf(idToken.value), detail: 'id-token: write' });
    }
  }

  const jobs = entry(root, 'jobs')?.value;
  let isReleaseWorkflow =
    RELEASE_WORKFLOW_NAME.test(fileBase) ||
    hasTrigger(root, 'release') ||
    (top !== undefined && hasReleaseWritePermissions(top.value));
  if (!isReleaseWorkflow && isMap(jobs)) {
    for (const pair of jobs.items) {
      if (isMap(pair.value)) {
        const jobPerms = entry(pair.value, 'permissions');
        if (jobPerms !== undefined && hasReleaseWritePermissions(jobPerms.value)) {
          isReleaseWorkflow = true;
          break;
        }
      }
    }
  }

  const usesOf = (node: unknown): void => {
    const uses = scalarText(node);
    if (uses === undefined || uses.startsWith('./') || uses.startsWith('docker://')) return;
    const at = uses.lastIndexOf('@');
    if (at <= 0) return;
    const ref = uses.slice(at + 1);
    const pinned = FULL_COMMIT.test(ref);
    if (!pinned && isReleaseWorkflow) {
      releaseUnpinned.push({ line: lineOf(node), detail: uses });
    }
    const slash = uses.indexOf('/');
    const owner = slash > 0 ? uses.slice(0, slash) : '';
    if (FIRST_PARTY.has(owner.toLowerCase())) return;
    if (!pinned) unpinned.push({ line: lineOf(node), detail: uses });
  };

  if (isMap(jobs)) {
    for (const pair of jobs.items) {
      const job = pair.value;
      if (!isMap(job)) continue;
      // A reusable workflow called by the job.
      const reusableUses = entry(job, 'uses')?.value;
      usesOf(reusableUses);
      const reusableUsesText = scalarText(reusableUses);
      if (reusableUsesText !== undefined && reusableUsesText.trim() !== '') {
        const secretsNode = entry(job, 'secrets');
        if (
          secretsNode !== undefined &&
          scalarText(secretsNode.value)?.toLowerCase() === 'inherit'
        ) {
          secretsInherit.push({ line: lineOf(secretsNode.value), detail: reusableUsesText });
        }
      }
      const own = entry(job, 'permissions');
      if (own !== undefined && scalarText(own.value) === 'write-all') {
        permissions.push({ line: lineOf(own.value), detail: 'write-all' });
      }
      // The token's permissions for this job; none at all leaves the repository's default.
      const effective = own ?? top;
      const mayWrite = effective === undefined || writes(effective.value);
      const steps = entry(job, 'steps')?.value;
      if (!isSeq(steps)) continue;
      let leftCheckout: number | undefined;
      for (const step of steps.items) {
        const uses = entry(step, 'uses')?.value;
        usesOf(uses);
        const usesText = scalarText(uses) ?? '';
        const run = entry(step, 'run')?.value;
        if (leftCheckout !== undefined && (run !== undefined || usesText.startsWith('./'))) {
          if (mayWrite) credentials.push({ line: leftCheckout });
          leftCheckout = undefined;
        }
        if (usesText.toLowerCase().startsWith('actions/checkout@')) {
          const withMap = entry(step, 'with')?.value;
          const persist = scalarText(entry(withMap, 'persist-credentials')?.value);
          if (persist !== 'false') leftCheckout = lineOf(uses);
          if (hasPrtTrigger) {
            const refEntry = entry(withMap, 'ref');
            const refText = scalarText(refEntry?.value);
            const repoEntry = entry(withMap, 'repository');
            const repoText = scalarText(repoEntry?.value);
            if (refText !== undefined && untrustedPrRef(refText)) {
              prtUntrustedCheckout.push({
                line: lineOf(refEntry?.value ?? uses),
                detail: refText,
              });
            } else if (repoText !== undefined && untrustedPrRef(repoText)) {
              prtUntrustedCheckout.push({
                line: lineOf(repoEntry?.value ?? uses),
                detail: repoText,
              });
            }
          }
        }
        if (run !== undefined) {
          const block = spanned(run);
          const whole = block.map((row) => row.text).join('\n');
          const piped = block.filter((row) => PIPED_TO_SHELL.test(row.text));
          if (piped.length > 0) {
            for (const row of piped) downloads.push({ line: row.line });
          } else if (INSTALL.test(whole) && !VERIFY.test(whole)) {
            const fetched = block.find((row) => DOWNLOAD_TO_FILE.test(row.text));
            if (fetched !== undefined) downloads.push({ line: fetched.line });
          }
        }
      }
    }
  }

  const findings: CheckFinding[] = [];
  const add = (
    check: WorkflowCheckId,
    problems: Problem[],
    title: string,
    evidence: Record<string, string | number | boolean>
  ): void => {
    if (problems.length === 0) return;
    const found = [...new Set(problems.map((problem) => problem.line))].sort((a, b) => a - b);
    findings.push({
      check,
      title: `${title} (${file})`,
      path: file,
      line: found[0] ?? 1,
      lines: found,
      anchor: `workflow:${file}`,
      evidence: { lines: found.join(', ').slice(0, 1_000), count: found.length, ...evidence },
    });
  };
  add('workflow-action-unpinned', unpinned, 'Third-party actions are not pinned to a commit', {
    actions: [...new Set(unpinned.map((problem) => problem.detail ?? ''))].join(', '),
  });
  add(
    'workflow-checkout-credentials',
    credentials,
    'actions/checkout leaves a token that may write in place before repository code runs',
    {}
  );
  add('workflow-permissions', permissions, 'The workflow token is not limited', {
    problem: [...new Set(permissions.map((problem) => problem.detail ?? ''))].join(', '),
  });
  add(
    'workflow-download-unverified',
    downloads,
    'A download is run or installed with no checksum check',
    {}
  );
  add(
    'workflow-prt-untrusted-checkout',
    prtUntrustedCheckout,
    'pull_request_target checks out untrusted pull request head code',
    { refs: [...new Set(prtUntrustedCheckout.map((problem) => problem.detail ?? ''))].join(', ') }
  );
  add(
    'workflow-secrets-inherit',
    secretsInherit,
    'A reusable workflow call inherits every repository secret',
    { calls: [...new Set(secretsInherit.map((problem) => problem.detail ?? ''))].join(', ') }
  );
  add(
    'workflow-oidc-overscoped',
    oidcOverscoped,
    'Top-level permissions grant id-token: write to every job in the workflow',
    { scope: 'id-token: write' }
  );
  add(
    'workflow-release-action-unpinned',
    releaseUnpinned,
    'Release or deploy workflow uses an action not pinned to a full commit SHA',
    { actions: [...new Set(releaseUnpinned.map((problem) => problem.detail ?? ''))].join(', ') }
  );
  return findings;
}

/** Every workflow check over the workflows in the tree, by path. */
export async function checkWorkflows(input: {
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
}): Promise<CheckFinding[]> {
  const findings: CheckFinding[] = [];
  for (const file of input.paths.filter((path) => WORKFLOW_PATH.test(path)).sort()) {
    const text = await input.read(file);
    if (text !== undefined) findings.push(...checkWorkflowText(file, text));
  }
  return findings;
}
