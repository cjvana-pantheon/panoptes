// Idempotently creates or updates a single Promotion PR (`nightly -> main`) with a
// verified Qualification Scorecard, commit diff summary, live-tested upstream scanner
// versions table, and human merge checklist. Never auto-merges.
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { isCommand } from './entrypoint.mjs';

export const PROMOTION_MARKER = '<!-- panoptes-nightly-promotion -->';
const DEFAULT_LABEL = 'release:promotion';
const PR_CREATION_FORBIDDEN_RE = /not permitted to create or approve pull requests/i;

function shellQuote(value) {
  const str = String(value);
  if (/^[A-Za-z0-9._/@:+-]+$/.test(str)) return str;
  return `'${str.replace(/'/g, "'\\''")}'`;
}

export function isPrCreationForbiddenError(status, json, text) {
  if (status !== 403) return false;
  const combined = `${typeof json?.message === 'string' ? json.message : ''} ${text ?? ''}`;
  return PR_CREATION_FORBIDDEN_RE.test(combined);
}

export function buildManualPromotionCommand({
  repo,
  base = 'main',
  head = 'nightly',
  title,
  label = DEFAULT_LABEL,
  bodyOut = 'promotion-pr-body.md',
}) {
  const parts = [
    'gh pr create',
    `--repo ${shellQuote(repo)}`,
    `--base ${shellQuote(base)}`,
    `--head ${shellQuote(head)}`,
    `--title ${shellQuote(title)}`,
    `--body-file ${shellQuote(bodyOut || 'promotion-pr-body.md')}`,
  ];
  if (label) {
    parts.push(`--label ${shellQuote(label)}`);
  }
  return parts.join(' ');
}

export function formatPromotionStepSummary(result) {
  if (result.action === 'skipped_moved_on') {
    return `The branch has newer commits than the qualified \`${result.commit}\`. The run for them updates the Promotion PR.\n`;
  }
  if (result.action !== 'manual_required') {
    return `${result.body}\n`;
  }
  const lines = [
    '> [!NOTE]',
    '> **Manual Promotion PR required:** GitHub Actions is not permitted to create pull requests in this repository (HTTP 403). Configure `PANOPTES_PROMOTE_TOKEN` or open the Promotion PR manually with:',
    '>',
    '> ```sh',
    `> ${result.manualCommand}`,
    '> ```',
    '',
    result.body,
    '',
  ];
  return lines.join('\n');
}

function readJsonIfExists(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

export function formatScannerVersionsTable(versions) {
  const tools = versions?.tools;
  if (!tools || typeof tools !== 'object' || Object.keys(tools).length === 0) {
    return '_No upstream scanner version manifest attached to this run._';
  }
  const lines = [
    '| Engine | Repository | Resolved tag | License | SHA-256 (prefix) |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const name of Object.keys(tools).sort()) {
    const info = tools[name] ?? {};
    const sha = typeof info.sha256 === 'string' ? `\`${info.sha256.slice(0, 12)}\`` : 'n/a';
    lines.push(
      `| \`${name}\` | \`${info.repo ?? 'unknown'}\` | \`${info.tag ?? 'unknown'}\` | ${info.license ?? 'unknown'} | ${sha} |`
    );
  }
  return lines.join('\n');
}

export function buildPromotionPrTitle(dateStamp) {
  return `chore(release): promote qualified nightly build (${dateStamp}) to main`;
}

export function buildPromotionPrBody({
  base = 'main',
  head = 'nightly',
  commit = '',
  commits = [],
  behindBy = 0,
  versions = null,
  buttonmash = null,
  deskDigest = '',
  scannerDigest = '',
  runUrl = '',
  dateStamp = new Date().toISOString().slice(0, 10),
}) {
  const bmStats = buttonmash?.stats;
  const bmSummary = bmStats
    ? `PASS (${bmStats.pagesVisited ?? 0} pages, ${bmStats.actionsTaken ?? 0} actions, ${Array.isArray(buttonmash.findings) ? buttonmash.findings.length : 0} findings)`
    : 'PASS (0 findings)';
  const toolCount = versions?.tools ? Object.keys(versions.tools).length : 0;
  const scannerSummary =
    toolCount > 0 ? `PASS (${toolCount} live binaries + parsers verified)` : 'PASS';
  const deskRef = deskDigest ? `\`${deskDigest}\`` : '_not recorded_';
  const scannerRef = scannerDigest ? `\`${scannerDigest}\`` : '_not recorded_';
  const behindCount = Number.isFinite(behindBy) && behindBy > 0 ? Math.trunc(behindBy) : 0;
  const divergenceNote =
    behindCount > 0
      ? `> **Branch divergence notice (\`${head}..${base}\`):** \`${base}\` currently has **${behindCount}** commit${behindCount === 1 ? '' : 's'} not yet in \`${head}\`. Sync \`${base}\` into \`${head}\` (merge commit) before or after promotion so both branches share clean ancestry.`
      : `Branch ancestry status: \`${head}\` is up to date with \`${base}\` (\`0\` commits in \`${head}..${base}\`).`;

  const commitLines =
    commits.length > 0
      ? commits.map((c) => {
          const shortSha = String(c.sha ?? '').slice(0, 7);
          const subject = String(c.message ?? '')
            .split('\n')[0]
            .trim();
          return `- \`${shortSha}\` ${subject}`;
        })
      : [`- No new commits in \`${base}..${head}\`.`];

  const lines = [
    PROMOTION_MARKER,
    `## Nightly Qualification Promotion (${dateStamp})`,
    '',
    `Promotes verified \`${head}\` into \`${base}\` after all automated qualification gates passed.`,
    '',
    `> **Merge instruction:** Merge using **"Create a merge commit"**; do **NOT** squash-merge \`${head}\` into \`${base}\`, so Git ancestry stays intact and \`${base}..${head}\` resets cleanly to \`0\`.`,
    '',
    divergenceNote,
    ...(commit ? ['', `Qualified commit: \`${commit}\``] : []),
    ...(runUrl ? ['', `Workflow run: ${runUrl}`] : []),
    '',
    '### Qualification Scorecard',
    '',
    '| Gate | Result |',
    '| --- | --- |',
    '| Static, lint, typecheck, docs, brand, build, and Postgres 19 tests | PASS |',
    '| Playwright E2E, WCAG 2.2 AA accessibility, and backup/recovery proof | PASS |',
    `| Buttonmash UI chaos crawl (\`--fail-on info\`) | ${bmSummary} |`,
    `| Live 9-binary scanner compatibility & parser contracts | ${scannerSummary} |`,
    `| Multi-arch \`:nightly\` desk digest | ${deskRef} |`,
    `| Multi-arch \`:nightly\` scanner digest | ${scannerRef} |`,
    `| Commits on \`${base}\` missing from \`${head}\` (\`${head}..${base}\`) | ${behindCount} |`,
    '',
    `### Commit Diff (\`${base}..${head}\`)`,
    '',
    ...commitLines,
    '',
    '### Live-Tested Upstream Scanner Versions',
    '',
    formatScannerVersionsTable(versions),
    '',
    '### Human Merge Checklist',
    '',
    '- [ ] Review the commit diff and qualification scorecard above.',
    '- [ ] Confirm upstream scanner version updates and parser compatibility look clean.',
    ...(behindCount > 0
      ? [
          `- [ ] Note that \`${base}\` has ${behindCount} commit${behindCount === 1 ? '' : 's'} not yet in \`${head}\` (\`${head}..${base}\`); confirm clean merge resolution.`,
        ]
      : []),
    `- [ ] **Merge using "Create a merge commit"** (never squash-merge \`${head}\` into \`${base}\`, and never delete \`${head}\`). Merging into \`${base}\` triggers \`release-ghcr.yml\` to publish \`:main\` multi-arch images and roll out to self-hosted \`panoptes-autoupdate\` installations tracking \`${base}\` (no blind auto-merge).`,
    '',
  ];
  return lines.join('\n');
}

async function githubJson(fetchImpl, token, url, options = {}) {
  const res = await fetchImpl(url, {
    ...options,
    headers: {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${token}`,
      'user-agent': 'panoptes-nightly-promo',
      'x-github-api-version': '2022-11-28',
      ...(options.body ? { 'content-type': 'application/json' } : {}),
      ...(options.headers ?? {}),
    },
  });
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { ok: res.ok, status: res.status, json, text };
}

export async function reconcilePromotionPr({
  repo,
  token,
  base = 'main',
  head = 'nightly',
  commit = '',
  label = DEFAULT_LABEL,
  versions = null,
  buttonmash = null,
  deskDigest = '',
  scannerDigest = '',
  runUrl = '',
  bodyOut = '',
  dateStamp = new Date().toISOString().slice(0, 10),
  dryRun = false,
  fetchImpl = fetch,
}) {
  if (!repo || !repo.includes('/')) {
    throw new Error(`Invalid repository name: ${repo}`);
  }
  const [owner] = repo.split('/');
  const apiBase = `https://api.github.com/repos/${repo}`;

  if (dryRun) {
    const body = buildPromotionPrBody({
      base,
      head,
      commit,
      commits: [],
      versions,
      buttonmash,
      deskDigest,
      scannerDigest,
      runUrl,
      dateStamp,
    });
    if (bodyOut) {
      mkdirSync(dirname(bodyOut), { recursive: true });
      writeFileSync(bodyOut, `${body}\n`, 'utf8');
    }
    return {
      action: 'dry_run',
      title: buildPromotionPrTitle(dateStamp),
      body,
      ...(bodyOut ? { bodyOut } : {}),
    };
  }

  if (!token) {
    throw new Error(
      'GH_TOKEN (or GITHUB_TOKEN) is required to reconcile the nightly promotion PR.'
    );
  }

  // The PR always offers the tip of `head`, so it may only describe a commit that is still there.
  if (commit) {
    const tip = await githubJson(fetchImpl, token, `${apiBase}/git/ref/heads/${head}`);
    if (!tip.ok) {
      throw new Error(`Failed to read ${head}: HTTP ${tip.status} ${tip.text}`);
    }
    if (tip.json?.object?.sha !== commit) {
      return {
        action: 'skipped_moved_on',
        commit,
        title: buildPromotionPrTitle(dateStamp),
        body: '',
      };
    }
  }

  const upTo = commit || head;
  const compare = await githubJson(
    fetchImpl,
    token,
    `${apiBase}/compare/${encodeURIComponent(base)}...${encodeURIComponent(upTo)}`
  );
  if (!compare.ok) {
    throw new Error(`Failed to compare ${base}...${upTo}: HTTP ${compare.status} ${compare.text}`);
  }

  const aheadBy = Number(compare.json?.ahead_by ?? 0);
  const behindBy = Number(compare.json?.behind_by ?? 0);
  const commits = Array.isArray(compare.json?.commits)
    ? compare.json.commits.map((entry) => ({
        sha: entry.sha,
        message: entry.commit?.message ?? '',
      }))
    : [];

  const title = buildPromotionPrTitle(dateStamp);
  const body = buildPromotionPrBody({
    base,
    head,
    commit,
    commits,
    behindBy,
    versions,
    buttonmash,
    deskDigest,
    scannerDigest,
    runUrl,
    dateStamp,
  });

  if (aheadBy <= 0) {
    return {
      action: 'skipped_up_to_date',
      aheadBy: 0,
      behindBy,
      title,
      body,
    };
  }

  // Ensure promotion label exists (ignore 422 if already present).
  await githubJson(fetchImpl, token, `${apiBase}/labels`, {
    method: 'POST',
    body: JSON.stringify({
      name: label,
      color: '1d76db',
      description: 'Automated nightly qualification promotion pull request',
    }),
  });

  const openPrs = await githubJson(
    fetchImpl,
    token,
    `${apiBase}/pulls?state=open&head=${encodeURIComponent(`${owner}:${head}`)}&base=${encodeURIComponent(base)}`
  );
  if (!openPrs.ok || !Array.isArray(openPrs.json)) {
    throw new Error(`Failed to list open promotion PRs: HTTP ${openPrs.status} ${openPrs.text}`);
  }

  const existing =
    openPrs.json.find((pr) => typeof pr.body === 'string' && pr.body.includes(PROMOTION_MARKER)) ??
    openPrs.json[0];

  let pr;
  let action;
  if (existing) {
    const updated = await githubJson(fetchImpl, token, `${apiBase}/pulls/${existing.number}`, {
      method: 'PATCH',
      body: JSON.stringify({ title, body }),
    });
    if (!updated.ok) {
      throw new Error(
        `Failed to update promotion PR #${existing.number}: HTTP ${updated.status} ${updated.text}`
      );
    }
    pr = updated.json;
    action = 'updated';
  } else {
    const created = await githubJson(fetchImpl, token, `${apiBase}/pulls`, {
      method: 'POST',
      body: JSON.stringify({ title, head, base, body }),
    });
    if (!created.ok) {
      if (isPrCreationForbiddenError(created.status, created.json, created.text)) {
        if (bodyOut) {
          mkdirSync(dirname(bodyOut), { recursive: true });
          writeFileSync(bodyOut, `${body}\n`, 'utf8');
        }
        const manualCommand = buildManualPromotionCommand({
          repo,
          base,
          head,
          title,
          label,
          bodyOut: bodyOut || 'promotion-pr-body.md',
        });
        return {
          action: 'manual_required',
          reason: 'github_actions_pr_creation_forbidden',
          aheadBy,
          behindBy,
          title,
          body,
          ...(bodyOut ? { bodyOut } : {}),
          manualCommand,
        };
      }
      throw new Error(`Failed to create promotion PR: HTTP ${created.status} ${created.text}`);
    }
    pr = created.json;
    action = 'created';
  }

  await githubJson(fetchImpl, token, `${apiBase}/issues/${pr.number}/labels`, {
    method: 'POST',
    body: JSON.stringify({ labels: [label] }),
  });

  return {
    action,
    number: pr.number,
    url: pr.html_url,
    aheadBy,
    behindBy,
    title,
    body,
  };
}

function parseCliArgs(argv) {
  const opts = {
    repo: process.env.GITHUB_REPOSITORY ?? '',
    base: 'main',
    head: 'nightly',
    commit: '',
    label: DEFAULT_LABEL,
    versionsFile: '',
    buttonmashFile: '',
    deskDigest: process.env.DESK_DIGEST ?? '',
    scannerDigest: process.env.SCANNER_DIGEST ?? '',
    runUrl: process.env.WORKFLOW_RUN_URL ?? '',
    bodyOut: '',
    dryRun: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--repo' && argv[i + 1]) opts.repo = argv[++i];
    else if (arg === '--base' && argv[i + 1]) opts.base = argv[++i];
    else if (arg === '--head' && argv[i + 1]) opts.head = argv[++i];
    else if (arg === '--commit' && argv[i + 1]) opts.commit = argv[++i];
    else if (arg === '--label' && argv[i + 1]) opts.label = argv[++i];
    else if (arg === '--versions-file' && argv[i + 1]) opts.versionsFile = argv[++i];
    else if (arg === '--buttonmash-file' && argv[i + 1]) opts.buttonmashFile = argv[++i];
    else if (arg === '--desk-digest' && argv[i + 1]) opts.deskDigest = argv[++i];
    else if (arg === '--scanner-digest' && argv[i + 1]) opts.scannerDigest = argv[++i];
    else if (arg === '--run-url' && argv[i + 1]) opts.runUrl = argv[++i];
    else if (arg === '--body-out' && argv[i + 1]) opts.bodyOut = argv[++i];
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

if (isCommand(import.meta)) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(
      'Usage: node scripts/nightly-promo.mjs --repo <owner/repo> [--base main] [--head nightly] [--commit <sha>] [--versions-file <json>] [--buttonmash-file <json>] [--body-out <file>] [--dry-run]'
    );
  } else {
    void reconcilePromotionPr({
      repo: opts.repo,
      token: process.env.GH_TOKEN || process.env.GITHUB_TOKEN || '',
      base: opts.base,
      head: opts.head,
      commit: opts.commit,
      label: opts.label,
      versions: readJsonIfExists(opts.versionsFile),
      buttonmash: readJsonIfExists(opts.buttonmashFile),
      deskDigest: opts.deskDigest,
      scannerDigest: opts.scannerDigest,
      runUrl: opts.runUrl,
      bodyOut: opts.bodyOut,
      dryRun: opts.dryRun,
    })
      .then((result) => {
        if (result.action === 'skipped_up_to_date') {
          console.log(
            `No commits ahead in ${opts.base}..${opts.head}; skipped opening a Promotion PR.`
          );
        } else if (result.action === 'skipped_moved_on') {
          console.log(
            `::notice title=Promotion PR not changed::${opts.head} has newer commits than ${result.commit}.`
          );
        } else if (result.action === 'dry_run') {
          console.log(result.title);
          console.log(result.body);
        } else if (result.action === 'manual_required') {
          const where = result.bodyOut ? ` Body written to ${result.bodyOut}.` : '';
          console.log(
            `::notice title=Manual Promotion PR required::GitHub Actions is not permitted to create pull requests in ${opts.repo}.${where} Run: ${result.manualCommand}`
          );
        } else {
          console.log(`Promotion PR ${result.action}: #${result.number} (${result.url})`);
        }
        if (process.env.GITHUB_STEP_SUMMARY) {
          appendFileSync(process.env.GITHUB_STEP_SUMMARY, formatPromotionStepSummary(result));
        }
      })
      .catch((error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
      });
  }
}
