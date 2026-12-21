// End-to-end synthetic SOC 2 evidence rehearsal and cross-surface reconciliation suite.
//
// Seeds a realistic service-scoped tenant (`acme-billing`, linked to active `acme/billing-api`
// and decommissioned `acme/billing-legacy` with detached PR `pull:acme/billing-legacy#17`, plus
// out-of-scope sibling `acme/billing-sandbox`) covering all 10 auditor evidence dimensions:
//   1. Finding IDs (UUID stability across REST/capabilities, MCP, and exports)
//   2. Owner (`owner_account_id` and `owner_name` preserved through triage, reopen, and closure)
//   3. Due dates (7-day / 168h work queue `due_at` vs 72h compliance framework SLA `sla_breaches`)
//   4. Exceptions (`accepted_risk` with documented reason and independent approver)
//   5. Reopening (previously fixed finding regressed -> `reopened_at`, SLA continuity, history)
//   6. Change review (linked PR #42 commit SHA and review provenance)
//   7. Deployment (`deployed_commits` live deployed revision vs observed repo commit)
//   8. Verified closure (auto-closed finding with `closure_evidence` commit, `job_id`, and engine)
//   9. Retirement (`acme/billing-legacy` + detached PR #17 -> `retired`, never counted as `fixed`)
//  10. SOC 2 controls and drills (service-scoped `controls.register`, evidence owner,
//      `reviewed_at`, `expires_at`, `controls.drills_record`, and `controls.drills_list`)
//
// Cross-checks every record across direct capability/REST outputs, read-only MCP invocations
// (`invokeMcpTool`), and exported artifacts (`compliance.evidence_export` JSON, CSV, Markdown,
// OSCAL summary, `controls.packet`, and `audit.search`).

import { createHash, randomUUID } from 'node:crypto';
import { untrustedTextSchema } from '@panoptes/core';
import { controlPacket } from '@panoptes/core/controls';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { auditSearch } from './audit.js';
import { clockPolicySchema } from './clock-policy.js';
import {
  COMPLIANCE_EVIDENCE_NOTE,
  NOT_AUDIT_ATTESTATION_NOTICE,
  complianceEvidenceExport,
  complianceScorecardGet,
} from './compliance-v2.js';
import { controlsRegister } from './controls.js';
import { type Actor, exposedOverMcp } from './define.js';
import { findingsGet, findingsSearch, setStatus } from './findings.js';
import {
  controlsDrillsList,
  controlsDrillsRecord,
  controlsFrameworkCoverage,
} from './framework-coverage.js';
import { invoke, invokeMcpTool, mcpTools } from './index.js';
import { pullsGet, pullsList } from './pulls.js';
import { reportsPosture } from './reports.js';
import { reposRetireFindings, reposRetirementPreview } from './repos-retirement.js';
import { ctxFor, expectCode, insertAccount, SYSTEM, tokenActor } from './test-support.js';

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

const COMMIT_PROD = '1111111111111111111111111111111111111111';
const COMMIT_MAIN_NEW = '2222222222222222222222222222222222222222';
const COMMIT_STAGING = '3333333333333333333333333333333333333333';
const COMMIT_PR42 = '4444444444444444444444444444444444444444';

function utcDateOffset(base: Date, days: number): string {
  return new Date(base.getTime() + days * DAY_MS).toISOString().slice(0, 10);
}

function parseCsvRows(csvText: string): Array<Record<string, string>> {
  const dataLines = csvText
    .split('\n')
    .map((line) => line.trimEnd())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  const headerLine = dataLines[0];
  if (!headerLine) return [];
  const parseLine = (line: string): string[] => {
    const cells: string[] = [];
    let current = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i]!;
      if (inQuotes) {
        if (ch === '"' && line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          current += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        cells.push(current);
        current = '';
      } else {
        current += ch;
      }
    }
    cells.push(current);
    return cells;
  };
  const headers = parseLine(headerLine);
  return dataLines.slice(1).map((line) => {
    const values = parseLine(line);
    const record: Record<string, string> = {};
    for (let i = 0; i < headers.length; i += 1) {
      record[headers[i]!] = values[i] ?? '';
    }
    return record;
  });
}

const workflowTicketsOutputSchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      kind: z.enum(['finding', 'case']),
      owner_account_id: z.guid().nullable(),
      owner_name: untrustedTextSchema.nullable(),
      overdue: z.boolean(),
      due_at: z.date().nullable(),
      source_commit: z.string().nullable(),
    })
  ),
  next_cursor: z.string().nullable(),
  clock_policy: clockPolicySchema.optional(),
});

const exceptionsListOutputSchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      finding_id: z.guid(),
      state: z.string(),
      requester: untrustedTextSchema,
      reviewer: untrustedTextSchema.nullable(),
    })
  ),
  next_cursor: z.string().nullable(),
});

interface RehearsalFixture {
  now: Date;
  readAt: Date;
  adminId: string;
  engineerId: string;
  admin: Actor;
  engineer: Actor;
  readToken: Actor;
  runToken: Actor;
  adminToken: Actor;
  billingServiceId: string;
  sandboxServiceId: string;
  closureJobId: string;
  f1OpenSlaBreachId: string;
  f2ReopenedId: string;
  f2FirstSeenAt: Date;
  f2ReopenedAt: Date;
  f3AcceptedRiskId: string;
  f3ExceptionId: string;
  f4PrChangeReviewId: string;
  f5VerifiedClosedId: string;
  f5ClosedAt: Date;
  f6LegacyRepoId: string;
  f7LegacyDetachedPrId: string;
  f8SandboxOutOfScopeId: string;
  retirementRunId: string;
  retirementReason: string;
  irDrillId: string;
  backupDrillId: string;
}

async function seedSoc2Rehearsal(app: Sql, owner: Sql): Promise<RehearsalFixture> {
  // Align simulated clock with wall clock so DB trigger timestamps (`statement_timestamp()` on
  // reopen transitions) fall cleanly inside the `[since, until]` report window.
  const now = new Date(Math.floor(Date.now() / 1000) * 1000);
  const adminId = await insertAccount(owner, { role: 'admin', email: 'sec-lead@acme.example' });
  const engineerId = await insertAccount(owner, {
    role: 'member',
    email: 'billing-lead@acme.example',
  });
  await owner`
    update accounts
    set display_name = case
      when id = ${adminId} then 'Security Lead'
      when id = ${engineerId} then 'Billing Tech Lead'
      else display_name
    end`;

  const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
  const engineer: Actor = {
    kind: 'account',
    id: engineerId,
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: engineerId });
  const runToken = tokenActor(randomUUID(), ['read', 'run'], { ownerAccountId: adminId });
  const adminToken = tokenActor(randomUUID(), ['read', 'admin'], { ownerAccountId: adminId });

  // 1. Register watched repository `acme/billing-api` (main + staging) and out-of-scope
  //    `acme/billing-sandbox`. Keep `acme/billing-legacy` unwatched to prove post-unwatch
  //    retirement works identically.
  const billingRepo = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, admin, now), 'repos.add', {
      name: 'acme/billing-api',
      url: 'https://github.com/acme/billing-api.git',
      branches: ['main', 'staging'],
    })
  );
  await app`
    update repos
    set sync_state = ${app.json({
      main: { commit: COMMIT_MAIN_NEW, complete: true, files_skipped: 0 },
      staging: { commit: COMMIT_STAGING, complete: true, files_skipped: 0 },
    })},
    scan_state = ${app.json({
      main: {
        commit: COMMIT_MAIN_NEW,
        scanned_at: now.toISOString(),
        complete: true,
        truncated: false,
        engines: { osv: 'ok', opengrep: 'ok', supply: 'ok', gitleaks: 'ok' },
      },
      staging: {
        commit: COMMIT_STAGING,
        scanned_at: now.toISOString(),
        complete: true,
        truncated: false,
        engines: { osv: 'ok', opengrep: 'ok', supply: 'ok', gitleaks: 'ok' },
      },
    })}
    where id = ${billingRepo.id}`;

  // Record deployed commits: production runs COMMIT_PROD while main has advanced to COMMIT_MAIN_NEW.
  await app`
    insert into deployed_commits (repo_name, environment, commit_sha, provider, deployment_url, deployed_at)
    values
      ('acme/billing-api', 'production', ${COMMIT_PROD}, 'github', 'https://deploy.acme.example/billing/prod/111', ${new Date(now.getTime() - 24 * HOUR_MS)}),
      ('acme/billing-api', 'staging', ${COMMIT_STAGING}, 'github', 'https://deploy.acme.example/billing/staging/333', ${new Date(now.getTime() - 2 * HOUR_MS)})`;

  // Assets: active repo, linked PR #42, decommissioned legacy repo + detached PR #17, and sibling sandbox.
  await invoke(ctxFor(app, admin, now), 'assets.upsert', {
    kind: 'repo',
    key: 'repo:acme/billing-api',
    name: 'acme/billing-api',
  });
  await invoke(ctxFor(app, admin, now), 'assets.upsert', {
    kind: 'pull_request',
    key: 'pull:acme/billing-api#42',
    name: 'acme/billing-api#42',
    parent_key: 'repo:acme/billing-api',
  });
  await invoke(ctxFor(app, admin, now), 'assets.upsert', {
    kind: 'repo',
    key: 'repo:acme/billing-legacy',
    name: 'acme/billing-legacy',
  });
  // Detached PR asset: parent_id intentionally null to prove retirement catches detached PRs.
  await invoke(ctxFor(app, admin, now), 'assets.upsert', {
    kind: 'pull_request',
    key: 'pull:acme/billing-legacy#17',
    name: 'acme/billing-legacy#17',
  });
  await invoke(ctxFor(app, admin, now), 'assets.upsert', {
    kind: 'repo',
    key: 'repo:acme/billing-sandbox',
    name: 'acme/billing-sandbox',
  });

  // Linked PR #42 with review provenance for change-management evidence (Dimension 6).
  await owner`
    insert into pull_requests (
      repo_id, number, title, author, url, base_ref, head_ref, head_sha,
      from_fork, draft, state, opened_at, updated_at, seen_at, scanned_sha, scanned_at,
      scan, review_state, review_read_at, review_comments
    )
    values (
      ${billingRepo.id}, 42, 'Harden billing deploy workflow permissions', 'billing-dev',
      'https://github.com/acme/billing-api/pull/42', 'main', 'feat/ci-hardening', ${COMMIT_PR42},
      false, false, 'open', ${new Date(now.getTime() - 12 * HOUR_MS)}, ${new Date(now.getTime() - 1 * HOUR_MS)},
      ${new Date(now.getTime() - 1 * HOUR_MS)}, ${COMMIT_PR42}, ${new Date(now.getTime() - 1 * HOUR_MS)},
      ${owner.json({ files_read: 3, findings: 1 })}, 'read', ${new Date(now.getTime() - 30 * 60_000)},
      ${owner.json([
        {
          author: 'sec-reviewer',
          body: 'Pin deploy action to full commit SHA before merging to main.',
        },
      ])}
    )`;

  // Register scoped services (`acme-billing` and out-of-scope `acme-sandbox`) with intake receipts.
  const [svcBilling] = await owner<{ id: string }[]>`
    insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
    values ('acme-billing', ${adminId}, 'critical', 'restricted', ${now}, ${now}, ${adminId})
    returning id`;
  const [svcSandbox] = await owner<{ id: string }[]>`
    insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
    values ('acme-sandbox', ${engineerId}, 'low', 'internal', ${now}, ${now}, ${adminId})
    returning id`;

  const [repBillingApi] = await owner<{ id: string }[]>`
    insert into intake_reports
      (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
    values
      ('account', ${adminId}, 'ci', 'sarif', ${'a'.repeat(64)}, 'acme/billing-api', '.', 'main', ${COMMIT_MAIN_NEW}, 0, 0, 0, ${now})
    returning id`;
  const [repBillingLegacy] = await owner<{ id: string }[]>`
    insert into intake_reports
      (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
    values
      ('account', ${adminId}, 'ci', 'sarif', ${'b'.repeat(64)}, 'acme/billing-legacy', '.', 'main', ${'9'.repeat(40)}, 0, 0, 0, ${now})
    returning id`;
  const [repSandbox] = await owner<{ id: string }[]>`
    insert into intake_reports
      (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
    values
      ('account', ${adminId}, 'ci', 'sarif', ${'c'.repeat(64)}, 'acme/billing-sandbox', '.', 'main', ${'8'.repeat(40)}, 0, 0, 0, ${now})
    returning id`;

  await owner`
    insert into service_workspaces (service_id, report_id, repository, workspace, added_by, added_at)
    values
      (${svcBilling!.id}, ${repBillingApi!.id}, 'acme/billing-api', '.', ${adminId}, ${now}),
      (${svcBilling!.id}, ${repBillingLegacy!.id}, 'acme/billing-legacy', '.', ${adminId}, ${now}),
      (${svcSandbox!.id}, ${repSandbox!.id}, 'acme/billing-sandbox', '.', ${adminId}, ${now})`;

  // Passing posture check and CycloneDX SBOM scoped to `acme/billing-api`.
  await app`
    insert into posture_checks (repo_id, engine, check_id, title, severity, status, evidence, checked_at)
    values (${billingRepo.id}, 'trivy_config', 'trivy_config:DS002', 'Billing container runs non-root', 'high', 'pass', '{}'::jsonb, ${now})`;
  await app`
    insert into sbom_snapshots
      (repo_id, branch, format, generator, generator_version, digest_sha256, component_count, document, created_at)
    values
      (${billingRepo.id}, 'main', 'cbom_cyclonedx_1_7', 'panoptes_pqc', '1.0.0', ${'d'.repeat(64)}, 48, '{"bomFormat":"CycloneDX"}'::jsonb, ${now})`;

  // ---------------------------------------------------------------------------
  // Findings across all lifecycle states & evidence dimensions:
  // ---------------------------------------------------------------------------

  // F1: Critical finding 100h old -> breaches 72h framework SLA while still within 7d (168h)
  //     work queue deadline! Observed on `main` at COMMIT_MAIN_NEW (ahead of prod COMMIT_PROD).
  const hundredHoursAgo = new Date(now.getTime() - 100 * HOUR_MS);
  const f1 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, hundredHoursAgo), 'findings.file', {
      source: 'scanner',
      rule_id: 'osv:GHSA-acme-0001',
      asset_key: 'repo:acme/billing-api',
      severity: 'critical',
      title: 'Remote code execution in billing-pdf-renderer',
      anchor: 'osv:billing-pdf-renderer:package-lock.json',
      ref: 'main',
      location: {
        path: 'services/pdf/package-lock.json',
        branch: 'main',
        commit: COMMIT_MAIN_NEW,
      },
      evidence: {
        package: 'billing-pdf-renderer',
        ecosystem: 'npm',
        commit: COMMIT_MAIN_NEW,
      },
    })
  );
  await invoke(ctxFor(app, engineer, now), 'findings.assign', {
    id: f1.id,
    owner_account_id: engineerId,
  });
  await invoke(ctxFor(app, engineer, now), 'findings.triage', {
    id: f1.id,
    status: 'triaged',
    reason: 'Upgrade scheduled in billing release train 2026.12.2.',
    expected_severity: 'critical',
  });

  // F2: Reopened critical regression. Originally seen 10 days ago, fixed 5 days ago, regressed
  //     2 hours ago -> preserves UUID, preserves owner, keeps original first_seen_at SLA clock
  //     (overdue on both 7d work queue and 72h framework SLA), sets reopened_at, writes history!
  const f2FirstSeenAt = new Date(now.getTime() - 10 * DAY_MS);
  const f2FixedAt = new Date(now.getTime() - 5 * DAY_MS);
  const f2ReopenedAt = new Date(now.getTime() - 2 * HOUR_MS);
  const f2Initial = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, f2FirstSeenAt), 'findings.file', {
      source: 'scanner',
      rule_id: 'auth-parity:missing-tenant-guard',
      asset_key: 'repo:acme/billing-api',
      severity: 'critical',
      title: 'Missing tenant scope check on invoice export route',
      anchor: 'src/routes/invoices.ts:export',
      ref: 'main',
      location: {
        path: 'src/routes/invoices.ts',
        branch: 'main',
        commit: COMMIT_PROD,
      },
    })
  );
  await invoke(ctxFor(app, engineer, f2FirstSeenAt), 'findings.assign', {
    id: f2Initial.id,
    owner_account_id: engineerId,
  });
  await invoke(ctxFor(app, engineer, f2FixedAt), 'findings.triage', {
    id: f2Initial.id,
    status: 'fixed',
    reason: 'Added tenant isolation middleware to invoice export handler.',
    expected_severity: 'critical',
  });
  const f2Reopened = z.object({ id: z.guid(), status: z.string() }).parse(
    await invoke(ctxFor(app, SYSTEM, f2ReopenedAt), 'findings.file', {
      source: 'scanner',
      rule_id: 'auth-parity:missing-tenant-guard',
      asset_key: 'repo:acme/billing-api',
      severity: 'critical',
      title: 'Missing tenant scope check on invoice export route',
      anchor: 'src/routes/invoices.ts:export',
      ref: 'main',
      location: {
        path: 'src/routes/invoices.ts',
        branch: 'main',
        commit: COMMIT_MAIN_NEW,
      },
    })
  );
  expect(f2Reopened.id).toBe(f2Initial.id);
  expect(f2Reopened.status).toBe('open');

  // F3: Accepted-risk exception (medium) on CC6.2 with independent requester/approver separation.
  const f3 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, new Date(now.getTime() - 48 * HOUR_MS)), 'findings.file', {
      source: 'scanner',
      rule_id: 'gitleaks:generic-api-key',
      asset_key: 'repo:acme/billing-api',
      severity: 'medium',
      title: 'Synthetic sandbox webhook secret in billing unit fixture',
      anchor: 'test/fixtures/webhook.json:4',
      ref: 'staging',
      location: {
        path: 'test/fixtures/webhook.json',
        branch: 'staging',
        commit: COMMIT_STAGING,
      },
    })
  );
  await invoke(ctxFor(app, engineer, now), 'findings.assign', {
    id: f3.id,
    owner_account_id: engineerId,
  });
  const f3Exception = z.object({ id: z.guid() }).parse(
    await invoke(
      ctxFor(app, engineer, new Date(now.getTime() - 6 * HOUR_MS)),
      'workflow.exceptions_request',
      {
        finding_id: f3.id,
        days: 30,
        reason:
          'Non-production synthetic fixture isolated from billing secrets; rotating in sprint 14.',
      }
    )
  );
  await invoke(
    ctxFor(app, admin, new Date(now.getTime() - 5 * HOUR_MS)),
    'workflow.exceptions_decide',
    {
      id: f3Exception.id,
      decision: 'approve',
      note: 'Verified fixture token is non-routable and restricted to unit test fixtures.',
    }
  );

  // F4: Change-review finding filed on linked PR `pull:acme/billing-api#42` (CC5.1 / CC8.1).
  const f4 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, new Date(now.getTime() - 3 * HOUR_MS)), 'findings.file', {
      source: 'scanner',
      rule_id: 'zizmor:unpinned-uses',
      asset_key: 'pull:acme/billing-api#42',
      severity: 'high',
      title: 'Unpinned GitHub Action in billing deploy workflow',
      anchor: '.github/workflows/deploy.yml:18',
      ref: 'feat/ci-hardening',
      location: {
        path: '.github/workflows/deploy.yml',
        branch: 'feat/ci-hardening',
        commit: COMMIT_PR42,
      },
      evidence: {
        pull_number: 42,
        commit: COMMIT_PR42,
      },
    })
  );
  await invoke(ctxFor(app, engineer, now), 'findings.assign', {
    id: f4.id,
    owner_account_id: engineerId,
  });

  // F5: Verified auto-closed finding with `closure_evidence` (commit + job_id + engine) on CC6.7.
  const f5OpenedAt = new Date(now.getTime() - 72 * HOUR_MS);
  const f5ClosedAt = new Date(now.getTime() - 4 * HOUR_MS);
  const closureJobId = randomUUID();
  await app`
    insert into scan_jobs (id, kind, payload, state, run_after, created_at, finished_at)
    values (
      ${closureJobId}, 'code.scan', ${app.json({ repo: 'acme/billing-api', branch: 'main' })},
      'done', ${f5ClosedAt}, ${f5ClosedAt}, ${f5ClosedAt}
    )`;
  await app`
    insert into scan_engine_runs
      (job_id, job_kind, repo_id, repo_name, branch, engine, outcome, findings_count, failure_reason, partial_coverage, started_at, finished_at)
    values
      (${closureJobId}, 'code.scan', ${billingRepo.id}, 'acme/billing-api', 'main', 'opengrep', 'ok', 0, null, false, ${f5ClosedAt}, ${f5ClosedAt}),
      (${closureJobId}, 'code.scan', ${billingRepo.id}, 'acme/billing-api', 'staging', 'opengrep', 'ok', 0, null, false, ${f5ClosedAt}, ${f5ClosedAt})`;

  const f5 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, f5OpenedAt), 'findings.file', {
      source: 'scanner',
      rule_id: 'opengrep:panoptes-pqc-sha1',
      asset_key: 'repo:acme/billing-api',
      severity: 'high',
      title: 'Legacy SHA-1 webhook digest in billing settlement worker',
      anchor: 'src/settlement/signature.ts:24',
      ref: 'main',
      location: {
        path: 'src/settlement/signature.ts',
        branch: 'main',
        commit: COMMIT_PROD,
      },
    })
  );
  await invoke(ctxFor(app, engineer, f5OpenedAt), 'findings.assign', {
    id: f5.id,
    owner_account_id: engineerId,
  });
  await app.begin(async (tx) => {
    await setStatus(
      tx,
      [f5.id],
      'fixed',
      'Verified absent across main and staging by clean opengrep scan',
      SYSTEM,
      f5ClosedAt,
      {
        verifiedAbsentAt: f5ClosedAt,
        closureEvidence: {
          engine: 'opengrep',
          branches_verified: ['main', 'staging'],
          commits: {
            main: COMMIT_MAIN_NEW,
            staging: COMMIT_STAGING,
          },
          job_id: closureJobId,
          verified_at: f5ClosedAt.toISOString(),
          mode: 'auto_all_watched_branches',
        },
      }
    );
  });

  // F6 & F7: Findings on decommissioned `acme/billing-legacy` + detached PR `#17` (CC9.1 / CC3.1).
  //          Will be retired via two-step preview + retire_findings, NEVER counted as `fixed`!
  const f6 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, new Date(now.getTime() - 96 * HOUR_MS)), 'findings.file', {
      source: 'scanner',
      rule_id: 'eol:nodejs',
      asset_key: 'repo:acme/billing-legacy',
      severity: 'high',
      title: 'End-of-life Node.js 16 runtime in decommissioned billing-legacy',
      anchor: 'package.json:engines.node',
      ref: 'main',
      location: { path: 'package.json', branch: 'main' },
    })
  );
  await invoke(ctxFor(app, engineer, now), 'findings.assign', {
    id: f6.id,
    owner_account_id: engineerId,
  });
  const f7 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, new Date(now.getTime() - 90 * HOUR_MS)), 'findings.file', {
      source: 'scanner',
      rule_id: 'eol:python',
      asset_key: 'pull:acme/billing-legacy#17',
      severity: 'medium',
      title: 'Legacy migration helper on retired PR #17',
      anchor: 'scripts/migrate.py',
      ref: 'legacy/py-cleanup',
      location: { path: 'scripts/migrate.py', branch: 'legacy/py-cleanup' },
    })
  );
  await invoke(ctxFor(app, engineer, now), 'findings.assign', {
    id: f7.id,
    owner_account_id: engineerId,
  });

  // Preview and retire `acme/billing-legacy` (including detached PR #17) via REST + MCP checks.
  const preRetirePreview = reposRetirementPreview.output.parse(
    await invoke(ctxFor(app, readToken, now), 'repos.retirement_preview', {
      repo: 'acme/billing-legacy',
      include_pulls: true,
    })
  );
  expect(preRetirePreview.watched).toBe(false);
  expect(preRetirePreview.counts).toMatchObject({
    repo_active: 1,
    pull_active: 1,
    detached_pull_active: 1,
    total_active: 2,
    already_closed: 0,
    already_retired: 0,
  });
  expect(preRetirePreview.linked_pulls).toEqual([
    expect.objectContaining({
      asset_key: 'pull:acme/billing-legacy#17',
      pull_number: 17,
      detached: true,
      active_count: 1,
    }),
  ]);

  const retirementReason =
    'Decommissioned acme/billing-legacy after cutover to acme/billing-api; repository archived and traffic drained.';
  const retired = reposRetireFindings.output.parse(
    await invoke(ctxFor(app, admin, now), 'repos.retire_findings', {
      repo: 'acme/billing-legacy',
      include_pulls: true,
      reason: retirementReason,
      expected_scope_digest: preRetirePreview.scope_digest,
      idempotency_key: 'retire-acme-billing-legacy-2026q4',
    })
  );
  expect(retired.retired_count).toBe(2);
  expect([...retired.retired_finding_ids].sort()).toEqual([f6.id, f7.id].sort());

  // F8: Out-of-scope critical finding on `acme/billing-sandbox` -> must NEVER bleed into
  //     `acme-billing` SOC 2 scorecards or exports.
  const f8 = z.object({ id: z.guid() }).parse(
    await invoke(ctxFor(app, SYSTEM, hundredHoursAgo), 'findings.file', {
      source: 'scanner',
      rule_id: 'gitleaks:stripe-live-key',
      asset_key: 'repo:acme/billing-sandbox',
      severity: 'critical',
      title: 'Out-of-scope sandbox credential finding',
      ref: 'main',
      location: { path: 'sandbox/.env.sample', branch: 'main' },
    })
  );

  // ---------------------------------------------------------------------------
  // Dimension 10: Service-scoped SOC 2 controls (`controls.register`) & drills:
  // ---------------------------------------------------------------------------
  // Global (installation-wide) control record on ID.AM-02 must NOT bleed into `acme-billing`.
  await invoke(ctxFor(app, admin, now), 'controls.update', {
    framework: 'NIST CSF 2.0',
    control_id: 'ID.AM-02',
    revision: 0,
    action: 'submit',
    reference: 'GLOBAL-INV-2026',
    summary: 'Installation-wide inventory baseline.',
    valid_through: utcDateOffset(now, 180),
    evidence_kind: 'document',
    evidence_owner_account_id: adminId,
  });

  // Service-scoped `acme-billing` control evidence on ID.AM-02 (links to CC1.1, CC2.1, CC6.7).
  const r1 = z.object({ revision: z.int() }).parse(
    await invoke(ctxFor(app, admin, now), 'controls.update', {
      framework: 'NIST CSF 2.0',
      control_id: 'ID.AM-02',
      service_id: svcBilling!.id,
      revision: 0,
      action: 'assign',
      owner_account_id: adminId,
    })
  );
  const r2 = z.object({ revision: z.int() }).parse(
    await invoke(ctxFor(app, admin, now), 'controls.update', {
      framework: 'NIST CSF 2.0',
      control_id: 'ID.AM-02',
      service_id: svcBilling!.id,
      revision: r1.revision,
      action: 'submit',
      reference: 'BILLING-INV-2026-Q4',
      summary: 'Quarterly asset and SBOM inventory signoff for acme-billing.',
      valid_through: utcDateOffset(now, 180),
      evidence_kind: 'document',
      evidence_owner_account_id: engineerId,
    })
  );
  await invoke(ctxFor(app, admin, now), 'controls.update', {
    framework: 'NIST CSF 2.0',
    control_id: 'ID.AM-02',
    service_id: svcBilling!.id,
    revision: r2.revision,
    action: 'approve',
    slot: 1,
    review_note: 'Verified active service inventory matches acme/billing-api.',
  });

  // Service-scoped `acme-billing` control evidence on RC.RP-03 (links to A1.2, drill evidence).
  const b1 = z.object({ revision: z.int() }).parse(
    await invoke(ctxFor(app, admin, now), 'controls.update', {
      framework: 'NIST CSF 2.0',
      control_id: 'RC.RP-03',
      service_id: svcBilling!.id,
      revision: 0,
      action: 'submit',
      reference: 'BILLING-BKP-2026-Q4',
      summary: 'Point-in-time PostgreSQL backup restore verification for acme-billing.',
      valid_through: utcDateOffset(now, 90),
      evidence_kind: 'drill',
      evidence_owner_account_id: engineerId,
      drill_outcome: 'passed',
      next_due_date: utcDateOffset(now, 90),
    })
  );
  await invoke(ctxFor(app, admin, now), 'controls.update', {
    framework: 'NIST CSF 2.0',
    control_id: 'RC.RP-03',
    service_id: svcBilling!.id,
    revision: b1.revision,
    action: 'approve',
    slot: 1,
    review_note: 'Restore completed under 12-minute RTO objective.',
  });

  // Service-scoped `acme-billing` control evidence on CM-8 (links to CC3.4, CC8.1, CC9.2,
  // valid_through 20 days -> expiring_soon = true).
  const c1 = z.object({ revision: z.int() }).parse(
    await invoke(ctxFor(app, admin, now), 'controls.update', {
      framework: 'NIST SP 800-53 Rev. 5',
      control_id: 'CM-8',
      service_id: svcBilling!.id,
      revision: 0,
      action: 'submit',
      reference: 'BILLING-CHG-2026-Q4',
      summary: 'Branch protection and PR review policy attestation for acme/billing-api.',
      valid_through: utcDateOffset(now, 20),
      evidence_kind: 'policy',
      evidence_owner_account_id: engineerId,
    })
  );
  await invoke(ctxFor(app, admin, now), 'controls.update', {
    framework: 'NIST SP 800-53 Rev. 5',
    control_id: 'CM-8',
    service_id: svcBilling!.id,
    revision: c1.revision,
    action: 'approve',
    slot: 1,
    review_note: 'Required PR review and status checks confirmed on main.',
  });

  // Record append-only operational drills scoped to `acme-billing`.
  const irDrill = controlsDrillsRecord.output.parse(
    await invoke(ctxFor(app, admin, now), 'controls.drills_record', {
      framework: 'soc2',
      control_id: 'CC7.4',
      service_id: svcBilling!.id,
      drill_kind: 'incident_response',
      title: 'acme-billing Q4 Incident Response Tabletop',
      owner_account_id: engineerId,
      outcome: 'passed',
      performed_date: utcDateOffset(now, -2),
      next_due_date: utcDateOffset(now, 90),
      valid_through: utcDateOffset(now, 20),
      evidence_ref: 'IR-DRILL-ACME-2026-Q4',
      notes: 'Simulated credential revocation and pager escalation met 15-minute target.',
    })
  );
  const backupDrill = controlsDrillsRecord.output.parse(
    await invoke(ctxFor(app, admin, now), 'controls.drills_record', {
      framework: 'soc2',
      control_id: 'A1.2',
      service_id: svcBilling!.id,
      drill_kind: 'backup_restore',
      title: 'acme-billing Q4 Backup Restore Verification',
      owner_account_id: engineerId,
      outcome: 'passed',
      performed_date: utcDateOffset(now, -3),
      next_due_date: utcDateOffset(now, 90),
      valid_through: utcDateOffset(now, 90),
      evidence_ref: 'BKP-DRILL-ACME-2026-Q4',
      notes: 'Synthetic billing ledger snapshot restored cleanly to isolated Postgres 17 instance.',
    })
  );

  // Use a slightly later read timestamp so all DB trigger timestamps (`statement_timestamp()`)
  // written during seeding fall strictly inside `<= readAt`.
  const readAt = new Date(Date.now() + 5_000);

  return {
    now,
    readAt,
    adminId,
    engineerId,
    admin,
    engineer,
    readToken,
    runToken,
    adminToken,
    billingServiceId: svcBilling!.id,
    sandboxServiceId: svcSandbox!.id,
    closureJobId,
    f1OpenSlaBreachId: f1.id,
    f2ReopenedId: f2Initial.id,
    f2FirstSeenAt,
    f2ReopenedAt,
    f3AcceptedRiskId: f3.id,
    f3ExceptionId: f3Exception.id,
    f4PrChangeReviewId: f4.id,
    f5VerifiedClosedId: f5.id,
    f5ClosedAt,
    f6LegacyRepoId: f6.id,
    f7LegacyDetachedPrId: f7.id,
    f8SandboxOutOfScopeId: f8.id,
    retirementRunId: retired.run_id,
    retirementReason,
    irDrillId: irDrill.id,
    backupDrillId: backupDrill.id,
  };
}

describe('SOC 2 evidence request rehearsal and cross-surface reconciliation', () => {
  it('reconciles all 10 auditor dimensions 1:1 across REST/capabilities, read-only MCP, and JSON/CSV/Markdown/OSCAL/packet/audit exports', () =>
    withRuntimeTestDb(async (app, owner) => {
      const fx = await seedSoc2Rehearsal(app, owner);

      // Verify MCP exposure boundary: read-only evidence tools are exposed; human-approval writes
      // and session-only control desk operations are strictly excluded from MCP.
      for (const expectedMcp of [
        'workflow_tickets',
        'findings_get',
        'findings_search',
        'pulls_list',
        'pulls_get',
        'workflow_exceptions_list',
        'compliance_scorecard_get',
        'controls_framework_coverage',
        'controls_drills_list',
        'repos_retirement_preview',
        'reports_posture',
        'audit_search',
      ]) {
        expect(mcpTools.has(expectedMcp), `expected MCP tool ${expectedMcp}`).toBe(true);
      }
      for (const excludedMcp of [
        'repos_retire_findings',
        'controls_register',
        'controls_packet',
        'controls_drills_record',
        'workflow_exceptions_decide',
      ]) {
        expect(mcpTools.has(excludedMcp), `MCP must not expose ${excludedMcp}`).toBe(false);
      }
      expect(exposedOverMcp(reposRetireFindings)).toBe(false);
      expect(exposedOverMcp(controlsRegister)).toBe(false);
      expect(exposedOverMcp(controlsDrillsRecord)).toBe(false);

      // Read-only MCP token cannot execute writes.
      await expectCode(
        invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'compliance_evidence_export', {
          framework: 'soc2',
          format: 'json',
          service_id: fx.billingServiceId,
        }),
        'forbidden'
      );

      // =========================================================================
      // 1 & 2 & 3. Finding IDs, Owners, and 7-day vs 72-hour SLA Clock Parity
      // =========================================================================
      const restTickets = workflowTicketsOutputSchema.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'workflow.tickets', {
          queue: 'all',
          repo: 'acme/billing-api',
          include_pulls: true,
          limit: 50,
        })
      );
      const mcpTickets = workflowTicketsOutputSchema.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'workflow_tickets', {
          queue: 'all',
          repo: 'acme/billing-api',
          include_pulls: true,
          limit: 50,
        })
      );
      // Exact UUID + owner + due_at + clock_policy parity between REST and MCP.
      expect(mcpTickets.items.map((t) => t.id)).toEqual(restTickets.items.map((t) => t.id));
      expect(restTickets.items.map((t) => t.id).sort()).toEqual(
        [fx.f1OpenSlaBreachId, fx.f2ReopenedId, fx.f4PrChangeReviewId].sort()
      );
      expect(restTickets.clock_policy?.work_queue_deadline.critical_hours).toBe(168);
      expect(restTickets.clock_policy?.framework_remediation_sla.critical_hours).toBe(72);
      expect(mcpTickets.clock_policy).toEqual(restTickets.clock_policy);

      // F1: 100h old -> within 7d (168h) work queue deadline (overdue=false), yet breaches 72h SOC 2 SLA!
      const t1 = restTickets.items.find((t) => t.id === fx.f1OpenSlaBreachId)!;
      expect(t1.owner_account_id).toBe(fx.engineerId);
      expect(t1.owner_name?.text).toBe('Billing Tech Lead');
      expect(t1.overdue).toBe(false);
      expect(t1.due_at).not.toBeNull();
      expect(t1.source_commit).toBe(COMMIT_MAIN_NEW);

      const restF1 = findingsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.get', {
          id: fx.f1OpenSlaBreachId,
        })
      );
      const mcpF1 = findingsGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_get', {
          id: fx.f1OpenSlaBreachId,
        })
      );
      expect(mcpF1).toEqual(restF1);
      expect(restF1.owner_account_id).toBe(fx.engineerId);
      expect(restF1.owner_name?.text).toBe('Billing Tech Lead');
      expect(restF1.due_at).toEqual(t1.due_at);
      expect(restF1.overdue).toBe(false);

      // Dimension 7: Deployment correlation clearly distinguishes live deployed revision vs observed repo commit!
      expect(restF1.deployment_status).toBe('ahead_of_prod');
      expect(restF1.verification.last_observed_commit).toBe(COMMIT_MAIN_NEW);
      expect(restF1.verification.deployed_state).toMatchObject({
        deployment_status: 'ahead_of_prod',
        deployed_revision: COMMIT_PROD,
        production_revision: COMMIT_PROD,
        staging_revision: COMMIT_STAGING,
        matches_observed_commit: false,
      });
      expect(restF1.verification.deployed_state.note).toContain('differs');

      // Reconcile `findings.search` across REST and MCP for all `acme/billing-api` findings (active + closed).
      const restSearchApi = findingsSearch.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.search', {
          repo: 'acme/billing-api',
          include_pulls: true,
          limit: 50,
        })
      );
      const mcpSearchApi = findingsSearch.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_search', {
          repo: 'acme/billing-api',
          include_pulls: true,
          limit: 50,
        })
      );
      expect(mcpSearchApi).toEqual(restSearchApi);
      expect(restSearchApi.items.map((i) => i.id).sort()).toEqual(
        [
          fx.f1OpenSlaBreachId,
          fx.f2ReopenedId,
          fx.f3AcceptedRiskId,
          fx.f4PrChangeReviewId,
          fx.f5VerifiedClosedId,
        ].sort()
      );
      // Owner ID and display name preserved on EVERY finding (open, triaged, accepted_risk, and fixed!).
      for (const item of restSearchApi.items) {
        expect(item.owner_account_id).toBe(fx.engineerId);
        expect(item.owner_name?.text).toBe('Billing Tech Lead');
      }

      // =========================================================================
      // 5. Reopening (UUID stability, reopened_at, SLA continuity, comment + history)
      // =========================================================================
      const restF2 = findingsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.get', {
          id: fx.f2ReopenedId,
        })
      );
      const mcpF2 = findingsGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_get', {
          id: fx.f2ReopenedId,
        })
      );
      expect(mcpF2).toEqual(restF2);
      expect(restF2.status).toBe('open');
      expect(restF2.owner_account_id).toBe(fx.engineerId);
      expect(restF2.owner_name?.text).toBe('Billing Tech Lead');
      expect(restF2.first_seen_at).toEqual(fx.f2FirstSeenAt);
      expect(restF2.reopened_at).toEqual(fx.f2ReopenedAt);
      expect(restF2.resolved_at).toBeNull();
      expect(restF2.overdue).toBe(true); // 10d > 7d work queue deadline (clock did NOT reset!)
      expect(restF2.verification.reopened_at).toEqual(fx.f2ReopenedAt);
      expect(restF2.verification.sla_reopen_policy).toContain('first_seen_at');
      expect(restF2.comments.some((c) => c.body.text.includes('Reopened on regression'))).toBe(
        true
      );
      const searchF2 = restSearchApi.items.find((i) => i.id === fx.f2ReopenedId)!;
      expect(searchF2.verification_summary.reopened_at).toEqual(fx.f2ReopenedAt);

      // =========================================================================
      // 4. Exceptions (`accepted_risk` with documented reason & independent approver)
      // =========================================================================
      const restF3 = findingsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.get', {
          id: fx.f3AcceptedRiskId,
        })
      );
      const mcpF3 = findingsGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_get', {
          id: fx.f3AcceptedRiskId,
        })
      );
      expect(mcpF3).toEqual(restF3);
      expect(restF3.status).toBe('accepted_risk');
      expect(restF3.request_state).toBe('approved');
      expect(restF3.expires_at).not.toBeNull();
      expect(restF3.suppressed_reason?.text).toContain('sprint 14');
      expect(restF3.owner_account_id).toBe(fx.engineerId);
      expect(restF3.owner_name?.text).toBe('Billing Tech Lead');
      expect(restF3.deployment_status).toBe('staging_only');

      const restExceptions = exceptionsListOutputSchema.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'workflow.exceptions_list', {
          finding_id: fx.f3AcceptedRiskId,
        })
      );
      const mcpExceptions = exceptionsListOutputSchema.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'workflow_exceptions_list', {
          finding_id: fx.f3AcceptedRiskId,
        })
      );
      expect(restExceptions.items).toHaveLength(1);
      expect(mcpExceptions.items).toHaveLength(1);
      expect(restExceptions.items[0]).toMatchObject({
        id: fx.f3ExceptionId,
        finding_id: fx.f3AcceptedRiskId,
        state: 'approved',
        requester: { untrusted: true, text: 'Billing Tech Lead' },
        reviewer: { untrusted: true, text: 'Security Lead' },
      });
      expect(mcpExceptions.items[0]?.id).toBe(fx.f3ExceptionId);
      expect(mcpExceptions.items[0]?.reviewer?.text).toBe('Security Lead');

      // =========================================================================
      // 6. Change Review Provenance (linked PR #42 + commit SHA + review comments)
      // =========================================================================
      const restPullsList = pullsList.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'pulls.list', {
          repo: 'acme/billing-api',
          state: 'open',
        })
      );
      const mcpPullsList = pullsList.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'pulls_list', {
          repo: 'acme/billing-api',
          state: 'open',
        })
      );
      expect(mcpPullsList).toEqual(restPullsList);
      expect(restPullsList.items).toHaveLength(1);
      expect(restPullsList.items[0]).toMatchObject({
        repo: 'acme/billing-api',
        number: 42,
        head_sha: COMMIT_PR42,
        scanned_sha: COMMIT_PR42,
        findings_open: 1,
        review_state: 'read',
      });

      const restPull42 = pullsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'pulls.get', {
          repo: 'acme/billing-api',
          number: 42,
        })
      );
      const mcpPull42 = pullsGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'pulls_get', {
          repo: 'acme/billing-api',
          number: 42,
        })
      );
      expect(mcpPull42).toEqual(restPull42);
      expect(restPull42.findings.map((f) => f.id)).toEqual([fx.f4PrChangeReviewId]);
      expect(restPull42.review.state).toBe('read');
      expect(restPull42.review.comments.text).toContain('Pin deploy action');

      const restF4 = findingsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.get', {
          id: fx.f4PrChangeReviewId,
        })
      );
      expect(restF4.asset.key).toBe('pull:acme/billing-api#42');
      expect(restF4.verification.last_observed_commit).toBe(COMMIT_PR42);

      // =========================================================================
      // 8. Verified Closure (`closure_evidence` commit + job_id + engine)
      // =========================================================================
      const restF5 = findingsGet.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.get', {
          id: fx.f5VerifiedClosedId,
        })
      );
      const mcpF5 = findingsGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_get', {
          id: fx.f5VerifiedClosedId,
        })
      );
      expect(mcpF5).toEqual(restF5);
      expect(restF5.status).toBe('fixed');
      expect(restF5.owner_account_id).toBe(fx.engineerId);
      expect(restF5.owner_name?.text).toBe('Billing Tech Lead');
      expect(restF5.verified_absent_at).toEqual(fx.f5ClosedAt);
      expect(restF5.verification.closure_evidence).toEqual({
        engine: 'opengrep',
        branches_verified: ['main', 'staging'],
        commits: { main: COMMIT_MAIN_NEW, staging: COMMIT_STAGING },
        job_id: fx.closureJobId,
        verified_at: fx.f5ClosedAt.toISOString(),
        mode: 'auto_all_watched_branches',
      });
      expect(restF5.verification.repository_state).toBe('clean_all_watched');
      const searchF5 = restSearchApi.items.find((i) => i.id === fx.f5VerifiedClosedId)!;
      expect(searchF5.verification_summary.verified_absent_at).toEqual(fx.f5ClosedAt);
      expect(searchF5.verification_summary.closure_mode).toBe('auto_all_watched_branches');

      // =========================================================================
      // 9. Repository Retirement (`acme/billing-legacy` + detached PR #17)
      // =========================================================================
      const restPostRetire = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'repos.retirement_preview', {
          repo: 'acme/billing-legacy',
          include_pulls: true,
        })
      );
      const mcpPostRetire = reposRetirementPreview.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'repos_retirement_preview', {
          repo: 'acme/billing-legacy',
          include_pulls: true,
        })
      );
      expect(mcpPostRetire).toEqual(restPostRetire);
      expect(restPostRetire.counts).toMatchObject({
        total_active: 0,
        already_closed: 2,
        already_retired: 2,
      });

      // Zero active workflow tickets remain for `acme/billing-legacy`.
      const legacyTickets = workflowTicketsOutputSchema.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'workflow.tickets', {
          queue: 'all',
          repo: 'acme/billing-legacy',
          include_pulls: true,
        })
      );
      expect(legacyTickets.items).toHaveLength(0);

      // Retired findings preserve UUID, owner, decommission reason, and `retired` status.
      const restLegacySearch = findingsSearch.output.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'findings.search', {
          repo: 'acme/billing-legacy',
          include_pulls: true,
        })
      );
      const mcpLegacySearch = findingsSearch.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_search', {
          repo: 'acme/billing-legacy',
          include_pulls: true,
        })
      );
      expect(mcpLegacySearch).toEqual(restLegacySearch);
      expect(restLegacySearch.items.map((i) => i.id).sort()).toEqual(
        [fx.f6LegacyRepoId, fx.f7LegacyDetachedPrId].sort()
      );
      for (const id of [fx.f6LegacyRepoId, fx.f7LegacyDetachedPrId]) {
        const detail = findingsGet.output.parse(
          await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'findings_get', { id })
        );
        expect(detail.status).toBe('retired');
        expect(detail.suppressed_reason?.text).toBe(fx.retirementReason);
        expect(detail.owner_account_id).toBe(fx.engineerId);
        expect(detail.owner_name?.text).toBe('Billing Tech Lead');
        expect(detail.comments.some((c) => c.body.text.includes('retired ('))).toBe(true);
      }

      // =========================================================================
      // 10. Service-Scoped SOC 2 Scorecard, Controls Register, Drills & Exports
      // =========================================================================
      const restScorecard = complianceScorecardGet.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'compliance.scorecard_get', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      const mcpScorecard = complianceScorecardGet.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'compliance_scorecard_get', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      expect(mcpScorecard).toEqual(restScorecard);
      expect(restScorecard.not_audit_attestation_notice).toBe(NOT_AUDIT_ATTESTATION_NOTICE);
      expect(restScorecard.coverage_scope).toMatchObject({
        mode: 'service',
        service_id: fx.billingServiceId,
        service_name: { untrusted: true, text: 'acme-billing' },
        workspace_count: 2,
      });
      expect(restScorecard.coverage_scope.repositories.map((r) => r.text)).toEqual([
        'acme/billing-api',
        'acme/billing-legacy',
      ]);
      expect(restScorecard.clock_policy.work_queue_deadline.critical_hours).toBe(168);
      expect(restScorecard.clock_policy.framework_remediation_sla.critical_hours).toBe(72);

      const soc2 = restScorecard.frameworks[0]!;
      expect(soc2.total_controls).toBe(28);
      expect(soc2.pass_controls).toBe(9);
      expect(soc2.warn_controls).toBe(1);
      expect(soc2.fail_controls).toBe(6);
      expect(soc2.not_run_controls).toBe(12);
      // Open findings in scope: F1 (critical, 100h -> SLA breach), F2 (critical, 10d -> SLA breach),
      // F4 (high, 3h -> within 336h SLA). Total open = 3, SLA breaches = 2.
      // F8 (acme/billing-sandbox) is strictly excluded! F6 & F7 (retired) are strictly excluded!
      expect(soc2.open_findings).toBe(3);
      expect(soc2.sla_breaches).toBe(2);
      expect(soc2.drills_recorded).toBe(2);

      const byCtrl = new Map(soc2.controls.map((c) => [c.control_id, c]));
      // CC3.2: F1 open critical (>72h SLA breach)
      expect(byCtrl.get('CC3.2')).toMatchObject({
        status: 'fail',
        open_findings: 1,
        sla_breaches: 1,
      });
      // CC6.1: F2 reopened critical (10d old -> SLA breach)
      expect(byCtrl.get('CC6.1')).toMatchObject({
        status: 'fail',
        open_findings: 1,
        sla_breaches: 1,
      });
      // CC6.2: ONLY F3 accepted_risk (NOT F8 sandbox critical!) -> warn, 0 open, 1 accepted_risk
      expect(byCtrl.get('CC6.2')).toMatchObject({
        status: 'warn',
        open_findings: 0,
        accepted_risk_findings: 1,
        sla_breaches: 0,
      });
      // CC6.8: F5 verified closed + SBOM -> pass
      expect(byCtrl.get('CC6.8')).toMatchObject({
        status: 'pass',
        open_findings: 0,
      });
      // CC7.1: F1 + F2 open critical -> fail, 2 open, 2 SLA breaches
      expect(byCtrl.get('CC7.1')).toMatchObject({
        status: 'fail',
        open_findings: 2,
        sla_breaches: 2,
      });
      // CC8.1: F4 open high on PR #42 + CM-8 approved desk evidence -> fail (1 open, 0 SLA breach)
      expect(byCtrl.get('CC8.1')).toMatchObject({
        status: 'fail',
        open_findings: 1,
        sla_breaches: 0,
        desk_approved_evidence: 1,
        evidence_owner: { untrusted: true, text: 'Billing Tech Lead' },
        expiring_soon_count: 1,
      });
      // CC9.1: ONLY retired findings F6 & F7 -> MUST stay `not_run` (NEVER counted as fixed pass!)
      expect(byCtrl.get('CC9.1')).toMatchObject({
        status: 'not_run',
        open_findings: 0,
        accepted_risk_findings: 0,
        evidence_count: 0,
      });
      // CC1.1 / CC2.1: ID.AM-02 approved desk evidence (owner Security Lead) -> pass
      expect(byCtrl.get('CC1.1')).toMatchObject({
        status: 'pass',
        desk_approved_evidence: 1,
        evidence_owner: { untrusted: true, text: 'Security Lead' },
      });
      expect(byCtrl.get('CC1.1')?.last_reviewed_at).not.toBeNull();
      expect(byCtrl.get('CC1.1')?.earliest_expiry_at).not.toBeNull();
      // CC7.4: IR drill -> pass
      expect(byCtrl.get('CC7.4')).toMatchObject({
        status: 'pass',
        drill_count: 1,
        evidence_owner: { untrusted: true, text: 'Billing Tech Lead' },
        expiring_soon_count: 1,
      });
      expect(byCtrl.get('CC7.4')?.latest_drill?.outcome).toBe('passed');
      // A1.2: RC.RP-03 desk evidence + backup restore drill -> pass
      expect(byCtrl.get('A1.2')).toMatchObject({
        status: 'pass',
        desk_approved_evidence: 1,
        drill_count: 1,
        evidence_owner: { untrusted: true, text: 'Billing Tech Lead' },
      });

      // Verify `controls.framework_coverage` matches `compliance.scorecard_get` control count &
      // open/accepted counts across REST and MCP!
      const restCoverage = controlsFrameworkCoverage.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'controls.framework_coverage', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      const mcpCoverage = controlsFrameworkCoverage.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'controls_framework_coverage', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      expect(mcpCoverage).toEqual(restCoverage);
      const covSoc2 = restCoverage.frameworks[0]!;
      expect(covSoc2.total_controls).toBe(soc2.total_controls);
      expect(covSoc2.open_findings).toBe(soc2.open_findings);
      expect(covSoc2.controls.find((c) => c.control_id === 'CC7.4')?.status).toBe('passing');
      expect(covSoc2.controls.find((c) => c.control_id === 'A1.2')?.status).toBe('passing');
      expect(covSoc2.controls.find((c) => c.control_id === 'CC9.1')?.status).toBe('unverified');
      expect(covSoc2.controls.find((c) => c.control_id === 'CC6.2')).toMatchObject({
        open_findings: 0,
        accepted_risk_findings: 1,
        status: 'unverified',
      });

      // Reconcile `controls.drills_list` across REST and MCP.
      const restDrills = controlsDrillsList.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'controls.drills_list', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      const mcpDrills = controlsDrillsList.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'controls_drills_list', {
          framework: 'soc2',
          service_id: fx.billingServiceId,
        })
      );
      expect(mcpDrills).toEqual(restDrills);
      expect(restDrills.items.map((d) => d.id).sort()).toEqual(
        [fx.irDrillId, fx.backupDrillId].sort()
      );

      // Reconcile `controls.register` and `controls.packet` (service-scoped, zero global bleed,
      // zero account UUIDs in exported packet).
      const nistCsfReg = controlsRegister.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'controls.register', {
          framework: 'NIST CSF 2.0',
          service_id: fx.billingServiceId,
        })
      );
      expect(nistCsfReg.service_scope).toMatchObject({
        mode: 'service',
        service_id: fx.billingServiceId,
        service_name: { untrusted: true, text: 'acme-billing' },
      });
      const idAm02 = nistCsfReg.controls.find((c) => c.id === 'ID.AM-02')!;
      expect(idAm02.owner?.text).toBe('Security Lead');
      expect(idAm02.evidence).toHaveLength(1);
      expect(idAm02.evidence[0]).toMatchObject({
        reference: { untrusted: true, text: 'BILLING-INV-2026-Q4' },
        status: 'approved',
        evidence_owner: { untrusted: true, text: 'Billing Tech Lead' },
      });
      expect(idAm02.evidence[0]?.reviewed_at).not.toBeNull();
      expect(idAm02.evidence[0]?.expires_at).not.toBeNull();

      const packet = controlPacket.parse(
        await invoke(ctxFor(app, fx.engineer, fx.readAt), 'controls.packet', {
          framework: 'NIST CSF 2.0',
          service_id: fx.billingServiceId,
        })
      );
      expect(packet.json.text).not.toContain(fx.adminId);
      expect(packet.json.text).not.toContain(fx.engineerId);
      expect(packet.json.text).not.toContain('GLOBAL-INV-2026');
      const parsedPacket = JSON.parse(packet.json.text) as {
        scope_mode: string;
        service_name: string | null;
        not_audit_attestation_notice: string;
        controls: Array<{
          id: string;
          owner: string | null;
          evidence: Array<{
            reference: string;
            status: string;
            evidence_owner: string | null;
            reviewed_at: string | null;
            expires_at: string;
          }>;
        }>;
      };
      expect(parsedPacket.scope_mode).toBe('service');
      expect(parsedPacket.service_name).toBe('acme-billing');
      expect(parsedPacket.not_audit_attestation_notice.toLowerCase()).toContain('not');
      const packetIdAm02 = parsedPacket.controls.find((c) => c.id === 'ID.AM-02')!;
      expect(packetIdAm02.owner).toBe('Security Lead');
      expect(packetIdAm02.evidence[0]).toMatchObject({
        reference: 'BILLING-INV-2026-Q4',
        status: 'approved',
        evidence_owner: 'Billing Tech Lead',
        reviewed_at: idAm02.evidence[0]?.reviewed_at?.toISOString(),
        expires_at: idAm02.evidence[0]?.expires_at.toISOString(),
      });

      // =========================================================================
      // Cross-check ALL 4 compliance evidence export formats (JSON, CSV, MD, OSCAL)
      // against `compliance.scorecard_get` control-by-control!
      // =========================================================================
      const exportsByFormat = new Map<
        'json' | 'csv' | 'markdown' | 'oscal_summary',
        z.output<typeof complianceEvidenceExport.output>
      >();
      for (const fmt of ['json', 'csv', 'markdown', 'oscal_summary'] as const) {
        const res = complianceEvidenceExport.output.parse(
          await invoke(ctxFor(app, fx.runToken, fx.readAt), 'compliance.evidence_export', {
            framework: 'soc2',
            format: fmt,
            service_id: fx.billingServiceId,
          })
        );
        const digest = createHash('sha256').update(res.content.text, 'utf8').digest('hex');
        expect(res.digest_sha256, fmt).toBe(digest);
        expect(res.export.digest_sha256, fmt).toBe(digest);
        expect(res.not_audit_attestation_notice, fmt).toBe(NOT_AUDIT_ATTESTATION_NOTICE);
        expect(res.content.text, fmt).toContain(COMPLIANCE_EVIDENCE_NOTE);
        expect(res.content.text, fmt).toContain(NOT_AUDIT_ATTESTATION_NOTICE);
        exportsByFormat.set(fmt, res);
      }

      // (a) JSON export 1:1 parity with `compliance.scorecard_get`
      const jsonBundle = JSON.parse(exportsByFormat.get('json')!.content.text) as {
        coverage_scope: { mode: string; service_name: string; repositories: string[] };
        clock_policy: {
          work_queue_deadline: { critical_hours: number };
          framework_remediation_sla: { critical_hours: number };
        };
        totals: {
          open_findings: number;
          sla_breaches: number;
          drills_recorded: number;
          expiring_soon_evidence: number;
        };
        frameworks: Array<{
          framework: string;
          open_findings: number;
          sla_breaches: number;
          drills_recorded: number;
          expiring_soon_evidence: number;
          expired_evidence: number;
          controls: Array<{
            control_id: string;
            status: string;
            open_findings: number;
            accepted_risk_findings: number;
            sla_breaches: number;
            drill_count: number;
            evidence_owner: string | null;
            desk_approved_evidence: number;
          }>;
        }>;
      };
      expect(jsonBundle.coverage_scope).toMatchObject({
        mode: 'service',
        service_name: 'acme-billing',
        repositories: ['acme/billing-api', 'acme/billing-legacy'],
      });
      expect(jsonBundle.clock_policy.work_queue_deadline.critical_hours).toBe(168);
      expect(jsonBundle.clock_policy.framework_remediation_sla.critical_hours).toBe(72);
      const jsonSoc2 = jsonBundle.frameworks[0]!;
      expect(jsonSoc2.open_findings).toBe(soc2.open_findings);
      expect(jsonSoc2.sla_breaches).toBe(soc2.sla_breaches);
      expect(jsonSoc2.drills_recorded).toBe(soc2.drills_recorded);
      expect(jsonSoc2.expiring_soon_evidence).toBe(soc2.expiring_soon_evidence);
      expect(jsonSoc2.expired_evidence).toBe(soc2.expired_evidence);
      expect(jsonSoc2.controls).toHaveLength(soc2.controls.length);

      // (b) CSV export 1:1 parity with `compliance.scorecard_get`
      const csvText = exportsByFormat.get('csv')!.content.text;
      expect(csvText).toContain('# Clock policy:');
      expect(csvText).toContain('7 days / 168 hours');
      expect(csvText).toContain('72 hours');
      const csvRows = parseCsvRows(csvText);
      expect(csvRows).toHaveLength(soc2.controls.length);
      const csvByCtrl = new Map(csvRows.map((row) => [row.control_id, row]));

      // (c) OSCAL summary 1:1 parity with `compliance.scorecard_get`
      const oscalBundle = JSON.parse(exportsByFormat.get('oscal_summary')!.content.text) as {
        'assessment-results': {
          results: Array<{
            props: Array<{ name: string; value: string }>;
            observations: Array<{
              'control-id': string;
              status: string;
              'open-findings': number;
              'accepted-risk-findings': number;
              'sla-breaches': number;
              'sla-at-risk': number;
              'drill-count': number;
              'latest-drill-outcome': string | null;
              'evidence-owner': string | null;
              'desk-approved-evidence': number;
            }>;
          }>;
        };
      };
      const oscalRes = oscalBundle['assessment-results'].results[0]!;
      const oscalProps = new Map(oscalRes.props.map((p) => [p.name, p.value]));
      expect(oscalProps.get('scope_mode')).toBe('service');
      expect(oscalProps.get('service_id')).toBe(fx.billingServiceId);
      expect(oscalProps.get('service_name')).toBe('acme-billing');
      expect(oscalProps.get('repositories')).toBe('acme/billing-api,acme/billing-legacy');
      expect(oscalProps.get('open_findings')).toBe(String(soc2.open_findings));
      expect(oscalProps.get('sla_breaches')).toBe(String(soc2.sla_breaches));
      expect(oscalProps.get('drills_recorded')).toBe(String(soc2.drills_recorded));
      expect(oscalProps.get('work_queue_critical_hours')).toBe('168');
      expect(oscalProps.get('framework_sla_critical_hours')).toBe('72');
      const oscalByCtrl = new Map(oscalRes.observations.map((o) => [o['control-id'], o]));

      // (d) Markdown export includes every control row and reconciles every count
      const mdText = exportsByFormat.get('markdown')!.content.text;
      expect(mdText).toContain('acme-billing');
      expect(mdText).toContain('7 days / 168 hours');
      expect(mdText).toContain('72 hours');
      expect(mdText).not.toContain('| Readiness |');

      // Exhaustive per-control reconciliation across Scorecard (REST & MCP), JSON, CSV, OSCAL, and MD!
      for (const ctrl of soc2.controls) {
        const j = jsonSoc2.controls.find((c) => c.control_id === ctrl.control_id)!;
        const c = csvByCtrl.get(ctrl.control_id)!;
        const o = oscalByCtrl.get(ctrl.control_id)!;
        expect(j.status, `json ${ctrl.control_id}`).toBe(ctrl.status);
        expect(j.open_findings, `json ${ctrl.control_id}`).toBe(ctrl.open_findings);
        expect(j.accepted_risk_findings, `json ${ctrl.control_id}`).toBe(
          ctrl.accepted_risk_findings
        );
        expect(j.sla_breaches, `json ${ctrl.control_id}`).toBe(ctrl.sla_breaches);
        expect(j.drill_count, `json ${ctrl.control_id}`).toBe(ctrl.drill_count);
        expect(j.evidence_owner, `json ${ctrl.control_id}`).toBe(ctrl.evidence_owner?.text ?? null);

        expect(c.status, `csv ${ctrl.control_id}`).toBe(ctrl.status);
        expect(Number(c.open_findings), `csv ${ctrl.control_id}`).toBe(ctrl.open_findings);
        expect(Number(c.accepted_risk_findings), `csv ${ctrl.control_id}`).toBe(
          ctrl.accepted_risk_findings
        );
        expect(Number(c.sla_breaches), `csv ${ctrl.control_id}`).toBe(ctrl.sla_breaches);
        expect(Number(c.drill_count), `csv ${ctrl.control_id}`).toBe(ctrl.drill_count);
        expect(c.evidence_owner, `csv ${ctrl.control_id}`).toBe(ctrl.evidence_owner?.text ?? '');

        expect(o.status, `oscal ${ctrl.control_id}`).toBe(ctrl.status);
        expect(o['open-findings'], `oscal ${ctrl.control_id}`).toBe(ctrl.open_findings);
        expect(o['accepted-risk-findings'], `oscal ${ctrl.control_id}`).toBe(
          ctrl.accepted_risk_findings
        );
        expect(o['sla-breaches'], `oscal ${ctrl.control_id}`).toBe(ctrl.sla_breaches);
        expect(o['drill-count'], `oscal ${ctrl.control_id}`).toBe(ctrl.drill_count);
        expect(o['evidence-owner'], `oscal ${ctrl.control_id}`).toBe(
          ctrl.evidence_owner?.text ?? null
        );
        expect(o['desk-approved-evidence'], `oscal ${ctrl.control_id}`).toBe(
          ctrl.desk_approved_evidence
        );

        expect(mdText, `md ${ctrl.control_id}`).toContain(`| ${ctrl.control_id} |`);
      }

      // =========================================================================
      // Reconcile `reports.posture` (REST + MCP) and `audit.search` (REST + MCP)!
      // =========================================================================
      const restReport = reportsPosture.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'reports.posture', { days: 30 })
      );
      const mcpReport = reportsPosture.output.parse(
        await invokeMcpTool(ctxFor(app, fx.readToken, fx.readAt), 'reports_posture', { days: 30 })
      );
      expect(mcpReport).toEqual(restReport);
      // Period history counts clearly separate fixed, accepted_risk, reopened, and retired!
      expect(restReport.total.reopened).toBeGreaterThanOrEqual(1);
      expect(restReport.total.accepted_risk).toBe(1);
      expect(restReport.total.retired).toBe(2);
      // Fixed counts verified closure F5 + F2's earlier fix (2), NEVER the 2 retired legacy findings!
      expect(restReport.total.fixed).toBe(2);
      expect(restReport.accepted.map((a) => a.id)).toContain(fx.f3AcceptedRiskId);

      // Reconcile audit log trail across REST and MCP (admin token).
      const restAudit = auditSearch.output.parse(
        await invoke(ctxFor(app, fx.admin, fx.readAt), 'audit.search', { limit: 100 })
      );
      const mcpAudit = auditSearch.output.parse(
        await invokeMcpTool(ctxFor(app, fx.adminToken, fx.readAt), 'audit_search', { limit: 100 })
      );
      expect(mcpAudit.items.map((e) => e.id)).toEqual(restAudit.items.map((e) => e.id));
      const auditedCaps = new Set(
        restAudit.items.filter((e) => e.outcome === 'ok').map((e) => e.capability)
      );
      for (const expectedWrite of [
        'findings.assign',
        'findings.triage',
        'workflow.exceptions_request',
        'workflow.exceptions_decide',
        'repos.retire_findings',
        'controls.update',
        'controls.drills_record',
        'compliance.evidence_export',
      ]) {
        expect(auditedCaps.has(expectedWrite), `audit_log missing ${expectedWrite}`).toBe(true);
      }
      const retireAudit = restAudit.items.find(
        (e) => e.capability === 'repos.retire_findings' && e.outcome === 'ok'
      );
      expect(retireAudit).toBeDefined();
      expect(retireAudit?.args.text).toContain('acme/billing-legacy');
      expect(retireAudit?.args.text).toContain('Decommissioned acme/billing-legacy');
    }));
});
