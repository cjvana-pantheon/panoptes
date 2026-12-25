// Starts a disposable Panoptes API server backed by an isolated migrated PostgreSQL 17
// database seeded with synthetic Northwind Ledger / acme.example operational data, and
// issues an authenticated Playwright storageState file (mode 0600) for Buttonmash.
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ensureDetectionRows } from '@panoptes/capabilities';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { startServer } from '../apps/api/src/server.js';

async function seedSyntheticData(owner: Sql, accountId: string) {
  const [repo] = await owner<{ id: string }[]>`
    insert into repos (name, url, branches)
    values ('northwind/ledger-api', 'https://github.com/northwind/ledger-api.git', array['main'])
    returning id`;
  const [asset] = await owner<{ id: string }[]>`
    insert into assets (key, kind, name)
    values ('repo:northwind/ledger-api', 'repo', 'northwind/ledger-api')
    returning id`;
  if (!repo || !asset) throw new Error('Failed to seed repository and asset fixtures.');

  await owner`
    insert into services (name, owner_account_id, criticality, sensitivity, changed_by)
    values ('Northwind Ledger API', ${accountId}, 'critical', 'confidential', ${accountId})`;

  const [finding] = await owner<{ id: string }[]>`
    insert into findings
      (asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
    values
      (${asset.id}, 'fp-bm-ledger-1', 'scanner', 'opengrep:panoptes-sql-concat', 'high',
       'Unparameterized ledger filter in northwind/ledger-api', 'open',
       now() - interval '2 days', now())
    returning id`;
  if (!finding) throw new Error('Failed to seed finding fixture.');

  await owner`
    insert into cases (title, severity, status, verdict, written_by_kind, written_by_id, assignee_account_id)
    values ('Investigate anomalous API token use on acme.example', 'high', 'open', 'suspicious',
            'account', ${accountId}, ${accountId})`;

  await owner`
    insert into domains (name, added_by_kind, added_by_id)
    values ('api.acme.example.com', 'account', ${accountId})`;

  const [cloudAcct] = await owner<{ id: string }[]>`
    insert into cloud_accounts (provider, account_key, display_name, environment, enabled, last_status, last_scanned_at)
    values ('aws', 'northwind-prod-aws', 'Northwind Ledger AWS', 'production', true, 'ok', now())
    returning id`;
  if (!cloudAcct) throw new Error('Failed to seed cloud account fixture.');

  const [cloudRes] = await owner<{ id: string }[]>`
    insert into cloud_resources
      (cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure, crown_jewel, last_seen_at)
    values
      (${cloudAcct.id}, 'aws', 'storage_bucket', 'arn:aws:s3:::northwind-ledger-exports',
       'northwind-ledger-exports', 'us-east-1', 'public', true, now())
    returning id`;
  if (!cloudRes) throw new Error('Failed to seed cloud resource fixture.');

  await owner`
    insert into posture_checks
      (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status, evidence, checked_at)
    values
      (${cloudAcct.id}, ${cloudRes.id}, 'cspm', 'cspm:aws:s3-public-read',
       'Public bucket allows anonymous read on northwind-ledger-exports',
       'critical', 'fail', '{"bucket":"northwind-ledger-exports"}'::jsonb, now())`;

  await owner`
    insert into pqc_crypto_assets
      (repo_id, branch, source_path, line_number, asset_type, algorithm, key_size_bits, primitive,
       pqc_status, cnsa2_target, observed_at)
    values
      (${repo.id}, 'main', 'src/crypto/sign.ts', 24, 'algorithm', 'RSA-2048', 2048, 'signature',
       'vulnerable_2030', 'ML-DSA-65 (FIPS 204)', now()),
      (${repo.id}, 'main', 'src/crypto/kem.ts', 11, 'algorithm', 'ML-KEM-768', 768, 'kem',
       'quantum_safe', 'CNSA 2.0 compliant', now())`;

  await owner`
    insert into pqc_tls_probes
      (hostname, port, tls_version, cipher_suite, key_exchange_group, key_exchange_code,
       pqc_hybrid_negotiated, cert_key_alg, cert_key_bits, cert_sig_alg, cnsa2_verdict, probed_at)
    values
      ('api.acme.example.com', 443, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 'X25519MLKEM768', 4588,
       true, 'ECDSA', 384, 'ecdsa-with-SHA384', 'hybrid_ready', now())`;

  await owner`
    insert into sbom_snapshots
      (repo_id, branch, commit_sha, format, generator, generator_version, digest_sha256,
       component_count, license_summary, vuln_summary, document, created_at)
    values
      (${repo.id}, 'main', ${'a'.repeat(40)}, 'cyclonedx_1_7', 'syft', '1.58.0',
       ${'1'.repeat(64)}, 14, '{"MIT":12,"Apache-2.0":2}'::jsonb, '{}'::jsonb,
       '{"bomFormat":"CycloneDX","specVersion":"1.7"}'::jsonb, now())`;

  const [entryNode] = await owner<{ id: string }[]>`
    insert into graph_nodes (kind, key, label, source, natural_key, repo, branch)
    values ('entry', 'northwind/ledger-api|main|entry:public', 'Anonymous HTTPS caller', 'code',
            'northwind/ledger-api|entry:public', 'northwind/ledger-api', 'main')
    returning id`;
  const [targetNode] = await owner<{ id: string }[]>`
    insert into graph_nodes (kind, key, label, source, natural_key, repo, branch)
    values ('table', 'northwind/ledger-api|main|table:public.ledger_entries', 'public.ledger_entries', 'code',
            'northwind/ledger-api|table:public.ledger_entries', 'northwind/ledger-api', 'main')
    returning id`;
  if (!entryNode || !targetNode) throw new Error('Failed to seed graph fixtures.');

  await owner`
    insert into graph_edges (kind, from_node, to_node, source, repo, branch, evidence, strength)
    values ('may_write', ${entryNode.id}, ${targetNode.id}, 'code', 'northwind/ledger-api', 'main',
            '{"path":"src/routes/ledger.ts"}'::jsonb, 1)`;

  const steps = [
    {
      kind: 'may_write',
      from: 'entry:public',
      to: 'table:public.ledger_entries',
      from_id: entryNode.id,
      to_id: targetNode.id,
      text: 'Unauthenticated request reaches public.ledger_entries.',
      finding_ids: [finding.id],
    },
    { kind: 'target', from: null, to: 'table:public.ledger_entries', finding_ids: [] },
  ];
  await owner`
    insert into chains
      (key, entry_node, target_node, path, score, status, repo, branch, kind, rule, severity,
       title, steps, first_seen_at, last_seen_at, live_state)
    values
      ('northwind/ledger-api|main|path|ledger', ${entryNode.id}, ${targetNode.id}, '[]'::jsonb, 8.8, 'open',
       'northwind/ledger-api', 'main', 'combination', 'public-ledger-write', 'critical',
       'Anonymous caller reaches public.ledger_entries', ${owner.json(steps)}::jsonb,
       now() - interval '1 hour', now(), 'confirmed')`;

  await owner`
    insert into pentest_engagements
      (title, vendor_or_team, methodology, scope_summary, target_repos, status, created_by)
    values
      ('Q4 Northwind API Gray-Box Review', 'Northwind Security', 'gray_box',
       'Public ledger endpoints and auth middleware', array['northwind/ledger-api'],
       'in_progress', ${accountId})`;

  await owner`
    insert into alert_sinks (kind, name, enabled, target_config, created_by)
    values ('jira', 'Northwind Jira', false,
            ${owner.json({ site_url: 'https://jira.example.com', project_key: 'SEC', issue_type: 'Task' })},
            ${accountId})`;
}

function parseSetCookies(setCookieHeaders: string[], originUrl: URL) {
  const cookies: {
    name: string;
    value: string;
    domain: string;
    path: string;
    expires: number;
    httpOnly: boolean;
    secure: boolean;
    sameSite: 'Strict' | 'Lax' | 'None';
  }[] = [];

  for (const header of setCookieHeaders) {
    const parts = header.split(';').map((part) => part.trim());
    const [pair, ...attrs] = parts;
    if (!pair) continue;
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    let cookiePath = '/';
    let httpOnly = false;
    let secure = false;
    let sameSite: 'Strict' | 'Lax' | 'None' = 'Lax';
    let expires = -1;

    for (const attr of attrs) {
      const [rawKey, ...rawVal] = attr.split('=');
      const key = (rawKey ?? '').trim().toLowerCase();
      const val = rawVal.join('=').trim();
      if (key === 'path' && val) cookiePath = val;
      else if (key === 'httponly') httpOnly = true;
      else if (key === 'secure') secure = true;
      else if (key === 'samesite') {
        const lower = val.toLowerCase();
        if (lower === 'strict') sameSite = 'Strict';
        else if (lower === 'none') sameSite = 'None';
        else sameSite = 'Lax';
      } else if (key === 'max-age') {
        const secs = Number(val);
        if (Number.isFinite(secs)) expires = Math.floor(Date.now() / 1000) + secs;
      }
    }

    cookies.push({
      name,
      value,
      domain: originUrl.hostname,
      path: cookiePath,
      expires,
      httpOnly,
      secure,
      sameSite,
    });
  }

  return cookies;
}

async function main() {
  const siteDir = path.resolve('apps/site/dist');
  if (!existsSync(path.join(siteDir, 'index.html'))) {
    throw new Error('apps/site/dist/index.html is missing. Run `pnpm build` first.');
  }

  const tempDir = await mkdtemp(path.join(tmpdir(), 'panoptes-buttonmash-'));
  const masterKeyPath = path.join(tempDir, 'master.key');
  const storageStatePath = path.join(tempDir, 'storage-state.json');
  await writeFile(masterKeyPath, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });

  const prevKeyFile = process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
  process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = masterKeyPath;

  try {
    await withRuntimeTestDb(async (app, owner) => {
      await ensureDetectionRows(app);
      const admin = await issueAdminSigninLink(app, () => new Date(), {
        email: 'operator@acme.example',
        display_name: 'Northwind Operator',
      });
      await seedSyntheticData(owner, admin.account_id);

      const server = await startServer({
        db: app,
        hostname: '127.0.0.1',
        port: 0,
        siteDir,
        log: () => {},
      });
      const origin = `http://127.0.0.1:${server.port}`;

      try {
        const res = await fetch(`${origin}/api/v1/session`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin,
            connection: 'close',
          },
          body: JSON.stringify({ signin_token: admin.signin_token }),
        });
        if (!res.ok) {
          throw new Error(`Session bootstrap failed with HTTP ${res.status}`);
        }
        const setCookies =
          typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
        const cookies = parseSetCookies(setCookies, new URL(origin));
        if (cookies.length === 0) {
          throw new Error('Session bootstrap did not return a session cookie.');
        }

        const storageState = { cookies, origins: [] };
        await writeFile(storageStatePath, JSON.stringify(storageState, null, 2) + '\n', {
          mode: 0o600,
        });

        process.stdout.write(JSON.stringify({ origin, storageStatePath }) + '\n');

        await new Promise<void>((resolve) => {
          const stop = () => resolve();
          process.once('SIGTERM', stop);
          process.once('SIGINT', stop);
        });
      } finally {
        await server.stop(2_000);
      }
    });
  } finally {
    if (prevKeyFile === undefined) delete process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
    else process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = prevKeyFile;
    await rm(tempDir, { recursive: true, force: true });
  }
}

void main().catch((error: unknown) => {
  const message = error instanceof Error ? (error.stack ?? error.message) : String(error);
  process.stderr.write(`buttonmash-fixture error: ${message}\n`);
  process.exit(1);
});
