import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  NON_AUDIT_ATTESTATION_NOTICE,
  TRUST_CENTER_FORMAT,
  TrustCenterError,
  assertPublicSafePayload,
  generateTrustCenter,
  parseTrustCenterArgs,
  runTrustCenterCli,
  writeTrustCenter,
} from './trust-center.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const SCRIPT_PATH = join(REPO_ROOT, 'scripts', 'trust-center.mjs');
const tempDirs: string[] = [];

function makeTempDir(prefix = 'panoptes-trust-center-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeRichPostureInput() {
  return {
    format: 'panoptes-compliance-evidence-v2',
    as_of: '2026-12-20T18:00:00.000Z',
    organization: {
      name: 'Northwind Ledger',
      security_contact: 'security@northwind.example',
      website: 'https://northwind.example',
      security_policy_url: 'https://northwind.example/security',
      description: 'Automated security posture summary for Northwind Ledger services.',
    },
    frameworks: [
      {
        framework: 'soc2',
        name: 'SOC 2 Trust Services Criteria',
        version: '2017 (with 2022 Points of Focus)',
        total_controls: 26,
        pass_controls: 24,
        warn_controls: 0,
        fail_controls: 0,
        not_run_controls: 2,
      },
      {
        framework: 'iso27001',
        total_controls: 20,
        pass_controls: 18,
        warn_controls: 1,
        fail_controls: 0,
        not_run_controls: 1,
      },
      {
        framework: 'nist_csf_2',
        total_controls: 18,
        pass_controls: 18,
        warn_controls: 0,
        fail_controls: 0,
        not_run_controls: 0,
      },
      {
        framework: 'pci_dss',
        total_controls: 12,
        pass_controls: 10,
        warn_controls: 1,
        fail_controls: 1,
        not_run_controls: 0,
      },
      {
        framework: 'hipaa',
        total_controls: 10,
        pass_controls: 0,
        warn_controls: 0,
        fail_controls: 0,
        not_run_controls: 10,
      },
      {
        framework: 'cis',
        total_controls: 18,
        pass_controls: 16,
        warn_controls: 2,
        fail_controls: 0,
        not_run_controls: 0,
      },
      {
        framework: 'cnsa2_pqc',
        total_controls: 8,
        pass_controls: 6,
        warn_controls: 2,
        fail_controls: 0,
        not_run_controls: 0,
      },
    ],
    pqc: {
      readiness_pct: 75,
      summary: {
        assessed_assets: 40,
        quantum_safe: 30,
        transition_planned: 8,
        action_required: 2,
        not_run: 0,
      },
      public_endpoints: [
        {
          hostname: 'app.northwind.example',
          tls_version: 'TLS 1.3',
          hybrid_pqc: true,
          key_exchange: 'X25519MLKEM768',
          status: 'pass',
        },
        {
          hostname: 'api.northwind.example',
          tls_version: 'TLS 1.3',
          hybrid_pqc: true,
          key_exchange: 'X25519MLKEM768',
          status: 'pass',
        },
      ],
    },
    supply_chain: {
      slsa_provenance: {
        status: 'pass',
        detail: 'SLSA Build Level 3 provenance attestations published with every tagged release.',
      },
      sbom: {
        status: 'pass',
        detail: 'CycloneDX 1.6 SBOMs generated for shipped containers and packages.',
      },
      vex: {
        status: 'pass',
        detail: 'CycloneDX 1.6 VEX advisories accompany security releases.',
      },
      signed_releases: {
        status: 'pass',
        detail: 'Release artifacts and container digests signed with Sigstore Cosign.',
      },
    },
    architecture: {
      encryption_in_transit: 'TLS 1.3 with X25519MLKEM768 hybrid key exchange on public edges.',
      encryption_at_rest: 'AES-256-GCM envelope encryption with rotated server-side keys.',
      access_control: 'OIDC SSO with PKCE, WebAuthn passkeys, and least-privilege RBAC.',
      vulnerability_management:
        'Continuous SAST, secret, SBOM/OSV, IaC, and PQC scanning with SLA tracking.',
      highlights: [
        'All public services enforce HSTS and strict Content Security Policy headers.',
        'Security posture is generated statically with zero third-party analytics.',
      ],
    },
    disclosure: {
      contact: 'security@northwind.example',
      security_policy_url: 'https://northwind.example/security',
      security_txt_url: 'https://northwind.example/.well-known/security.txt',
      response_sla_hours: 24,
    },
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('trust center static generation and determinism', () => {
  it('generates valid allowlisted trust-summary.json and Brand-Guide HTML across all 7 frameworks', () => {
    const out = generateTrustCenter(makeRichPostureInput());

    expect(out.format).toBe(TRUST_CENTER_FORMAT);
    expect(out.schemaVersion).toBe(1);
    expect(out.files).toEqual({ html: 'trust-center.html', json: 'trust-summary.json' });

    const parsed = JSON.parse(out.summaryJson) as Record<string, unknown>;
    expect(parsed).toEqual(out.summary);
    expect(out.summary.format).toBe('panoptes-trust-center-v1');
    expect(out.summary.published_at).toBe('2026-12-20T18:00:00.000Z');
    expect(out.summary.disclaimer).toBe(NON_AUDIT_ATTESTATION_NOTICE);
    expect(out.summary.controls.totals).toEqual({
      frameworks: 7,
      total_controls: 112,
      pass_controls: 92,
      warn_controls: 6,
      fail_controls: 1,
      not_run_controls: 13,
      coverage_pct: 82.1,
    });

    // Verify all 7 requested frameworks render cleanly with honest statuses.
    const ids = out.summary.controls.frameworks.map((fw) => fw.id);
    expect(ids).toEqual(['soc2', 'iso27001', 'nist_csf_2', 'pci_dss', 'hipaa', 'cis', 'cnsa2_pqc']);
    expect(out.summary.controls.frameworks.find((fw) => fw.id === 'hipaa')?.status).toBe('not_run');
    expect(out.summary.controls.frameworks.find((fw) => fw.id === 'nist_csf_2')?.status).toBe(
      'pass'
    );
    expect(out.summary.controls.frameworks.find((fw) => fw.id === 'pci_dss')?.status).toBe('fail');
    expect(out.summary.controls.frameworks.find((fw) => fw.id === 'soc2')?.status).toBe('warn');

    // Verify PQC & TLS 1.3 hybrid metrics and sorted public hostnames.
    expect(out.summary.pqc.readiness_pct).toBe(75);
    expect(out.summary.pqc.tls_hybrid_ready_pct).toBe(100);
    expect(out.summary.pqc.public_endpoints.map((ep) => ep.hostname)).toEqual([
      'api.northwind.example',
      'app.northwind.example',
    ]);

    // Verify HTML structure, Brand Guide Dark Ink / Warm Paper CSS tokens, print stylesheet, and CSP.
    expect(out.html).toContain('<!DOCTYPE html>');
    expect(out.html).toContain('<html lang="en">');
    expect(out.html).toContain('Skip to main content');
    expect(out.html).toContain(NON_AUDIT_ATTESTATION_NOTICE);
    expect(out.html).toContain('--ink-0: #0a0a0b');
    expect(out.html).toContain('--ink-1: #111113');
    expect(out.html).toContain('--paper-0: #f5f4f0');
    expect(out.html).toContain('--paper-1: #eceae3');
    expect(out.html).toContain('--signal: #ff6b35');
    expect(out.html).toContain('--paper-signal: #a83708');
    expect(out.html).toContain('@media (prefers-color-scheme: light)');
    expect(out.html).toContain('@media (forced-colors: active)');
    expect(out.html).toContain('@media print');
    expect(out.html).toContain("script-src 'none'");
    expect(out.html).toContain("default-src 'none'");
    expect(out.html).toContain('trust-summary.json');
    expect(out.html).toContain(out.summarySha256);

    // Verify WCAG 2.2 AA structural landmarks, single <h1>, and table accessibility semantics.
    expect(out.html.match(/<h1\b/g)?.length).toBe(1);
    expect(out.html).toContain('<header class="masthead">');
    expect(out.html).toContain('<nav class="section-nav" aria-label="Trust center sections">');
    expect(out.html).toContain('<main id="main-content">');
    expect(out.html).toContain('<footer class="footer">');
    expect(out.html).toContain('<th scope="col">Framework</th>');
    expect(out.html).toContain('<th scope="row">');
    expect(out.html).toContain('<caption>');
    expect(out.html).toContain('role="note"');

    // Zero scripts, zero external CDNs, zero trackers, pure ASCII.
    expect(out.html.toLowerCase()).not.toContain('<script');
    expect(out.html).not.toMatch(/googleapis\.com|jsdelivr\.net|unpkg\.com|cdnjs\.|posthog|gtag/i);
    for (const artifact of [out.html, out.summaryJson]) {
      for (let i = 0; i < artifact.length; i += 1) {
        expect(artifact.charCodeAt(i)).toBeLessThanOrEqual(127);
      }
    }

    // SHA-256 verification matches serialized summaryJson.
    const expectedHash = createHash('sha256').update(out.summaryJson, 'utf8').digest('hex');
    expect(out.summarySha256).toBe(expectedHash);
  });

  it('produces byte-for-byte deterministic output regardless of input ordering', () => {
    const inputA = makeRichPostureInput();
    const inputB = {
      ...makeRichPostureInput(),
      frameworks: [...makeRichPostureInput().frameworks].reverse(),
      pqc: {
        ...makeRichPostureInput().pqc,
        public_endpoints: [...makeRichPostureInput().pqc.public_endpoints].reverse(),
      },
    };

    const outA = generateTrustCenter(inputA);
    const outB = generateTrustCenter(inputB);

    expect(outA.summaryJson).toBe(outB.summaryJson);
    expect(outA.html).toBe(outB.html);
    expect(outA.summarySha256).toBe(outB.summarySha256);
    expect(outA.htmlSha256).toBe(outB.htmlSha256);
  });

  it('honestly marks omitted PQC and supply-chain sections as not_run rather than pass', () => {
    const out = generateTrustCenter(
      {
        as_of: '2026-12-20T18:00:00Z',
        frameworks: [{ framework: 'soc2', pass_controls: 0, not_run_controls: 10 }],
      },
      { org: 'Acme Cloud', contact: 'security@acme.example' }
    );

    expect(out.summary.controls.frameworks[0]?.status).toBe('not_run');
    expect(out.summary.pqc.status).toBe('not_run');
    expect(out.summary.pqc.readiness_pct).toBeNull();
    expect(out.summary.supply_chain.slsa_provenance.status).toBe('not_run');
    expect(out.summary.supply_chain.sbom.status).toBe('not_run');
    expect(out.summary.supply_chain.vex.status).toBe('not_run');
    expect(out.summary.supply_chain.signed_releases.status).toBe('not_run');
    expect(out.html).toContain('Not run');
    expect(out.html).toContain('Never counted as a pass');
  });

  it('summarizes control-evidence-v1 packets without leaking owners, reviewers, or notes', () => {
    const packet = {
      format: 'control-evidence-v1',
      framework: 'nist_csf_2',
      as_of: '2026-12-20T12:00:00Z',
      controls: [
        {
          id: 'ID.AM-02',
          title: 'Inventory',
          owner: 'Alex Rivera <alex@northwind.example>',
          evidence: [
            {
              slot: 1,
              reference: 'Internal-Runbook-10.0.0.5',
              summary: 'Secret review note for private-org/core-app',
              status: 'approved',
              changed_by: 'ops@northwind.example',
            },
          ],
        },
        {
          id: 'PR.PS-04',
          title: 'Logs',
          owner: 'Sam Lee',
          evidence: [],
        },
      ],
    };

    const out = generateTrustCenter(packet, {
      org: 'Northwind Ledger',
      contact: 'security@northwind.example',
    });

    expect(out.summary.controls.frameworks[0]).toMatchObject({
      id: 'nist_csf_2',
      total_controls: 2,
      pass_controls: 1,
      not_run_controls: 1,
    });
    const combined = `${out.summaryJson}\n${out.html}`;
    expect(combined).not.toContain('Alex Rivera');
    expect(combined).not.toContain('alex@northwind.example');
    expect(combined).not.toContain('ops@northwind.example');
    expect(combined).not.toContain('10.0.0.5');
    expect(combined).not.toContain('private-org/core-app');
  });
});

describe('HTML/XSS escaping and URL safety', () => {
  it('escapes untrusted org names, descriptions, highlights, and framework titles safely', () => {
    const maliciousOrg = 'Acme <script>alert("xss")</script> & \'Quotes\'';
    const maliciousFramework = 'SOC 2 <img src=x onerror="alert(1)"> "Criteria"';
    const maliciousHighlight = 'Zero <b>raw</b> HTML & "quoted" <svg onload="alert(2)"> checks';

    const out = generateTrustCenter(
      {
        as_of: '2026-12-20T18:00:00Z',
        frameworks: [
          {
            framework: 'soc2',
            name: maliciousFramework,
            pass_controls: 5,
            total_controls: 5,
          },
        ],
        architecture: {
          highlights: [maliciousHighlight],
        },
      },
      {
        org: maliciousOrg,
        contact: 'security@acme.example',
      }
    );

    // Must never contain raw executable HTML tags or unescaped attribute delimiters.
    expect(out.html).not.toContain('<script>');
    expect(out.html).not.toContain('<img ');
    expect(out.html).not.toContain('<svg onload=');
    expect(out.html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(out.html).toContain('&#39;Quotes&#39;');
    expect(out.html).toContain('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
    expect(out.html).toContain('&lt;svg onload=&quot;alert(2)&quot;&gt;');

    // JSON keeps the exact string values properly JSON-encoded.
    const parsed = JSON.parse(out.summaryJson) as {
      organization: { name: string };
      controls: { frameworks: { name: string }[] };
    };
    expect(parsed.organization.name).toBe(maliciousOrg);
    expect(parsed.controls.frameworks[0]?.name).toBe(maliciousFramework);
  });

  it('rejects javascript:, data:, and plain http:// URLs fail-closed', () => {
    const base = makeRichPostureInput();
    for (const badUrl of [
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'http://northwind.example/security',
      'https://user:pass@northwind.example/security',
      'https://10.0.0.5/security',
      'https://intranet.internal/security',
    ]) {
      expect(() =>
        generateTrustCenter(base, {
          securityPolicyUrl: badUrl,
        })
      ).toThrow(TrustCenterError);
    }
  });
});

describe('adversarial leak prevention and redaction boundary', () => {
  it('strips raw findings, file paths, secrets, PEM blocks, private IPs, DB IDs, and private repos from raw Panoptes exports', () => {
    const poisonedExport = {
      ...makeRichPostureInput(),
      database_id: '550e8400-e29b-41d4-a716-446655440000',
      repositories: ['private-org/core-payments-monorepo', 'private-org/internal-infra'],
      findings: [
        {
          id: '11111111-2222-4333-8444-555555555555',
          title: 'CRITICAL SQL injection in checkout billing controller',
          file_path: 'apps/api/src/billing/checkout.ts',
          evidence: 'Authorization: Bearer secret_live_bearer_token_9876543210',
          host: '10.42.19.8',
        },
        {
          id: '22222222-3333-4444-8555-666666666666',
          title: 'Hardcoded PEM private key in /etc/panoptes/signing.pem',
          evidence: '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----',
          token: 'ghp_1234567890abcdef1234567890abcdef',
        },
      ],
      frameworks: makeRichPostureInput().frameworks.map((fw) => ({
        ...fw,
        open_findings: 7,
        sla_breaches: 2,
        controls: [
          {
            control_id: 'CC6.1',
            control_title: 'Leaked credential in src/auth/session.ts on 192.168.10.22',
            owner: 'alice@northwind.example',
            rule_prefixes: ['panoptes:internal-secret'],
            evidence: 'postgres://admin:supersecret@db.internal:5432/prod',
          },
        ],
      })),
      pqc: {
        ...makeRichPostureInput().pqc,
        tls_probes: [
          {
            hostname: 'edge.northwind.example',
            tls_version: 'TLS 1.3',
            hybrid_pqc: true,
            key_exchange: 'X25519MLKEM768',
          },
          { hostname: '10.0.1.5', tls_version: 'TLS 1.2', hybrid_pqc: false },
          { hostname: '172.16.4.8', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '172.31.255.1', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '192.168.1.50', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '100.64.12.9', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '100.127.8.4', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '127.0.0.1', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: '169.254.169.254', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: 'db.internal.lan', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: 'api.prod.svc.cluster.local', tls_version: 'TLS 1.3', hybrid_pqc: false },
          { hostname: 'desk.tailnet.ts.net', tls_version: 'TLS 1.3', hybrid_pqc: false },
        ],
      },
    };

    const out = generateTrustCenter(poisonedExport);
    const combined = `${out.summaryJson}\n${out.html}`;

    // Verify public hostname from tls_probes was retained.
    expect(out.summary.pqc.public_endpoints.map((ep) => ep.hostname)).toContain(
      'edge.northwind.example'
    );

    // Verify ZERO sensitive strings leaked into either artifact.
    const forbiddenSubstrings = [
      '550e8400-e29b-41d4-a716-446655440000',
      '11111111-2222-4333-8444-555555555555',
      'core-payments-monorepo',
      'internal-infra',
      'SQL injection',
      'apps/api/src/billing/checkout.ts',
      'src/auth/session.ts',
      '/etc/panoptes/signing.pem',
      'secret_live_bearer_token',
      'BEGIN PRIVATE KEY',
      'ghp_1234567890',
      'alice@northwind.example',
      'postgres://',
      'supersecret',
      '10.42.19.8',
      '10.0.1.5',
      '172.16.4.8',
      '172.31.255.1',
      '192.168.1.50',
      '192.168.10.22',
      '100.64.12.9',
      '100.127.8.4',
      '127.0.0.1',
      '169.254.169.254',
      'db.internal',
      'svc.cluster.local',
      'tailnet.ts.net',
      'open_findings',
      'sla_breaches',
    ];
    for (const secret of forbiddenSubstrings) {
      expect(combined, `unexpected leak of "${secret}"`).not.toContain(secret);
    }
  });

  it('fails closed via assertPublicSafePayload on every private IP, credential, PEM block, internal URL, path, UUID, and unapproved email', () => {
    const leakVectors: [string, string][] = [
      ['RFC 1918 10.x', 'Hosted on 10.24.0.12 cluster'],
      ['RFC 1918 172.16.x', 'Backend node 172.16.0.4'],
      ['RFC 1918 172.31.x', 'Subnet 172.31.254.9'],
      ['RFC 1918 192.168.x', 'LAN gateway 192.168.1.1'],
      ['CGNAT 100.64.x', 'Mesh peer 100.64.10.2'],
      ['CGNAT 100.127.x', 'Mesh peer 100.127.255.1'],
      ['Loopback IPv4', 'Bound to 127.0.0.1'],
      ['Cloud IMDS', 'Metadata 169.254.169.254'],
      ['IPv6 loopback', 'Listening on [::1]:8080'],
      ['IPv6 ULA', 'Internal fd00::1234 node'],
      ['IPv6 link-local', 'Interface fe80::1'],
      ['IPv4-mapped IPv6', 'Peer ::ffff:10.0.0.5'],
      ['Bearer token', 'Header Bearer AbCdEf0123456789xyz'],
      ['JWT', 'Token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345'],
      ['GitHub PAT', 'Uses ghp_1234567890abcdef1234567890abcdef'],
      ['AWS key', 'Key AKIAIOSFODNN7EXAMPLE'],
      ['Anthropic key', 'Key sk-ant-api03-abcdef1234567890'],
      ['PEM block', 'Cert -----BEGIN RSA PRIVATE KEY----- data'],
      ['URL credentials', 'Connects to https://admin:hunter2@northwind.example'],
      ['Query secret', 'Callback https://northwind.example/cb?access_token=abc123'],
      ['Inline secret kv', 'Config api_key=super_secret_value_123'],
      ['Internal .internal host', 'Proxied via auth.prod.internal'],
      ['Internal .ts.net host', 'Served at desk.tailnet.ts.net'],
      ['Internal k8s DNS', 'Connects to db.default.svc.cluster.local'],
      ['Internal postgres URL', 'postgres://db.northwind.example:5432/app'],
      ['Internal file path unix', 'Loaded from /etc/panoptes/config.env'],
      ['Internal file path windows', 'Stored in C:\\secrets\\signing.key'],
      ['Repo source path', 'Fix pending in apps/api/src/auth.ts'],
      ['Unapproved email', 'Contact bob@northwind.example for details'],
      ['UUID', 'Record 550e8400-e29b-41d4-a716-446655440000'],
      ['BiDi override', 'Safe \u202E reversed text'],
    ];

    for (const [label, sample] of leakVectors) {
      expect(() => {
        assertPublicSafePayload(
          { statement: sample },
          { allowedEmails: ['security@northwind.example'] }
        );
      }, `expected leak vector "${label}" to be rejected`).toThrow(TrustCenterError);

      try {
        assertPublicSafePayload(
          { statement: sample },
          { allowedEmails: ['security@northwind.example'] }
        );
      } catch (err) {
        expect(err).toBeInstanceOf(TrustCenterError);
        expect((err as TrustCenterError).code).toBe('PUBLIC_LEAK_DETECTED');
      }
    }

    // Rejects forbidden internal keys even if their value looks benign.
    expect(() => assertPublicSafePayload({ findings: [] })).toThrow(TrustCenterError);
    expect(() => assertPublicSafePayload({ database_id: '123' })).toThrow(TrustCenterError);
    expect(() => assertPublicSafePayload({ repositories: ['demo/app'] })).toThrow(TrustCenterError);

    // Rejects private IP or internal hostname placed in pqc.public_endpoints.
    const badEndpoints = makeRichPostureInput();
    badEndpoints.pqc.public_endpoints = [
      {
        hostname: '10.0.0.5',
        tls_version: 'TLS 1.3',
        hybrid_pqc: true,
        key_exchange: 'X25519MLKEM768',
        status: 'pass',
      },
    ];
    expect(() => generateTrustCenter(badEndpoints)).toThrow(TrustCenterError);
  });
});

describe('fail-closed schema validation and CLI execution', () => {
  it('rejects malformed inputs fail-closed', () => {
    expect(() => generateTrustCenter(null)).toThrow(TrustCenterError);
    expect(() => generateTrustCenter({})).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { frameworks: [] },
        { org: 'Northwind', contact: 'security@northwind.example' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { frameworks: [{ framework: 'soc2', pass_controls: 5, total_controls: 4 }] },
        { org: 'Northwind', contact: 'security@northwind.example' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { frameworks: [{ framework: 'soc2', pass_controls: -1, total_controls: 0 }] },
        { org: 'Northwind', contact: 'security@northwind.example' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        {
          frameworks: [
            { framework: 'soc2', pass_controls: 1 },
            { framework: 'soc-2', pass_controls: 1 },
          ],
        },
        { org: 'Northwind', contact: 'security@northwind.example' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { as_of: 'not-a-timestamp', frameworks: [{ framework: 'soc2', pass_controls: 1 }] },
        { org: 'Northwind', contact: 'security@northwind.example' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { frameworks: [{ framework: 'soc2', pass_controls: 1 }] },
        { org: 'Northwind', contact: 'not-an-email' }
      )
    ).toThrow(TrustCenterError);
    expect(() =>
      generateTrustCenter(
        { frameworks: [{ framework: 'soc2', pass_controls: 1 }] },
        { org: 'Northwind', contact: 'security@corp.internal' }
      )
    ).toThrow(TrustCenterError);
  });

  it('parses CLI flags and runs end-to-end writing trust-center.html and trust-summary.json', () => {
    const dir = makeTempDir();
    const inputPath = join(dir, 'compliance-export.json');
    const outDir = join(dir, 'public');
    writeFileSync(inputPath, JSON.stringify(makeRichPostureInput(), null, 2), 'utf8');

    const parsedArgs = parseTrustCenterArgs(
      [
        '--input',
        inputPath,
        '--out',
        outDir,
        '--org',
        'Acme Security',
        '--contact',
        'security@acme.example',
        '--security-policy-url',
        'https://acme.example/security',
        '--json',
      ],
      dir
    );
    expect(parsedArgs.org).toBe('Acme Security');
    expect(parsedArgs.contact).toBe('security@acme.example');
    expect(parsedArgs.json).toBe(true);

    const proc = spawnSync(
      process.execPath,
      [
        SCRIPT_PATH,
        '--input',
        inputPath,
        '--out',
        outDir,
        '--org',
        'Acme Security',
        '--contact',
        'security@acme.example',
        '--security-policy-url',
        'https://acme.example/security',
        '--json',
      ],
      { encoding: 'utf8', timeout: 20000 }
    );

    expect(proc.status, proc.stderr).toBe(0);
    const cliSummary = JSON.parse(proc.stdout) as {
      ok: boolean;
      format: string;
      html_path: string;
      json_path: string;
      summary_sha256: string;
    };
    expect(cliSummary.ok).toBe(true);
    expect(cliSummary.format).toBe(TRUST_CENTER_FORMAT);

    const html = readFileSync(cliSummary.html_path, 'utf8');
    const jsonText = readFileSync(cliSummary.json_path, 'utf8');
    expect(html).toContain('Acme Security Trust Center');
    expect(html).toContain('mailto:security@acme.example');
    expect(html).toContain('https://acme.example/security');
    expect(html).toContain(cliSummary.summary_sha256);
    expect(JSON.parse(jsonText)).toMatchObject({
      format: 'panoptes-trust-center-v1',
      organization: {
        name: 'Acme Security',
        security_contact: 'security@acme.example',
      },
    });
  });

  it('exits non-zero without writing files when a leak is detected or symlink target is used', () => {
    const dir = makeTempDir();
    const inputPath = join(dir, 'leaked.json');
    const outDir = join(dir, 'out-fail');
    const badInput = {
      ...makeRichPostureInput(),
      architecture: {
        highlights: ['Internal proxy runs on 10.10.0.5 with Bearer supersecrettoken12345'],
      },
    };
    writeFileSync(inputPath, JSON.stringify(badInput, null, 2), 'utf8');

    const proc = spawnSync(process.execPath, [SCRIPT_PATH, '--input', inputPath, '--out', outDir], {
      encoding: 'utf8',
      timeout: 20000,
    });
    expect(proc.status).toBe(1);
    expect(proc.stderr).toContain('PUBLIC_LEAK_DETECTED');
    expect(existsSync(join(outDir, 'trust-center.html'))).toBe(false);
    expect(existsSync(join(outDir, 'trust-summary.json'))).toBe(false);

    // Help flag exits 0 and prints usage; unknown flag exits 2.
    const helpRes = runTrustCenterCli(['--help'], { stdout: () => undefined });
    expect(helpRes.exitCode).toBe(0);
    const badFlag = spawnSync(process.execPath, [SCRIPT_PATH, '--unknown-flag'], {
      encoding: 'utf8',
      timeout: 20000,
    });
    expect(badFlag.status).toBe(2);

    // Symlink target protection (both output and input via atomic O_NOFOLLOW).
    const symDir = makeTempDir('panoptes-trust-sym-');
    const dummyTarget = join(symDir, 'target.txt');
    writeFileSync(dummyTarget, 'untouched', 'utf8');
    symlinkSync(dummyTarget, join(symDir, 'trust-center.html'));
    const generated = generateTrustCenter(makeRichPostureInput());
    expect(() => writeTrustCenter(symDir, generated)).toThrow(TrustCenterError);
    expect(readFileSync(dummyTarget, 'utf8')).toBe('untouched');

    const symInput = join(symDir, 'input-link.json');
    symlinkSync(inputPath, symInput);
    expect(() =>
      runTrustCenterCli(['--input', symInput, '--out', join(symDir, 'out-sym')], {
        stdout: () => undefined,
      })
    ).toThrow(TrustCenterError);
  });
});
