// Inbound OpenVEX & CycloneDX VEX ingestion, correlation, and revocation tests (real Postgres).

import { randomUUID } from 'node:crypto';
import { VEX_ADVISORY_NOTE } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { fileFinding, invoke, mcpTools, repositoryAsset } from './index.js';
import { auditRows, ctxFor, expectCode, insertAccount, NOW, tokenActor } from './test-support.js';
import { vexForFinding, vexImport, vexList, vexRevoke } from './vex-import.js';

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
  const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: admin.id });
  const triageToken = tokenActor(randomUUID(), ['read', 'triage'], { ownerAccountId: admin.id });
  return { admin, member, adminToken, readToken, triageToken };
}

const SAMPLE_OPENVEX = JSON.stringify({
  '@context': 'https://openvex.dev/ns/v0.2.0',
  '@id': 'https://northwind.example/vex/2026-01',
  author: 'Northwind Security Team',
  timestamp: '2026-12-20T10:00:00Z',
  statements: [
    {
      vulnerability: { name: 'CVE-2026-1001' },
      products: ['pkg:npm/acme-xml@2.1.0'],
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      impact_statement: 'Vulnerable XML entity loader is disabled by default.',
    },
    {
      vulnerability: 'GHSA-35jh-r3h4-6jhm',
      products: [{ '@id': 'pkg:npm/lodash@4.17.20' }],
      status: 'fixed',
      action_statement: 'Upgrade lodash to 4.17.21.',
    },
  ],
});

const SAMPLE_CYCLONEDX_VEX = JSON.stringify({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
  version: 1,
  metadata: {
    timestamp: '2026-12-20T12:00:00Z',
    authors: [{ name: 'Acme Cloud Security' }],
  },
  vulnerabilities: [
    {
      id: 'CVE-2026-2002',
      analysis: {
        state: 'not_affected',
        justification: 'code_not_present',
        detail: 'Affected module is stripped from container image.',
      },
      affects: [{ ref: 'pkg:oci/acme-api@sha256:abc123' }],
    },
  ],
});

describe('VEX ingestion and advisory correlation capabilities', () => {
  it('enforces MCP exposure and account-only boundary on vex.revoke', () => {
    expect(exposedOverMcp(vexImport)).toBe(true);
    expect(exposedOverMcp(vexList)).toBe(true);
    expect(exposedOverMcp(vexForFinding)).toBe(true);
    expect(exposedOverMcp(vexRevoke)).toBe(false);
    expect(vexRevoke.accountOnly).toBe(true);
    expect(vexRevoke.mcp).toBe(false);
    expect(mcpTools.has('vex_import')).toBe(true);
    expect(mcpTools.has('vex_list')).toBe(true);
    expect(mcpTools.has('vex_for_finding')).toBe(true);
    expect(mcpTools.has('vex_revoke')).toBe(false);
  });

  it('imports OpenVEX and CycloneDX VEX, deduplicates repeats, correlates CVE/GHSA/OSV findings, and NEVER auto-closes findings', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, triageToken } = await setupActors(owner);

      // Seed active and closed findings spanning CVE in rule_id, GHSA in rule_id, and CVE in evidence.
      const findingIds = await app.begin(async (tx) => {
        await repositoryAsset(tx, 'demo/api-service', NOW);
        const fCve = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'trivy_vuln:CVE-2026-1001',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'XML parser vulnerability CVE-2026-1001',
          anchor: 'package-lock.json:acme-xml',
        });
        const fGhsa = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'osv:GHSA-35jh-r3h4-6jhm',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Command injection in lodash',
          anchor: 'package-lock.json:lodash',
          evidence: { aliases: ['CVE-2021-23337'], package: 'lodash' },
        });
        const fEvidence = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'osv:GHSA-9999-8888-7777',
          asset_key: 'repo:demo/api-service',
          severity: 'medium',
          title: 'Container dependency advisory',
          anchor: 'Dockerfile:acme-api',
          evidence: { aliases: ['CVE-2026-2002', 'OSV-2026-77'] },
        });
        // Similar-prefix CVE must not falsely match CVE-2026-1001.
        const fPrefixTrap = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'trivy_vuln:CVE-2026-10019',
          asset_key: 'repo:demo/api-service',
          severity: 'low',
          title: 'Different CVE with shared prefix',
          anchor: 'package-lock.json:other',
        });
        // Closed finding should NOT inflate active matched_findings_count.
        const fClosed = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'trivy_vuln:CVE-2026-1001',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Already fixed CVE-2026-1001',
          anchor: 'legacy/package-lock.json:acme-xml',
        });
        await tx`update findings set status = 'fixed', resolved_at = ${NOW} where id = ${fClosed.filed.id}`;
        return {
          cve: fCve.filed.id,
          ghsa: fGhsa.filed.id,
          evidence: fEvidence.filed.id,
          prefixTrap: fPrefixTrap.filed.id,
          closed: fClosed.filed.id,
        };
      });

      // Read-only token lacks triage scope and is refused.
      await expectCode(
        invoke(ctxFor(app, readToken), 'vex.import', { document: SAMPLE_OPENVEX }),
        'forbidden'
      );

      // Member imports OpenVEX document successfully.
      const openVexRes = (await invoke(ctxFor(app, member), 'vex.import', {
        document: SAMPLE_OPENVEX,
      })) as {
        format: string;
        document_id: { untrusted: true; text: string };
        imported: number;
        skipped_duplicates: number;
        matched_findings_count: number;
        matched_finding_ids: string[];
        advisory_note: string;
        statements: Array<{ id: string; vuln_id: string }>;
      };

      expect(openVexRes.format).toBe('openvex');
      expect(openVexRes.document_id).toEqual({
        untrusted: true,
        text: 'https://northwind.example/vex/2026-01',
      });
      expect(openVexRes.imported).toBe(2);
      expect(openVexRes.skipped_duplicates).toBe(0);
      expect(openVexRes.matched_findings_count).toBe(2);
      expect(openVexRes.matched_finding_ids.sort()).toEqual(
        [findingIds.cve, findingIds.ghsa].sort()
      );
      expect(openVexRes.advisory_note).toBe(VEX_ADVISORY_NOTE);
      expect(openVexRes.statements).toHaveLength(2);

      // Re-importing the exact same OpenVEX document skips both duplicates cleanly.
      const dupRes = (await invoke(ctxFor(app, triageToken), 'vex.import', {
        document: SAMPLE_OPENVEX,
      })) as { imported: number; skipped_duplicates: number; statements: unknown[] };
      expect(dupRes.imported).toBe(0);
      expect(dupRes.skipped_duplicates).toBe(2);
      expect(dupRes.statements).toHaveLength(0);

      // Import CycloneDX 1.6 VEX via admin.
      const cdxRes = (await invoke(ctxFor(app, admin), 'vex.import', {
        document: SAMPLE_CYCLONEDX_VEX,
      })) as {
        format: string;
        imported: number;
        skipped_duplicates: number;
        matched_findings_count: number;
        matched_finding_ids: string[];
      };
      expect(cdxRes.format).toBe('cyclonedx');
      expect(cdxRes.imported).toBe(1);
      expect(cdxRes.skipped_duplicates).toBe(0);
      expect(cdxRes.matched_findings_count).toBe(1);
      expect(cdxRes.matched_finding_ids).toEqual([findingIds.evidence]);

      // CRITICAL INVARIANT: findings MUST NEVER be auto-closed by imported VEX claims!
      const statuses = await app<{ id: string; status: string }[]>`
        select id, status from findings where id = any(${[findingIds.cve, findingIds.ghsa, findingIds.evidence]}::uuid[])`;
      expect(statuses).toHaveLength(3);
      for (const row of statuses) {
        expect(row.status).toBe('open');
      }

      // Audit log recorded successful vex.import calls.
      const audits = await auditRows(app);
      const vexImportAudits = audits.filter(
        (a) => a.capability === 'vex.import' && a.outcome === 'ok'
      );
      expect(vexImportAudits).toHaveLength(3);

      // vex.list returns untrusted vendor text and accurate active matched_findings_count.
      const listed = (await invoke(ctxFor(app, readToken), 'vex.list', {})) as {
        items: Array<{
          id: string;
          vuln_id: string;
          status: string;
          author: { untrusted: true; text: string };
          product_id: { untrusted: true; text: string };
          impact_statement: { untrusted: true; text: string } | null;
          action_statement: { untrusted: true; text: string } | null;
          matched_findings_count: number;
        }>;
        next_cursor: string | null;
      };
      expect(listed.items).toHaveLength(3);
      expect(listed.next_cursor).toBeNull();
      for (const item of listed.items) {
        expect(item.author.untrusted).toBe(true);
        expect(item.product_id.untrusted).toBe(true);
        expect(item.matched_findings_count).toBe(1);
      }

      // Filter vex.list by vuln_id (case-insensitive) and status.
      const filteredByVuln = (await invoke(ctxFor(app, readToken), 'vex.list', {
        vuln_id: 'cve-2026-1001',
      })) as { items: Array<{ vuln_id: string }> };
      expect(filteredByVuln.items.map((i) => i.vuln_id)).toEqual(['CVE-2026-1001']);

      const filteredByStatus = (await invoke(ctxFor(app, readToken), 'vex.list', {
        status: 'fixed',
      })) as { items: Array<{ vuln_id: string }> };
      expect(filteredByStatus.items.map((i) => i.vuln_id)).toEqual(['GHSA-35JH-R3H4-6JHM']);

      // vex.for_finding correlates rule_id CVE, rule_id GHSA, and evidence.aliases CVE.
      const forCve = (await invoke(ctxFor(app, readToken), 'vex.for_finding', {
        finding_id: findingIds.cve,
      })) as {
        finding_id: string;
        advisory_ids: string[];
        advisory_note: string;
        statements: Array<{
          vuln_id: string;
          status: string;
          author: { untrusted: true; text: string };
        }>;
      };
      expect(forCve.finding_id).toBe(findingIds.cve);
      expect(forCve.advisory_ids).toEqual(['CVE-2026-1001']);
      expect(forCve.advisory_note).toBe(VEX_ADVISORY_NOTE);
      expect(forCve.statements).toHaveLength(1);
      expect(forCve.statements[0]?.author).toEqual({
        untrusted: true,
        text: 'Northwind Security Team',
      });

      const forGhsa = (await invoke(ctxFor(app, readToken), 'vex.for_finding', {
        finding_id: findingIds.ghsa,
      })) as { statements: Array<{ vuln_id: string }> };
      expect(forGhsa.statements.map((s) => s.vuln_id)).toEqual(['GHSA-35JH-R3H4-6JHM']);

      const forEvidence = (await invoke(ctxFor(app, readToken), 'vex.for_finding', {
        finding_id: findingIds.evidence,
      })) as { statements: Array<{ vuln_id: string; format: string }> };
      expect(forEvidence.statements).toHaveLength(1);
      expect(forEvidence.statements[0]).toMatchObject({
        vuln_id: 'CVE-2026-2002',
        format: 'cyclonedx',
      });

      // Prefix trap finding gets zero false correlations.
      const forTrap = (await invoke(ctxFor(app, readToken), 'vex.for_finding', {
        finding_id: findingIds.prefixTrap,
      })) as { statements: unknown[] };
      expect(forTrap.statements).toHaveLength(0);

      // Unknown finding returns not_found.
      await expectCode(
        invoke(ctxFor(app, readToken), 'vex.for_finding', { finding_id: randomUUID() }),
        'not_found'
      );
    }));

  it('requires a signed-in admin account for vex.revoke and preserves immutable audit history', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, adminToken } = await setupActors(owner);

      await app.begin(async (tx) => {
        await repositoryAsset(tx, 'demo/api-service', NOW);
        await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'trivy_vuln:CVE-2026-1001',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'XML flaw',
          anchor: 'package-lock.json:acme-xml',
        });
      });

      const imported = (await invoke(ctxFor(app, admin), 'vex.import', {
        document: SAMPLE_OPENVEX,
      })) as { statements: Array<{ id: string; vuln_id: string }> };
      const targetId = imported.statements.find((s) => s.vuln_id === 'CVE-2026-1001')?.id;
      expect(targetId).toBeTruthy();

      // Tokens (even admin tokens) and non-admin member accounts are forbidden from revoking.
      for (const denied of [adminToken, readToken, member]) {
        await expectCode(
          invoke(ctxFor(app, denied), 'vex.revoke', {
            id: targetId,
            reason: 'Unauthorized attempt',
          }),
          'forbidden'
        );
      }

      // Blank reason is rejected.
      await expectCode(
        invoke(ctxFor(app, admin), 'vex.revoke', { id: targetId, reason: '   ' }),
        'invalid_input'
      );

      // Signed-in admin revokes cleanly.
      const revoked = (await invoke(ctxFor(app, admin), 'vex.revoke', {
        id: targetId,
        reason: 'Local verification reproduced the vulnerable call path',
      })) as {
        id: string;
        revoked_at: Date | null;
        revoked_by_account_id: string | null;
        revocation_reason: { untrusted: true; text: string } | null;
      };
      expect(revoked.id).toBe(targetId);
      expect(revoked.revoked_at).toBeInstanceOf(Date);
      expect(revoked.revoked_by_account_id).toBe(admin.id);
      expect(revoked.revocation_reason).toEqual({
        untrusted: true,
        text: 'Local verification reproduced the vulnerable call path',
      });

      // Double-revoke returns conflict; unknown ID returns not_found.
      await expectCode(
        invoke(ctxFor(app, admin), 'vex.revoke', { id: targetId, reason: 'Again' }),
        'conflict'
      );
      await expectCode(
        invoke(ctxFor(app, admin), 'vex.revoke', { id: randomUUID(), reason: 'Missing' }),
        'not_found'
      );

      // Excluded from default vex.list, included with include_revoked: true.
      const activeOnly = (await invoke(ctxFor(app, admin), 'vex.list', {})) as {
        items: Array<{ id: string }>;
      };
      expect(activeOnly.items.map((i) => i.id)).not.toContain(targetId);

      const withRevoked = (await invoke(ctxFor(app, admin), 'vex.list', {
        include_revoked: true,
      })) as { items: Array<{ id: string; revoked_at: Date | null }> };
      expect(withRevoked.items.find((i) => i.id === targetId)?.revoked_at).toBeInstanceOf(Date);

      // Runtime role still cannot DELETE from vex_statements (immutable audit trail).
      await expect(
        app`delete from vex_statements where id = ${targetId!}::uuid`
      ).rejects.toMatchObject({ code: '42501' });
    }));
});
