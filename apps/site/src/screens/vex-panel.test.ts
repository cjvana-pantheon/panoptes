import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  normalizeVexFilterVulnId,
  vexForFindingClientSchema,
  vexFormatLabel,
  vexImportResponseClientSchema,
  vexJustificationLabel,
  vexListPageClientSchema,
  vexStatusLabel,
  vexStatusTone,
} from './vex-panel.js';

describe('VEX panel client schemas and helpers', () => {
  it('validates untrusted vendor fields and rejects raw unwrapped vendor text', () => {
    const validStatement = {
      id: '11111111-1111-4111-8111-111111111111',
      format: 'openvex' as const,
      document_id: { untrusted: true as const, text: 'https://northwind.example/vex/1' },
      author: { untrusted: true as const, text: 'Northwind Security Team' },
      issued_at: '2026-12-20T10:00:00.000Z',
      vuln_id: 'CVE-2026-1001',
      product_id: { untrusted: true as const, text: 'pkg:npm/acme-xml@2.1.0' },
      status: 'not_affected' as const,
      justification: 'vulnerable_code_not_in_execute_path' as const,
      impact_statement: { untrusted: true as const, text: 'Parser disabled' },
      action_statement: null,
      imported_by_account_id: '22222222-2222-4222-8222-222222222222',
      imported_at: '2026-12-20T10:05:00.000Z',
      revoked_at: null,
      revoked_by_account_id: null,
      revocation_reason: null,
    };

    expect(
      vexListPageClientSchema.safeParse({
        items: [{ ...validStatement, matched_findings_count: 2 }],
        next_cursor: null,
      }).success
    ).toBe(true);

    expect(
      vexListPageClientSchema.safeParse({
        items: [{ ...validStatement, author: 'raw unwrapped author', matched_findings_count: 0 }],
        next_cursor: null,
      }).success
    ).toBe(false);

    expect(
      vexImportResponseClientSchema.safeParse({
        format: 'openvex',
        document_id: { untrusted: true, text: 'https://northwind.example/vex/1' },
        imported: 1,
        skipped_duplicates: 0,
        matched_findings_count: 1,
        matched_finding_ids: ['33333333-3333-4333-8333-333333333333'],
        advisory_note:
          'Vendor VEX statements are advisory provenance and never auto-close findings; verify locally before triaging.',
        statements: [validStatement],
      }).success
    ).toBe(true);

    expect(
      vexForFindingClientSchema.safeParse({
        finding_id: '33333333-3333-4333-8333-333333333333',
        advisory_ids: ['CVE-2026-1001'],
        advisory_note:
          'Vendor VEX statements are advisory provenance and never auto-close findings; verify locally before triaging.',
        statements: [validStatement],
      }).success
    ).toBe(true);

    expect(vexFormatLabel('openvex')).toBe('OpenVEX');
    expect(vexFormatLabel('cyclonedx')).toBe('CycloneDX');
    expect(vexStatusLabel('not_affected')).toBe('Not affected');
    expect(vexStatusTone('affected')).toBe('stop');
    expect(vexStatusTone('under_investigation')).toBe('warn');
    expect(vexStatusTone('fixed')).toBe('go');
    expect(vexStatusTone('not_affected')).toBe('neutral');
    expect(vexJustificationLabel('component_not_present')).toBe('Component not present');
    expect(vexJustificationLabel(null)).toBeNull();
    expect(normalizeVexFilterVulnId('  cve-2026-1001\u0007 ')).toBe('CVE-2026-1001');
    expect(normalizeVexFilterVulnId('   \u0000\u001f  ')).toBe('');
  });

  it('keeps vex-panel.tsx strictly ASCII-only and free of raw hex colors', () => {
    const content = readFileSync(new URL('./vex-panel.tsx', import.meta.url), 'utf8');
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });
});
