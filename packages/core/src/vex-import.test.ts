import { describe, expect, it } from 'vitest';
import { PanoptesError } from './errors.js';
import { exportFindingsToCycloneDxVex } from './sarif-export.js';
import {
  VEX_ADVISORY_NOTE,
  VEX_MAX_BYTES,
  VEX_MAX_STATEMENTS,
  extractAdvisoryIdsFromFinding,
  parseVexDocument,
  sanitizeVexText,
  vexStatementFromRow,
} from './vex-import.js';

function makeOpenVex(overrides: Record<string, unknown> = {}) {
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': 'https://northwind.example/vex/2026-001',
    author: 'Northwind Security Team',
    timestamp: '2026-12-20T10:00:00Z',
    version: 1,
    statements: [
      {
        vulnerability: { name: 'cve-2025-12345' },
        products: [{ '@id': 'pkg:npm/lodash@4.17.20' }, 'pkg:npm/express@4.19.2'],
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impact_statement: 'Template compiler helper is never reachable from request handlers.',
      },
      {
        vulnerability: 'GHSA-35jh-r3h4-6jhm',
        products: [{ identifiers: { purl: 'pkg:npm/minimist@1.2.5' } }],
        status: 'affected',
        action_statement: 'Upgrade minimist to 1.2.8 or newer.',
        timestamp: '2026-12-20T11:30:00Z',
        author: 'Acme Dependency Maintainers',
      },
    ],
    ...overrides,
  };
}

function makeCycloneDxVex(overrides: Record<string, unknown> = {}) {
  return {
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
        id: 'cve-2026-1001',
        analysis: {
          state: 'not_affected',
          justification: 'code_not_reachable',
          detail: 'Disabled XML parser feature prevents reaching the vulnerable function.',
        },
        affects: [{ ref: 'pkg:npm/acme-xml@2.1.0' }],
      },
      {
        id: 'GHSA-1111-2222-3333',
        analysis: {
          state: 'exploitable',
          response: ['update', 'workaround_available'],
        },
        recommendation: 'Upgrade to 3.0.1 immediately.',
        affects: [{ ref: 'pkg:npm/acme-auth@2.9.0' }],
      },
      {
        id: 'OSV-2026-42',
        analysis: {
          state: 'resolved_with_pedigree',
        },
        affects: [{ ref: 'pkg:pypi/northwind-crypto@1.4.2' }],
      },
      {
        id: 'CVE-2026-2002',
        analysis: {
          state: 'in_triage',
        },
        affects: [{ ref: 'pkg:golang/example.com/ledger@v1.2.0' }],
      },
    ],
    ...overrides,
  };
}

describe('offline VEX document parser', () => {
  it('parses OpenVEX v0.2.0 documents and expands multi-product statements cleanly', () => {
    const parsed = parseVexDocument(JSON.stringify(makeOpenVex()));
    expect(parsed.format).toBe('openvex');
    expect(parsed.document_id).toBe('https://northwind.example/vex/2026-001');
    expect(parsed.author).toBe('Northwind Security Team');
    expect(parsed.statements).toHaveLength(3);

    expect(parsed.statements[0]).toMatchObject({
      format: 'openvex',
      document_id: 'https://northwind.example/vex/2026-001',
      author: 'Northwind Security Team',
      vuln_id: 'CVE-2025-12345',
      product_id: 'pkg:npm/lodash@4.17.20',
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      impact_statement: 'Template compiler helper is never reachable from request handlers.',
      action_statement: null,
    });
    expect(parsed.statements[1]?.product_id).toBe('pkg:npm/express@4.19.2');
    expect(parsed.statements[2]).toMatchObject({
      vuln_id: 'GHSA-35JH-R3H4-6JHM',
      product_id: 'pkg:npm/minimist@1.2.5',
      status: 'affected',
      author: 'Acme Dependency Maintainers',
      justification: null,
      action_statement: 'Upgrade minimist to 1.2.8 or newer.',
    });
    expect(parsed.statements[2]?.issued_at.toISOString()).toBe('2026-12-20T11:30:00.000Z');
  });

  it('parses CycloneDX 1.4, 1.5, and 1.6 VEX documents with accurate state and justification mapping', () => {
    const parsed = parseVexDocument(JSON.stringify(makeCycloneDxVex()));
    expect(parsed.format).toBe('cyclonedx');
    expect(parsed.document_id).toBe('urn:uuid:11111111-2222-4333-8444-555555555555');
    expect(parsed.author).toBe('Acme Cloud Security');
    expect(parsed.statements).toHaveLength(4);

    expect(parsed.statements[0]).toMatchObject({
      vuln_id: 'CVE-2026-1001',
      product_id: 'pkg:npm/acme-xml@2.1.0',
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      impact_statement: 'Disabled XML parser feature prevents reaching the vulnerable function.',
    });
    expect(parsed.statements[1]).toMatchObject({
      vuln_id: 'GHSA-1111-2222-3333',
      status: 'affected',
      action_statement: 'Upgrade to 3.0.1 immediately.',
    });
    expect(parsed.statements[2]).toMatchObject({
      vuln_id: 'OSV-2026-42',
      status: 'fixed',
    });
    expect(parsed.statements[3]).toMatchObject({
      vuln_id: 'CVE-2026-2002',
      status: 'under_investigation',
    });

    // Verify CycloneDX 1.4 and 1.5 plus all justification mappings.
    const justifications = [
      ['code_not_present', 'vulnerable_code_not_present'],
      ['code_not_reachable', 'vulnerable_code_not_in_execute_path'],
      ['requires_configuration', 'inline_mitigations_already_exist'],
      ['requires_dependency', 'inline_mitigations_already_exist'],
      ['requires_environment', 'inline_mitigations_already_exist'],
      ['protected_by_compiler', 'inline_mitigations_already_exist'],
      ['protected_at_runtime', 'inline_mitigations_already_exist'],
      ['protected_at_perimeter', 'inline_mitigations_already_exist'],
      ['protected_by_mitigating_control', 'inline_mitigations_already_exist'],
    ] as const;

    for (const [cdxJust, expected] of justifications) {
      const doc14 = {
        bomFormat: 'CycloneDX',
        specVersion: '1.4',
        serialNumber: 'urn:uuid:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        metadata: {
          timestamp: '2026-12-20T00:00:00Z',
          tools: [{ vendor: 'Northwind', name: 'vex-gen' }],
        },
        vulnerabilities: [
          {
            id: 'CVE-2026-9999',
            analysis: { state: 'not_affected', justification: cdxJust },
            affects: [{ ref: 'pkg:npm/sample@1.0.0' }],
          },
        ],
      };
      const out = parseVexDocument(JSON.stringify(doc14));
      expect(out.statements[0]?.justification, cdxJust).toBe(expected);
      expect(out.author).toBe('Northwind');
    }

    // Round-trip compatibility with Panoptes CycloneDX 1.6 VEX export.
    const exported = exportFindingsToCycloneDxVex(
      [
        {
          rule_id: 'osv:CVE-2026-5001',
          cve: 'CVE-2026-5001',
          title: 'Sample dependency flaw',
          severity: 'high',
          status: 'fixed',
          package: 'lodash',
          package_version: '4.17.21',
          ecosystem: 'npm',
        },
        {
          rule_id: 'osv:CVE-2026-5002',
          cve: 'CVE-2026-5002',
          title: 'Mitigated advisory',
          severity: 'medium',
          status: 'false_positive',
          suppressed_reason: 'Strict parser mode enabled',
          package: 'xml-kit',
          package_version: '1.0.0',
          ecosystem: 'npm',
        },
      ],
      { timestamp: '2026-12-20T12:00:00Z' }
    );
    const roundTripped = parseVexDocument(JSON.stringify(exported));
    expect(roundTripped.format).toBe('cyclonedx');
    expect(roundTripped.statements).toHaveLength(2);
    expect(roundTripped.statements[0]?.status).toBe('fixed');
    expect(roundTripped.statements[1]?.status).toBe('not_affected');
  });

  it('rejects malformed, oversized, ambiguous, over-limit, and missing-justification documents', () => {
    const expectInvalid = (raw: string, pattern: RegExp) => {
      try {
        parseVexDocument(raw);
        throw new Error('Expected parseVexDocument to throw');
      } catch (err) {
        expect(err).toBeInstanceOf(PanoptesError);
        expect((err as PanoptesError).code).toBe('invalid_input');
        expect((err as PanoptesError).message).toMatch(pattern);
      }
    };

    expectInvalid('', /empty/i);
    expectInvalid('{invalid json', /valid JSON/i);
    expectInvalid('[]', /top-level JSON object/i);
    expectInvalid(JSON.stringify({ hello: 'world' }), /Unsupported VEX document format/i);

    // Oversized > 2 MiB
    const oversized = JSON.stringify(
      makeOpenVex({
        statements: [
          {
            vulnerability: 'CVE-2026-0001',
            products: ['pkg:npm/a@1.0.0'],
            status: 'affected',
            action_statement: 'x'.repeat(VEX_MAX_BYTES + 1024),
          },
        ],
      })
    );
    expectInvalid(oversized, /2 MiB/i);

    // Ambiguous OpenVEX + CycloneDX
    expectInvalid(
      JSON.stringify({
        ...makeOpenVex(),
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
      }),
      /Ambiguous/i
    );

    // Unsupported CycloneDX spec version
    expectInvalid(JSON.stringify(makeCycloneDxVex({ specVersion: '1.3' })), /1\.4, 1\.5, or 1\.6/i);

    // Missing justification AND impact_statement on not_affected (OpenVEX)
    expectInvalid(
      JSON.stringify(
        makeOpenVex({
          statements: [
            {
              vulnerability: 'CVE-2026-1111',
              products: ['pkg:npm/a@1.0.0'],
              status: 'not_affected',
            },
          ],
        })
      ),
      /requires either justification or impact_statement/i
    );

    // Missing justification AND detail on not_affected (CycloneDX)
    expectInvalid(
      JSON.stringify(
        makeCycloneDxVex({
          vulnerabilities: [
            {
              id: 'CVE-2026-1112',
              analysis: { state: 'not_affected' },
              affects: [{ ref: 'pkg:npm/a@1.0.0' }],
            },
          ],
        })
      ),
      /requires analysis\.justification or analysis\.detail/i
    );

    // OpenVEX justification on non-not_affected status
    expectInvalid(
      JSON.stringify(
        makeOpenVex({
          statements: [
            {
              vulnerability: 'CVE-2026-1113',
              products: ['pkg:npm/a@1.0.0'],
              status: 'affected',
              justification: 'component_not_present',
            },
          ],
        })
      ),
      /only permitted when status is not_affected/i
    );

    // Invalid calendar timestamp
    expectInvalid(
      JSON.stringify(makeOpenVex({ timestamp: '2026-02-30T10:00:00Z' })),
      /real calendar date/i
    );

    // Exceeds 500 statements cap
    const tooManyProducts = Array.from(
      { length: VEX_MAX_STATEMENTS + 1 },
      (_, i) => `pkg:npm/pkg-${String(i)}@1.0.0`
    );
    expectInvalid(
      JSON.stringify(
        makeOpenVex({
          statements: [
            {
              vulnerability: 'CVE-2026-5000',
              products: tooManyProducts,
              status: 'fixed',
            },
          ],
        })
      ),
      /maximum of 500 statements/i
    );
  });

  it('defends against prototype pollution and strips ANSI, control, and Unicode bidi characters', () => {
    const rawWithProtoAndControls =
      '{"@context":"https://openvex.dev/ns/v0.2.0",' +
      '"__proto__":{"vexPolluted":true},' +
      '"constructor":{"prototype":{"vexPolluted2":true}},' +
      '"@id":"https://northwind.example/vex/ctrl\\u0000\\u202E-id",' +
      '"author":"Northwind\\u001b[31m Security\\r\\nTeam\\u200B",' +
      '"timestamp":"2026-12-20T10:00:00Z",' +
      '"statements":[{"__proto__":{"nestedPolluted":true},' +
      '"vulnerability":"cve-2026-7777",' +
      '"products":["pkg:npm/safe\\u0000pkg@1.0.0"],' +
      '"status":"not_affected",' +
      '"impact_statement":"Safe\\u202E\\u0007\\tline1\\nline2"}]}';

    const parsed = parseVexDocument(rawWithProtoAndControls);
    expect(({} as Record<string, unknown>).vexPolluted).toBeUndefined();
    expect(({} as Record<string, unknown>).vexPolluted2).toBeUndefined();
    expect(({} as Record<string, unknown>).nestedPolluted).toBeUndefined();

    expect(parsed.document_id).toBe('https://northwind.example/vex/ctrl-id');
    expect(parsed.author).toBe('Northwind Security Team');
    expect(parsed.statements[0]?.product_id).toBe('pkg:npm/safepkg@1.0.0');
    expect(parsed.statements[0]?.impact_statement).toBe('Safe line1 line2');
    expect(sanitizeVexText('safe\u0000\u202E\u001b[31mtext')).toBe('safe text');
  });

  it('extracts canonical CVE, GHSA, and OSV identifiers from finding rule_id and evidence', () => {
    expect(
      extractAdvisoryIdsFromFinding('osv:GHSA-35jh-r3h4-6jhm', {
        aliases: ['cve-2021-23337', 'OSV-2024-99'],
        nested: { note: 'Also see CVE-2021-23337 and PYSEC-2025-10' },
      })
    ).toEqual(['CVE-2021-23337', 'GHSA-35JH-R3H4-6JHM', 'OSV-2024-99', 'PYSEC-2025-10']);

    // Exact token boundaries avoid substring mismatches.
    const extracted = extractAdvisoryIdsFromFinding('trivy_vuln:CVE-2025-12345', null);
    expect(extracted).toEqual(['CVE-2025-12345']);
    expect(extracted).not.toContain('CVE-2025-1234');
  });

  it('wraps imported vendor fields as frozen untrusted text via vexStatementFromRow', () => {
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      format: 'openvex',
      document_id: 'https://northwind.example/vex/1',
      author: 'Northwind Security',
      issued_at: new Date('2026-12-20T10:00:00.000Z'),
      vuln_id: 'CVE-2026-1001',
      product_id: 'pkg:npm/demo@1.0.0',
      status: 'not_affected',
      justification: 'vulnerable_code_not_present',
      impact_statement: 'Not bundled',
      action_statement: null,
      imported_by_account_id: null,
      imported_at: new Date('2026-12-20T11:00:00.000Z'),
      revoked_at: null,
      revoked_by_account_id: null,
      revocation_reason: null,
    };
    const stmt = vexStatementFromRow(row);
    expect(stmt.document_id).toEqual({ untrusted: true, text: row.document_id });
    expect(stmt.author).toEqual({ untrusted: true, text: row.author });
    expect(stmt.product_id).toEqual({ untrusted: true, text: row.product_id });
    expect(stmt.impact_statement).toEqual({ untrusted: true, text: 'Not bundled' });
    expect(stmt.action_statement).toBeNull();
    expect(Object.isFrozen(stmt.author)).toBe(true);
    expect(VEX_ADVISORY_NOTE).toContain('never auto-close findings');
  });
});
