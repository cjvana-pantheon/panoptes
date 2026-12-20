import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { PanoptesError } from '@panoptes/core';
import { inspectDocument } from './intake-document.js';
import { parseExtendedReportDocument } from './intake-parsers-v2.js';

const FUZZ_OPTIONS = { numRuns: 200, seed: 20261219 } as const;
const COMMIT_SHA = 'a'.repeat(40);

const arbitraryText = fc.oneof(
  fc.string({ unit: 'binary', maxLength: 500 }),
  fc.string({ unit: 'grapheme', maxLength: 500 }),
  fc.json({ maxDepth: 4 }),
  fc.constantFrom(
    '',
    '   \n\t\r\n  ',
    '\u0000' + String.fromCharCode(0xd800),
    '{"Results":[]}',
    '{"Results":[{"Target":"app","Vulnerabilities":[null,123,{}]}]}',
    '{"site":[{"@name":"https://example.test","alerts":[null,{"alert":"XSS"}]}]}',
    '{"issues":[{"name":"Test","severity":"High","path":"../../etc/passwd"}]}',
    '{"template-id":"fuzz","info":{"name":"t","severity":"high"},"matched-at":"http://127.0.0.1"}\nnot-json',
    'title,severity,path\n"' + 'a'.repeat(2000) + '",high,src/a.ts',
    '| Title | Severity | Path |\n| --- | --- | --- |\n| ' + 'x'.repeat(1000) + ' | high | a.ts |',
    '"unterminated,csv,"quote\n'.repeat(200),
    '| a | b | c |\n'.repeat(300)
  )
);

describe('capabilities report parser fuzzing', () => {
  it('fuzzes parseExtendedReportDocument across arbitrary text, JSON, JSONL, CSV, and Markdown', async () => {
    await fc.assert(
      fc.property(arbitraryText, (raw) => {
        const started = performance.now();
        try {
          const parsed = parseExtendedReportDocument(raw, 'apps/demo');
          expect(performance.now() - started).toBeLessThan(250);
          if (parsed !== null) {
            expect(parsed.rows.length).toBeLessThanOrEqual(500);
            expect(parsed.rows.length).toBe(parsed.details.length);
            for (const row of parsed.rows) {
              expect(row.kind).toBe('issue');
              expect(row.name.untrusted).toBe(true);
              expect(Object.isFrozen(row.name)).toBe(true);
              expect(row.path.untrusted).toBe(true);
              expect(Object.isFrozen(row.path)).toBe(true);
              expect(row.path.text.isWellFormed()).toBe(true);
              expect(row.path.text).not.toContain('..');
            }
          }
        } catch (err) {
          expect(performance.now() - started).toBeLessThan(250);
          expect(err).toBeInstanceOf(PanoptesError);
          expect((err as PanoptesError).code).toBe('invalid_input');
        }
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes parseExtendedReportDocument with structured Burp, ZAP, Trivy, Nuclei, CSV, and Markdown mutations', async () => {
    const structuredDoc = fc.oneof(
      fc
        .record({
          Results: fc.array(
            fc.record({
              Target: fc.string({ unit: 'binary', maxLength: 120 }),
              Vulnerabilities: fc.array(
                fc.record({
                  VulnerabilityID: fc.string({ unit: 'binary', maxLength: 80 }),
                  PkgName: fc.string({ unit: 'binary', maxLength: 80 }),
                  Title: fc.string({ unit: 'binary', maxLength: 120 }),
                  Severity: fc.string({ maxLength: 24 }),
                }),
                { maxLength: 6 }
              ),
            }),
            { maxLength: 4 }
          ),
        })
        .map((obj) => JSON.stringify(obj)),
      fc
        .record({
          site: fc.array(
            fc.record({
              '@name': fc.string({ unit: 'binary', maxLength: 120 }),
              alerts: fc.array(
                fc.record({
                  pluginid: fc.string({ maxLength: 32 }),
                  alert: fc.string({ unit: 'binary', maxLength: 120 }),
                  riskdesc: fc.string({ maxLength: 32 }),
                  desc: fc.string({ unit: 'binary', maxLength: 200 }),
                }),
                { maxLength: 6 }
              ),
            }),
            { maxLength: 3 }
          ),
        })
        .map((obj) => JSON.stringify(obj)),
      fc
        .record({
          issues: fc.array(
            fc.record({
              name: fc.string({ unit: 'binary', maxLength: 120 }),
              severity: fc.string({ maxLength: 24 }),
              path: fc.string({ unit: 'binary', maxLength: 160 }),
              type_index: fc.oneof(fc.integer(), fc.string({ maxLength: 20 })),
            }),
            { maxLength: 6 }
          ),
        })
        .map((obj) => JSON.stringify(obj)),
      fc
        .array(
          fc.record({
            'template-id': fc.string({ unit: 'binary', maxLength: 60 }),
            info: fc.record({
              name: fc.string({ unit: 'binary', maxLength: 100 }),
              severity: fc.string({ maxLength: 24 }),
            }),
            'matched-at': fc.string({ unit: 'binary', maxLength: 120 }),
          }),
          { minLength: 1, maxLength: 6 }
        )
        .map((lines) => lines.map((line) => JSON.stringify(line)).join('\n')),
      fc
        .array(
          fc.tuple(
            fc.string({ unit: 'binary', maxLength: 80 }),
            fc.string({ maxLength: 20 }),
            fc.string({ unit: 'binary', maxLength: 120 })
          ),
          { minLength: 1, maxLength: 6 }
        )
        .map((rows) => {
          const esc = (s: string) => '"' + s.replaceAll('"', '""') + '"';
          return [
            'title,severity,path',
            ...rows.map(([t, s, p]) => `${esc(t)},${esc(s)},${esc(p)}`),
          ].join('\n');
        })
    );

    await fc.assert(
      fc.property(structuredDoc, (doc) => {
        try {
          const parsed = parseExtendedReportDocument(doc, '.');
          if (parsed !== null) {
            expect(parsed.rows.length).toBeLessThanOrEqual(500);
            for (const row of parsed.rows) {
              expect(row.path.text.isWellFormed()).toBe(true);
              expect(row.path.text).not.toContain('..');
              expect(/[\p{Cc}\p{Cf}]/u.test(row.path.text)).toBe(false);
            }
          }
        } catch (err) {
          expect(err).toBeInstanceOf(PanoptesError);
          expect((err as PanoptesError).code).toBe('invalid_input');
        }
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes SARIF intake (inspectDocument) for path traversal rejection and crash safety', async () => {
    const fuzzSarif = fc
      .record({
        version: fc.constantFrom('2.1.0', '2.0.0', 'invalid'),
        runs: fc.array(
          fc.record({
            tool: fc.record({
              driver: fc.record({
                name: fc.string({ unit: 'binary', maxLength: 100 }),
                rules: fc.array(
                  fc.record({
                    id: fc.string({ unit: 'binary', maxLength: 100 }),
                    defaultConfiguration: fc.record({
                      level: fc.constantFrom('error', 'warning', 'note', 'none', 'bogus'),
                    }),
                  }),
                  { maxLength: 4 }
                ),
              }),
            }),
            results: fc.array(
              fc.record({
                ruleId: fc.string({ unit: 'binary', maxLength: 100 }),
                level: fc.constantFrom('error', 'warning', 'note', 'none', 'bogus'),
                locations: fc.array(
                  fc.record({
                    physicalLocation: fc.record({
                      artifactLocation: fc.record({
                        uri: fc.oneof(
                          fc.string({ unit: 'binary', maxLength: 140 }),
                          fc.constantFrom(
                            '../etc/passwd',
                            'a/../../b',
                            '%2e%2e/secret.txt',
                            'src\\windows\\path.ts',
                            'https://example.test/a.ts',
                            'src/app.ts?query=1',
                            'src/file\u0000.ts',
                            'src/ok.ts'
                          )
                        ),
                      }),
                      region: fc.record({
                        startLine: fc.integer({ min: -10, max: 10_000 }),
                      }),
                    }),
                  }),
                  { maxLength: 2 }
                ),
              }),
              { maxLength: 6 }
            ),
          }),
          { maxLength: 3 }
        ),
      })
      .map((doc) => JSON.stringify(doc));

    await fc.assert(
      fc.property(fuzzSarif, (report) => {
        try {
          const out = inspectDocument({
            repository: 'demo/api-service',
            workspace: 'apps/api',
            branch: 'main',
            commit_sha: COMMIT_SHA,
            report,
          });
          expect(out.summary.format).toBe('sarif');
          expect(out.items.length).toBeLessThanOrEqual(500);
          for (const item of out.items) {
            if (item.kind === 'issue') {
              expect(item.path.text.isWellFormed()).toBe(true);
              expect(item.path.text.split('/')).not.toContain('..');
              expect(item.path.text.split('/')).not.toContain('.');
              expect(/[\p{Cc}\p{Cf}<>%?#:\\]/u.test(item.path.text)).toBe(false);
            }
          }
        } catch (err) {
          expect(err).toBeInstanceOf(PanoptesError);
          expect((err as PanoptesError).code).toBe('invalid_input');
        }
      }),
      FUZZ_OPTIONS
    );
  });
});
