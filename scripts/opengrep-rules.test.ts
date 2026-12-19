import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';

const root = fileURLToPath(new URL('../', import.meta.url));
const rulesDir = join(root, 'rules/opengrep');

const ruleSchema = z
  .object({
    id: z.string().regex(/^panoptes-[a-z0-9-]{1,80}$/),
    languages: z.array(z.string().min(1)).min(1),
    severity: z.enum(['ERROR', 'WARNING', 'INFO']),
    message: z.string().trim().min(1),
    metadata: z
      .object({
        cwe: z
          .string()
          .regex(/^CWE-\d{1,5}$/)
          .optional(),
        remediation: z.string().trim().min(1).optional(),
      })
      .loose()
      .optional(),
  })
  .loose();

const rulepackSchema = z.object({
  rules: z.array(ruleSchema).min(1),
});

const PATTERN_KEYS = [
  'pattern',
  'patterns',
  'pattern-either',
  'pattern-regex',
  'pattern-sources',
  'r2c-internal-project-depends-on',
] as const;

describe('OpenGrep YAML rulepacks', () => {
  it('validates every rules/opengrep/*.yaml file for ASCII hygiene, unique IDs, and schema', () => {
    const files = readdirSync(rulesDir)
      .filter((name) => name.endsWith('.yaml') || name.endsWith('.yml'))
      .sort();
    expect(files.length).toBeGreaterThanOrEqual(12);

    const seenIds = new Set<string>();
    for (const file of files) {
      const source = readFileSync(join(rulesDir, file), 'utf8');
      // Pure ASCII rulepacks prevent invisible Unicode spoofing in security rules.
      expect(/^[\t\n\r -~]*$/.test(source), `${file} must be pure ASCII`).toBe(true);

      const parsed = rulepackSchema.parse(parse(source));
      for (const rule of parsed.rules) {
        expect(seenIds.has(rule.id), `duplicate rule id ${rule.id} in ${file}`).toBe(false);
        seenIds.add(rule.id);

        const hasMatcher = PATTERN_KEYS.some((key) => Object.hasOwn(rule, key));
        expect(hasMatcher, `${file}:${rule.id} must define a pattern matcher`).toBe(true);
      }
    }

    expect(seenIds.size).toBeGreaterThanOrEqual(80);
  });
});
