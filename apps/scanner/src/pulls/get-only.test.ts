// The pin for "nothing is ever written to GitHub": every source file that reads GitHub for the
// pull request scan names no HTTP method but GET, and only pulls/client.ts calls fetch, with its
// method fixed and redirects refused.

import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = path.resolve(import.meta.dirname, '..');

function sources(dir: string): string[] {
  return readdirSync(path.join(SRC, dir))
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
    .map((name) => path.join(dir, name));
}

const FILES = sources('pulls');

describe('the pull request GitHub reader', () => {
  it('names no method but GET', () => {
    expect(FILES.length).toBeGreaterThan(3);
    for (const file of FILES) {
      const text = readFileSync(path.join(SRC, file), 'utf8');
      expect({ file, writes: /\b(POST|PUT|PATCH|DELETE)\b/.test(text) }).toEqual({
        file,
        writes: false,
      });
      const methods = [...text.matchAll(/method:\s*'([A-Za-z]+)'/g)].map((m) => m[1]);
      expect({ file, methods: methods.filter((m) => m !== 'GET') }).toEqual({ file, methods: [] });
    }
  });

  it('reaches the network only through githubGet in pulls/client.ts', () => {
    for (const file of FILES.filter((name) => name !== path.join('pulls', 'client.ts'))) {
      const text = readFileSync(path.join(SRC, file), 'utf8');
      expect({ file, fetches: /\bfetch\(|\.fetch\(/.test(text) }).toEqual({ file, fetches: false });
    }
    const reader = readFileSync(path.join(SRC, 'pulls', 'client.ts'), 'utf8');
    expect(reader.match(/reader\.fetch\(/g)).toHaveLength(1);
    expect(reader).toContain("method: 'GET'");
    expect(reader).toContain("redirect: 'manual'");
  });
});
