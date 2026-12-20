import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { INTAKE_FORMATS, readReportContainer } from '@panoptes/core/intake';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = (name: string) => readFileSync(join(root, name), 'utf8');
function markdownUnder(dir: string): string[] {
  const entries = readdirSync(join(root, dir), { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  const found: string[] = [];
  for (const entry of entries) {
    const rel = dir + '/' + entry.name;
    if (entry.isDirectory()) found.push(...markdownUnder(rel));
    else if (entry.isFile() && entry.name.endsWith('.md')) found.push(rel);
  }
  return found;
}
const guides = markdownUnder('docs');
const docs = ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'AGENTS.md', 'CLAUDE.md', ...guides];

// Local cross-references use ordinary ATX headings. Derive anchors once
// per document and include the suffix on duplicate headings.
function headingAnchors(markdown: string) {
  const anchors = new Set<string>();
  for (const [, heading] of markdown.replace(/```[\s\S]*?```/g, '').matchAll(/^#{1,6} +(.+)$/gm)) {
    if (!heading) continue;
    const base = heading
      .trim()
      .toLowerCase()
      .replace(/[^\p{L}\p{N}_ -]/gu, '')
      .replaceAll(' ', '-');
    let anchor = base;
    for (let i = 1; anchors.has(anchor); i++) anchor = base + '-' + i;
    anchors.add(anchor);
  }
  return anchors;
}

it('keeps both contributor entry points explicit about the documentation contract', () => {
  const instructions = docs.filter((d) => d === 'AGENTS.md' || d === 'CLAUDE.md').map(read);
  const rule = 'Update human and agent documentation in the same change';
  for (const text of instructions) {
    expect(text).toContain(rule);
    expect(text).toContain('(docs/README.md)');
    expect(text).toContain('(docs/agents.md)');
    expect(text).toContain('pnpm run docs:check');
  }
  expect(new Set(instructions.map((t) => t.split('\n').find((l) => l.startsWith(rule)))).size).toBe(
    1
  );
});

it('documents all allowed internal event names and dashboard handoff templates', () => {
  const sources = ['packages/analytics/src/usage.ts', 'packages/analytics/src/posthog.ts'].map(
    read
  );
  const names = new Set(
    sources.flatMap((t) => [...t.matchAll(/'(security_[a-z_]+)'/g)].map((m) => m[1]))
  );
  const doc = read('docs/usage.md');
  expect(names.size).toBeGreaterThan(0);
  expect(new Set([...doc.matchAll(/\b(security_[a-z_]+)\b/g)].map((m) => m[1]))).toEqual(names);
  const dashboards = [...doc.matchAll(/\| [^\n|]+ \|\s*(Panoptes [a-z]+)\s*\|/g)];
  expect(new Set(dashboards.map((m) => m[1])).size).toBeGreaterThanOrEqual(3);
});

it('keeps all local links inside the distribution and makes each guide reachable', () => {
  const localHeadings = new Map<string, Set<string>>();
  const seen = new Set(['README.md']);
  const queue = [...seen];
  for (const file of queue) {
    const md = read(file).replace(/```[\s\S]*?```/g, '');
    for (const [, href] of md.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (!href || href.startsWith('https://')) continue;
      const [page, fragment] = href.split('#');
      const path = page
        ? relative(root, resolve(root, dirname(file), decodeURIComponent(page)))
        : file;
      expect(path.startsWith('..'), file + ' links outside the project').toBe(false);
      const target = statSync(join(root, path));
      expect(
        target.isDirectory() || (target.isFile() && target.size > 0),
        file + ' -> ' + href
      ).toBe(true);
      if (fragment && path.endsWith('.md')) {
        if (!localHeadings.has(path)) localHeadings.set(path, headingAnchors(read(path)));
        expect(
          localHeadings.get(path)?.has(decodeURIComponent(fragment)),
          file + ' -> ' + href
        ).toBe(true);
      }
      if (!seen.has(path)) {
        seen.add(path);
        if (path.endsWith('.md')) queue.push(path);
      }
    }
  }
  expect(docs.filter((file) => !seen.has(file))).toEqual([]);
});

it('keeps the published setup, command names and developer requirements in sync', () => {
  const manifest = z
    .object({
      packageManager: z.string(),
      scripts: z.record(z.string(), z.string()),
      license: z.string(),
    })
    .parse(JSON.parse(read('package.json')));
  const version = manifest.packageManager.split('@')[1];
  for (const doc of ['README.md', 'CONTRIBUTING.md']) {
    expect(read(doc)).toContain('pnpm ' + version);
    expect(read(doc)).toContain('pnpm run setup');
  }
  expect(manifest.license).toBe('MIT');
  expect(read('LICENSE')).toContain('MIT License');
  expect(read('LICENSE')).toContain('Permission is hereby granted, free of charge');
  for (const file of docs) {
    for (const [, cmd] of read(file).matchAll(
      /(?:`|^|\s\w+=[^\s]+ )pnpm (?:run )?([a-z][a-z0-9:-]*)/gm
    )) {
      if (!cmd || ['install', 'exec', 'sbom', 'version'].includes(cmd)) continue;
      expect(manifest.scripts, file + ' refers to ' + cmd).toHaveProperty(cmd);
    }
  }
});
it('accepts the bundled previews using the client and real server importer', () => {
  const formats = [];
  for (const suffix of ['issues.json', 'sarif', 'cyclonedx.json', 'opengrep.json']) {
    const report = read('examples/checkout.' + suffix);
    const preview = readReportContainer(report);
    if ('error' in preview) throw new Error(preview.error);
    const { summary } = inspectDocument(
      reportInput.parse({
        repository: 'demo/shop',
        workspace: 'apps/checkout',
        branch: 'main',
        commit_sha: 'a'.repeat(40),
        report,
      })
    );
    expect(summary.format).toEqual(preview.format);
    expect(summary.count).toBeGreaterThan(0);
    expect(summary.skipped).toBe(0);
    if (suffix === 'issues.json') expect(summary.count).toBe(2);
    formats.push(summary.format);
  }
  expect(formats.sort()).toEqual(['cyclonedx', 'issues', 'opengrep', 'sarif']);
  for (const format of formats) expect(INTAKE_FORMATS).toContain(format);
});
it('keeps the Collector example on the documented loopback receiver and JSON exporter with runtime settings', () => {
  const config: unknown = parse(read('examples/collector.yaml'));
  expect(config).toMatchObject({
    receivers: { 'otlp/activity': { protocols: { http: { endpoint: '127.0.0.1:4318' } } } },
    exporters: {
      'otlp_http/desk': {
        logs_endpoint: '${env:DESK_LOGS_URL}',
        headers: { Authorization: 'Bearer ${env:DESK_LOGS_TOKEN}' },
        encoding: 'json',
        compression: 'gzip',
      },
    },
    service: {
      pipelines: {
        'logs/activity': { receivers: ['otlp/activity'], exporters: ['otlp_http/desk'] },
      },
    },
  });
  const checkout: unknown = JSON.parse(read('examples/checkout.otlp.json'));
  expect(checkout).toMatchObject({
    resourceLogs: [
      {
        resource: {
          attributes: [{ key: 'service.name', value: { stringValue: 'shop.checkout' } }],
        },
      },
    ],
  });
});

function countUnescapedTableCells(line: string): number {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|') && !trimmed.endsWith('\\|')) trimmed = trimmed.slice(0, -1);
  let cells = 1;
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '\\' && i + 1 < trimmed.length) {
      i += 1;
      continue;
    }
    if (trimmed[i] === '|') cells += 1;
  }
  return cells;
}

const allProjectMarkdown = [...docs, 'CODE_OF_CONDUCT.md', 'THIRD_PARTY_NOTICES.md'];

it('keeps all project Markdown documentation strictly ASCII-only', () => {
  const violations: string[] = [];
  for (const file of allProjectMarkdown) {
    const lines = read(file).split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      for (const ch of line) {
        const code = ch.charCodeAt(0);
        if (code > 127) {
          violations.push(
            `${file}:${i + 1} U+${code.toString(16).toUpperCase().padStart(4, '0')} (${ch})`
          );
          break;
        }
      }
    }
  }
  expect(violations).toEqual([]);
});

it('keeps all Markdown tables aligned without unescaped pipe splits', () => {
  const delimiterRe = /^\|(?:\s*:?-{3,}:?\s*\|)+$/;
  const violations: string[] = [];
  for (const file of allProjectMarkdown) {
    const lines = read(file).split('\n');
    let fenceMarker: string | null = null;
    let expectedCols: number | null = null;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      const trimmed = line.trim();
      const fenceMatch = /^(`{3,}|~{3,})/.exec(trimmed);
      if (fenceMatch) {
        const marker = fenceMatch[1] ?? '';
        if (fenceMarker === null) {
          fenceMarker = marker[0] ?? '`';
          expectedCols = null;
        } else if (marker[0] === fenceMarker) {
          fenceMarker = null;
        }
        continue;
      }
      if (fenceMarker !== null) continue;
      if (trimmed.startsWith('|') && trimmed.endsWith('|')) {
        const cols = countUnescapedTableCells(trimmed);
        if (expectedCols === null) {
          const next = (lines[i + 1] ?? '').trim();
          if (delimiterRe.test(next)) {
            expectedCols = cols;
          }
        } else if (cols !== expectedCols) {
          violations.push(`${file}:${i + 1} expected ${expectedCols} columns, got ${cols}`);
        }
      } else {
        expectedCols = null;
      }
    }
  }
  expect(violations).toEqual([]);
});
