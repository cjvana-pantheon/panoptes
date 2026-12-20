import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { PORTAL_GUIDES, buildPagesSite, sanitizeHtml } from './build-pages-site.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

describe('Panoptes GitHub Pages documentation portal builder', () => {
  it('strips unsafe tags, nested script payloads, inline event handlers, and javascript URLs during sanitization', () => {
    const dirty = [
      '<p onclick="alert(1)" ononclick="alert(2)" style="color:red">Hello</p>',
      '<script>window.evil=1</script>',
      '<scr<script>ipt>window.evil=2</script>',
      '<iframe src="https://evil.example"></iframe>',
      '<a href="JaVaScRiPt:alert(2)">bad link</a>',
      '<a href="https://github.com/eventools-io/panoptes">good link</a>',
      '<img src="data:text/html,<script>alert(3)</script>" onerror="alert(4)">',
      '<img src="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=" alt="safe">',
    ].join('');

    const clean = sanitizeHtml(dirty);
    expect(clean).not.toContain('<script');
    expect(clean).not.toContain('<iframe');
    expect(clean).not.toContain('onclick=');
    expect(clean).not.toContain('onerror=');
    expect(clean).not.toContain('style=');
    expect(clean.toLowerCase()).not.toContain('javascript:');
    expect(clean).not.toContain('data:text/html');
    expect(clean).toContain('https://github.com/eventools-io/panoptes');
    expect(clean).toContain('data:image/svg+xml;base64');
  });

  it('builds dist/pages with Brand Guide assets, tokens, offline handbooks, rendered guides, and zero inline scripts', () => {
    const tmpOut = mkdtempSync(join(tmpdir(), 'panoptes-pages-'));
    try {
      const result = buildPagesSite({ rootDir: root, outDir: tmpOut });
      expect(result.pages.length).toBe(PORTAL_GUIDES.length + 4);
      expect(existsSync(join(tmpOut, '.nojekyll'))).toBe(true);
      expect(existsSync(join(tmpOut, 'index.html'))).toBe(true);
      expect(existsSync(join(tmpOut, 'brand.html'))).toBe(true);
      expect(existsSync(join(tmpOut, 'design.html'))).toBe(true);
      expect(existsSync(join(tmpOut, 'panoptes.tokens.json'))).toBe(true);
      expect(existsSync(join(tmpOut, 'assets/panoptes-mark.svg'))).toBe(true);
      expect(existsSync(join(tmpOut, 'assets/panoptes-wordmark.svg'))).toBe(true);
      expect(existsSync(join(tmpOut, 'assets/panoptes-wordmark-light.svg'))).toBe(true);
      expect(existsSync(join(tmpOut, 'assets/portal.css'))).toBe(true);

      const css = readFileSync(join(tmpOut, 'assets/portal.css'), 'utf8');
      expect(css).toContain('--ink-0: #0a0a0b');
      expect(css).toContain('--signal: #ff6b35');
      expect(css).toContain('./fonts/');
      expect(css).not.toContain('fonts.googleapis.com');
      expect(css).toContain('.sr-only');
      expect(css).toContain('.doc-article img[src*="assets/docs/"]');
      expect(css).toContain('.doc-article .table-wrap');
      expect(css).toContain('display: table;');

      const tokens = JSON.parse(readFileSync(join(tmpOut, 'panoptes.tokens.json'), 'utf8')) as {
        color: Record<string, unknown>;
      };
      expect(tokens.color).toHaveProperty('signal');
      expect(tokens.color).toHaveProperty('ink-0');

      const indexHtml = readFileSync(join(tmpOut, 'index.html'), 'utf8');
      expect(indexHtml).toContain('panoptes-wordmark.svg');
      expect(indexHtml).toContain('panoptes-mark.svg');
      expect(indexHtml).toContain("script-src 'none'");
      expect(indexHtml).not.toContain('<script');
      expect(indexHtml).toContain('brand.html');
      expect(indexHtml).toContain('design.html');
      expect(indexHtml).toContain('panoptes.tokens.json');
      expect(indexHtml).toContain('docs/kubernetes.html');
      expect(indexHtml).toContain('docs/github-action.html');

      const expectedFlagshipGuides = [
        'docs/access-gateways.html',
        'docs/cli.html',
        'docs/security-dogfooding.html',
        'docs/agent-supply-chain-scanner.html',
        'docs/intent-drift-scanner.html',
        'docs/auth-parity-scanner.html',
        'docs/attack-path-delta-scanner.html',
        'docs/hndl-pqc-scanner.html',
      ];
      for (const guidePath of expectedFlagshipGuides) {
        expect(indexHtml, `index.html links ${guidePath}`).toContain(`href="${guidePath}"`);
        expect(result.pages, `result.pages includes ${guidePath}`).toContain(guidePath);
        expect(existsSync(join(tmpOut, guidePath)), guidePath).toBe(true);
      }

      const overviewHtml = readFileSync(join(tmpOut, 'overview.html'), 'utf8');
      expect(overviewHtml).toContain('What makes Panoptes different');
      expect(overviewHtml).toContain('<h1 class="sr-only">Panoptes</h1>');
      expect(overviewHtml).toContain('src="assets/docs/panoptes-banner.png"');
      expect(overviewHtml).toContain('href="assets/docs/argus-panoptes.png"');
      for (const image of ['panoptes-banner.png', 'argus-panoptes.png']) {
        expect(
          readFileSync(join(tmpOut, 'assets/docs', image)).equals(
            readFileSync(join(root, 'docs', image))
          )
        ).toBe(true);
      }
      expect(overviewHtml).not.toContain('<picture');
      expect(overviewHtml).not.toContain('<source');
      expect(overviewHtml).toContain('<div class="table-wrap"><table>');
      for (const guidePath of expectedFlagshipGuides) {
        expect(overviewHtml, `overview.html rewrites ${guidePath}`).toContain(guidePath);
      }

      for (const guide of PORTAL_GUIDES) {
        const htmlPath = join(tmpOut, guide.output);
        expect(existsSync(htmlPath), guide.output).toBe(true);
        const html = readFileSync(htmlPath, 'utf8');
        expect(html, `${guide.output} has an <h1>`).toMatch(/<h1\b/i);
        expect(html, guide.output).not.toMatch(/<script\b/i);
        expect(html, guide.output).not.toMatch(/\son[a-z]+=/i);
        expect(html, guide.output).toContain("script-src 'none'");
        expect(html.toLowerCase(), guide.output).not.toContain('eventools' + '.io');
      }
    } finally {
      rmSync(tmpOut, { recursive: true, force: true });
    }
  });
});
