import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  PORTAL_GUIDES,
  buildPagesSite,
  buildSearchIndex,
  sanitizeHtml,
  type PortalSearchIndex,
} from './build-pages-site.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

function extractScriptTags(html: string): Array<{ attrs: string; body: string }> {
  const lower = html.toLowerCase();
  const tags: Array<{ attrs: string; body: string }> = [];
  let pos = 0;
  while (pos < lower.length) {
    const start = lower.indexOf('<script', pos);
    if (start < 0) break;
    const afterName = lower[start + 7] ?? '';
    if (afterName && !/[\s/>]/.test(afterName)) {
      pos = start + 7;
      continue;
    }
    const openEnd = html.indexOf('>', start + 7);
    if (openEnd < 0) break;
    const attrs = html.slice(start + 7, openEnd);
    const closeStart = lower.indexOf('</script', openEnd + 1);
    if (closeStart < 0) {
      tags.push({ attrs, body: html.slice(openEnd + 1) });
      break;
    }
    const closeEnd = html.indexOf('>', closeStart + 8);
    tags.push({ attrs, body: html.slice(openEnd + 1, closeStart) });
    pos = closeEnd < 0 ? html.length : closeEnd + 1;
  }
  return tags;
}

function assertNoInlineScripts(html: string, pageName: string): void {
  const scriptMatches = extractScriptTags(html);
  expect(scriptMatches.length, `${pageName} loads portal script`).toBeGreaterThanOrEqual(1);
  for (const { attrs, body } of scriptMatches) {
    expect(attrs, `${pageName} script must use src`).toMatch(/\bsrc="[^"]+"/i);
    expect(attrs, `${pageName} script must not load external origin`).not.toMatch(
      /\bsrc="https?:\/\//i
    );
    expect(body.trim(), `${pageName} script tag must have empty inline body`).toBe('');
  }
}

function walkMarkdownDocs(dir: string, rootDir: string): string[] {
  const entries = readdirSync(join(rootDir, dir), { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  const found: string[] = [];
  for (const entry of entries) {
    const rel = `${dir}/${entry.name}`;
    if (entry.isDirectory()) {
      found.push(...walkMarkdownDocs(rel, rootDir));
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      found.push(rel);
    }
  }
  return found;
}

function extractElementIds(html: string): Set<string> {
  const ids = new Set<string>();
  for (const [, rawId] of html.matchAll(/\bid="([^"]+)"/g)) {
    if (rawId) ids.add(rawId);
  }
  return ids;
}

function assertNoBrokenInternalLinks(
  tmpOut: string,
  relPage: string,
  html: string,
  idCache: Map<string, Set<string>>
): void {
  const pageDir = dirname(join(tmpOut, relPage));
  const getIds = (targetRel: string): Set<string> => {
    let ids = idCache.get(targetRel);
    if (!ids) {
      ids = extractElementIds(readFileSync(join(tmpOut, targetRel), 'utf8'));
      idCache.set(targetRel, ids);
    }
    return ids;
  };
  for (const [, attr, rawUrl] of html.matchAll(/\b(href|src)="([^"]+)"/g)) {
    const url = (rawUrl ?? '').trim();
    if (
      !url ||
      url === '#' ||
      url.startsWith('https://') ||
      url.startsWith('http://') ||
      url.startsWith('mailto:') ||
      url.startsWith('data:')
    ) {
      continue;
    }
    if (url.startsWith('#')) {
      const fragment = decodeURIComponent(url.slice(1));
      if (fragment) {
        expect(
          getIds(relPage).has(fragment),
          `${relPage} broken same-page anchor ${attr}="${url}"`
        ).toBe(true);
      }
      continue;
    }
    const [pathPart, fragmentPart] = url.split('#');
    if (!pathPart) continue;
    const resolved = resolve(pageDir, decodeURIComponent(pathPart));
    expect(
      resolved.startsWith(tmpOut),
      `${relPage} ${attr}="${url}" escapes output directory`
    ).toBe(true);
    expect(existsSync(resolved), `${relPage} broken local ${attr}="${url}"`).toBe(true);
    if (fragmentPart && resolved.endsWith('.html')) {
      const targetRel = relative(tmpOut, resolved).replaceAll('\\', '/');
      const fragment = decodeURIComponent(fragmentPart);
      expect(
        getIds(targetRel).has(fragment),
        `${relPage} broken local anchor ${attr}="${url}" (missing #${fragment} in ${targetRel})`
      ).toBe(true);
    }
  }
}

describe('Panoptes GitHub Pages documentation portal builder', () => {
  it('strips unsafe tags, nested script payloads, inline event handlers, disallowed classes, and javascript URLs during sanitization', () => {
    const dirty = [
      '<p onclick="alert(1)" ononclick="alert(2)" style="color:red">Hello</p>',
      '<script>window.evil=1</script>',
      '<scr<script>ipt>window.evil=2</script>',
      '<iframe src="https://evil.example"></iframe>',
      '<a href="JaVaScRiPt:alert(2)">bad link</a>',
      '<a href="https://github.com/eventools-io/panoptes">good link</a>',
      '<img src="data:text/html,<script>alert(3)</script>" onerror="alert(4)">',
      '<img src="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=" alt="safe">',
      '<code class="language-sh evil-class">echo ok</code>',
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
    expect(clean).toContain('<code class="language-sh">echo ok</code>');
    expect(clean).not.toContain('evil-class');
  });

  it('builds dist/pages with Brand Guide assets, light/dark theme tokens, search index, OpenAPI spec, interactive API explorer, copy buttons, strict CSP, and zero broken links', () => {
    const tmpOut = mkdtempSync(join(tmpdir(), 'panoptes-pages-'));
    try {
      const result = buildPagesSite({ rootDir: root, outDir: tmpOut });
      expect(result.pages.length).toBe(PORTAL_GUIDES.length + 7);
      expect(result.openApiEndpoints).toBeGreaterThan(250);
      expect(result.searchIndexEntries).toBeGreaterThan(300);

      for (const requiredFile of [
        '.nojekyll',
        'index.html',
        'api-explorer.html',
        'openapi.json',
        'search-index.json',
        'brand.html',
        'design.html',
        'panoptes.tokens.json',
        'assets/panoptes-mark.svg',
        'assets/panoptes-mark-light.svg',
        'assets/panoptes-wordmark.svg',
        'assets/panoptes-wordmark-light.svg',
        'assets/portal.css',
        'assets/portal.js',
        'assets/api-explorer.js',
      ]) {
        expect(existsSync(join(tmpOut, requiredFile)), requiredFile).toBe(true);
      }

      // Light-surface sentinel mark follows BRAND_GUIDE.md (#0a0a0b strokes, #ff6b35 pupil).
      const lightMark = readFileSync(join(tmpOut, 'assets/panoptes-mark-light.svg'), 'utf8');
      expect(lightMark).toContain('stroke="#0a0a0b"');
      expect(lightMark).toContain('fill="#ff6b35"');

      // CSS includes both dark ink and warm paper light tokens plus zero external font CDNs.
      const css = readFileSync(join(tmpOut, 'assets/portal.css'), 'utf8');
      expect(css).toContain('--ink-0: #0a0a0b');
      expect(css).toContain('--signal: #ff6b35');
      expect(css).toContain('--paper-0: #f5f4f0');
      expect(css).toContain(':root[data-theme="light"]');
      expect(css).toContain('prefers-color-scheme: light');
      expect(css).toContain('./fonts/');
      expect(css).not.toContain('fonts.googleapis.com');
      expect(css).toContain('.sr-only');
      expect(css).toContain('.search-modal');
      expect(css).toContain('.code-copy-btn');
      expect(css).toContain('.api-op-card');
      expect(css).toContain('.doc-article img[src*="assets/docs/"]');
      expect(css).toContain('.doc-article .table-wrap');
      expect(css).toContain('scroll-margin-block-start: calc(2 * var(--mast-height))');
      expect(css).toContain('scroll-margin-block-start: calc(4 * var(--mast-height))');
      expect(css).toContain('display: table;');

      // Validate emitted browser JS syntax, strict safety, pure ASCII, and zero leaks.
      for (const scriptFile of ['assets/portal.js', 'assets/api-explorer.js']) {
        const jsSource = readFileSync(join(tmpOut, scriptFile), 'utf8');
        expect(() => new vm.Script(jsSource, { filename: scriptFile })).not.toThrow();
        expect(jsSource, scriptFile).not.toMatch(/\beval\s*\(/);
        expect(jsSource, scriptFile).not.toMatch(/\bnew\s+Function\b/);
        expect(jsSource, scriptFile).not.toContain('innerHTML');
        expect(jsSource, scriptFile).not.toMatch(
          /https?:\/\/(?!(?:panoptes\.example\.com|127\.0\.0\.1))/i
        );
        expect(jsSource, scriptFile).not.toMatch(/fetch\s*\(\s*['"]https?:/i);
        expect(
          [...jsSource].find((ch) => ch.charCodeAt(0) > 127),
          `${scriptFile} ASCII`
        ).toBeUndefined();
        for (const forbidden of ['even' + 'tools', 'cj-' + 'vana', 'ev' + 'sec', 'cj-' + 'vps']) {
          expect(jsSource.toLowerCase(), `${scriptFile} leak check`).not.toContain(forbidden);
        }
      }

      const apiExplorerJs = readFileSync(join(tmpOut, 'assets/api-explorer.js'), 'utf8');
      expect(apiExplorerJs).toContain('<PANOPTES_TOKEN>');

      // OpenAPI JSON bundled identically to docs/openapi.json.
      expect(
        readFileSync(join(tmpOut, 'openapi.json')).equals(
          readFileSync(join(root, 'docs/openapi.json'))
        )
      ).toBe(true);

      // Design tokens JSON preserved.
      const tokens = JSON.parse(readFileSync(join(tmpOut, 'panoptes.tokens.json'), 'utf8')) as {
        color: Record<string, unknown>;
      };
      expect(tokens.color).toHaveProperty('signal');
      expect(tokens.color).toHaveProperty('ink-0');

      // Search index validation: covers guides, headings, and OpenAPI/MCP endpoints with valid hrefs.
      const searchIndexRaw = readFileSync(join(tmpOut, 'search-index.json'), 'utf8');
      expect([...searchIndexRaw].find((ch) => ch.charCodeAt(0) > 127)).toBeUndefined();
      const searchIndex = JSON.parse(searchIndexRaw) as PortalSearchIndex;
      expect(searchIndex.version).toBe(1);
      expect(searchIndex.count).toBe(searchIndex.items.length);
      expect(searchIndex.items.some((item) => item.kind === 'guide')).toBe(true);
      expect(searchIndex.items.some((item) => item.kind === 'section')).toBe(true);
      expect(searchIndex.items.some((item) => item.kind === 'endpoint')).toBe(true);
      expect(
        searchIndex.items.some(
          (item) => item.kind === 'endpoint' && item.mcp_name === 'overview_get'
        )
      ).toBe(true);
      expect(
        searchIndex.items.some((item) => item.kind === 'endpoint' && item.title === 'POST /mcp')
      ).toBe(true);

      const pageCache = new Map<string, string>();
      for (const item of searchIndex.items) {
        const [relFile, fragment] = item.href.split('#');
        expect(relFile, item.id).toBeTruthy();
        const targetPath = join(tmpOut, relFile ?? '');
        expect(existsSync(targetPath), `search index broken target ${item.href}`).toBe(true);
        if (fragment && item.kind === 'section' && relFile?.endsWith('.html')) {
          let html = pageCache.get(relFile);
          if (html === undefined) {
            html = readFileSync(targetPath, 'utf8');
            pageCache.set(relFile, html);
          }
          expect(html, `missing heading anchor #${fragment} in ${relFile}`).toContain(
            `id="${fragment}"`
          );
        }
      }

      // Check landing page, featured MCP setup guide, and flagship guide links.
      const indexHtml = readFileSync(join(tmpOut, 'index.html'), 'utf8');
      expect(indexHtml).toContain('panoptes-wordmark.svg');
      expect(indexHtml).toContain('panoptes-wordmark-light.svg');
      expect(indexHtml).toContain('panoptes-mark.svg');
      expect(indexHtml).toContain('panoptes-mark-light.svg');
      expect(indexHtml).toContain('api-explorer.html');
      expect(indexHtml).toContain('openapi.json');
      expect(indexHtml).toContain('brand.html');
      expect(indexHtml).toContain('design.html');
      expect(indexHtml).toContain('panoptes.tokens.json');
      expect(indexHtml).toContain('docs/mcp.html');
      expect(indexHtml).toContain('docs/kubernetes.html');
      expect(indexHtml).toContain('docs/github-action.html');
      expect(indexHtml).toContain('docs/api.html');

      // Check featured MCP setup guide page and search indexing.
      const mcpGuideHtml = readFileSync(join(tmpOut, 'docs/mcp.html'), 'utf8');
      expect(mcpGuideHtml).toContain('Panoptes MCP server and AI client setup');
      expect(mcpGuideHtml).toContain('PANOPTES_PUBLIC_MCP_ENABLED');
      expect(mcpGuideHtml).toContain('MCP-Protocol-Version: 2025-11-25');
      expect(mcpGuideHtml).toContain('171 read-only tools');
      expect(mcpGuideHtml).toContain('findings_waf_suggest');
      expect(mcpGuideHtml).toContain('findings_waf_simulate');
      expect(mcpGuideHtml).toContain('mitigations_consolidate_preview');
      expect(mcpGuideHtml).toContain('behavior_model_info');
      expect(mcpGuideHtml).toContain('edr_detections_list');
      expect(mcpGuideHtml).toContain('siem_attack_stories');
      expect(mcpGuideHtml).toContain('siem_story_promote');
      expect(mcpGuideHtml).toContain('licenses_evaluate_sbom');
      expect(mcpGuideHtml).toContain('inventory_cve_blast_radius');
      expect(mcpGuideHtml).toContain('exploitability_analyses_list');
      expect(mcpGuideHtml).toContain('ticketing_plan_preview');
      expect(mcpGuideHtml).toContain('findings_precedents');
      expect(mcpGuideHtml).toContain('models_scorecard');
      expect(mcpGuideHtml).toContain('workflow_exceptions_list');
      expect(mcpGuideHtml).toContain('workflow_exceptions_drift');
      expect(mcpGuideHtml).toContain('vex_list');
      expect(mcpGuideHtml).toContain('vex_for_finding');
      expect(mcpGuideHtml).toContain('posture_fix_impact');
      expect(mcpGuideHtml).toContain('architecture_snapshot_latest');
      expect(mcpGuideHtml).toContain('architecture_changelog');
      expect(
        searchIndex.items.some((item) => item.kind === 'guide' && item.href === 'docs/mcp.html')
      ).toBe(true);
      expect(
        searchIndex.items.some(
          (item) => item.kind === 'section' && item.href.startsWith('docs/mcp.html#')
        )
      ).toBe(true);

      // Check interactive API & MCP explorer page.
      const explorerHtml = readFileSync(join(tmpOut, 'api-explorer.html'), 'utf8');
      expect(explorerHtml).toContain('Interactive API and MCP Explorer');
      expect(explorerHtml).toContain('href="./openapi.json"');
      expect(explorerHtml).toContain('href="./docs/mcp.html"');
      expect(explorerHtml).toContain('src="./assets/api-explorer.js"');
      expect(explorerHtml).toContain('id="explorer-search"');
      expect(explorerHtml).toContain('id="explorer-tag"');
      expect(explorerHtml).toContain('id="explorer-scope"');
      expect(explorerHtml).toContain('data-filter-method="POST"');
      expect(explorerHtml).toContain('data-filter-surface="mcp"');

      // Check flagship guides & overview image preservation.
      const expectedFlagshipGuides = [
        'docs/mcp.html',
        'docs/access-gateways.html',
        'docs/oidc-sso.html',
        'docs/api.html',
        'docs/cli.html',
        'docs/remediation-recipes.html',
        'docs/trust-center.html',
        'docs/security-dogfooding.html',
        'docs/agent-supply-chain-scanner.html',
        'docs/intent-drift-scanner.html',
        'docs/auth-parity-scanner.html',
        'docs/attack-path-delta-scanner.html',
        'docs/hndl-pqc-scanner.html',
        'docs/behavioral-edr-siem.html',
      ];
      for (const guidePath of expectedFlagshipGuides) {
        expect(indexHtml, `index.html links ${guidePath}`).toContain(`href="${guidePath}"`);
        expect(result.pages, `result.pages includes ${guidePath}`).toContain(guidePath);
        expect(existsSync(join(tmpOut, guidePath)), guidePath).toBe(true);
      }

      // Permanent drift-prevention check: EVERY docs/*.md and docs/agents/*.md guide
      // (other than BRAND_GUIDE.md and DESIGN_GUIDE.md which ship as brand.html / design.html)
      // MUST be published on the Docs Site, linked from index.html, and indexed in search-index.json.
      const embeddedHandbookSources = new Set(['docs/BRAND_GUIDE.md', 'docs/DESIGN_GUIDE.md']);
      const allRepoDocSources = walkMarkdownDocs('docs', root).filter(
        (docPath) => !embeddedHandbookSources.has(docPath)
      );
      const guideBySource = new Map(PORTAL_GUIDES.map((guide) => [guide.source, guide]));
      expect(guideBySource.size, 'no duplicate source entries in PORTAL_GUIDES').toBe(
        PORTAL_GUIDES.length
      );
      expect(
        new Set(PORTAL_GUIDES.map((guide) => guide.output)).size,
        'no duplicate output entries in PORTAL_GUIDES'
      ).toBe(PORTAL_GUIDES.length);
      const missingFromPortal = allRepoDocSources.filter((src) => !guideBySource.has(src));
      expect(missingFromPortal, 'every docs/**/*.md guide must be listed in PORTAL_GUIDES').toEqual(
        []
      );
      for (const src of allRepoDocSources) {
        const guide = guideBySource.get(src)!;
        expect(existsSync(join(tmpOut, guide.output)), `missing HTML for ${src}`).toBe(true);
        expect(indexHtml, `index.html missing link for ${src}`).toContain(`href="${guide.output}"`);
        expect(
          searchIndex.items.some((item) => item.kind === 'guide' && item.href === guide.output),
          `search-index.json missing guide entry for ${src}`
        ).toBe(true);
      }

      // Keep scanner, provider, workflow, OIDC, VEX, PR gate, and Compose summaries accurate.
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/auth-parity-scanner.md')?.summary
      ).toContain('14 frameworks');
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/agent-supply-chain-scanner.md')
          ?.summary
      ).toContain('27 deterministic rules');
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/models.md')?.summary).toContain(
        'llama.cpp'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/workflow.md')?.summary).toContain(
        'Risk Exception Register'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/scanning.md')?.summary).toContain(
        'static package reachability'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/cli.md')?.summary).toContain(
        'vex import'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/cli.md')?.summary).toContain(
        'pr-markdown'
      );
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/github-action.md')?.summary
      ).toContain('sticky PR comments');
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/oidc-sso.md')?.summary).toContain(
        'existing_accounts'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/oidc-sso.md')?.summary).toContain(
        'idp_groups'
      );
      expect(PORTAL_GUIDES.find((guide) => guide.source === 'docs/setup.md')?.summary).toContain(
        'compose.db-loopback.yaml'
      );
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/kubernetes.md')?.summary
      ).toContain('config.publicMcp.enabled');
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/report-intake.md')?.summary
      ).toContain('OpenVEX v0.2.0');
      expect(
        PORTAL_GUIDES.find((guide) => guide.source === 'docs/behavioral-edr-siem.md')?.summary
      ).toContain('panoptes-behavioral-v2.0.0');
      expect(indexHtml).toContain('OpenVEX + CycloneDX VEX');
      expect(indexHtml).toContain('Static Reachability');
      expect(indexHtml).toContain('Risk Exception Register');

      const apiGuideHtml = readFileSync(join(tmpOut, 'docs/api.html'), 'utf8');
      expect(apiGuideHtml).toContain('href="../openapi.json"');
      expect(apiGuideHtml).toContain('class="code-copy-btn"');
      expect(apiGuideHtml).toContain('data-copy-code');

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

      // Verify EVERY portal HTML page obeys strict CSP, accessibility controls, zero inline JS, and zero broken links/anchors.
      const idCache = new Map<string, Set<string>>();
      const allPortalHtmlPages = [
        'index.html',
        'api-explorer.html',
        ...PORTAL_GUIDES.map((guide) => guide.output),
      ];
      for (const relPage of allPortalHtmlPages) {
        const htmlPath = join(tmpOut, relPage);
        expect(existsSync(htmlPath), relPage).toBe(true);
        const html = readFileSync(htmlPath, 'utf8');
        expect(html, `${relPage} has an <h1>`).toMatch(/<h1\b/i);
        const cspMatch = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i.exec(
          html
        );
        expect(cspMatch?.[1], `${relPage} strict CSP`).toContain("script-src 'self'");
        expect(cspMatch?.[1], `${relPage} CSP no unsafe-inline`).not.toContain('unsafe-inline');
        expect(cspMatch?.[1], `${relPage} CSP no unsafe-eval`).not.toContain('unsafe-eval');
        expect(html, `${relPage} no inline event handlers`).not.toMatch(/\son[a-z]+=/i);
        expect(html, `${relPage} search dialog`).toContain('id="portal-search-dialog"');
        expect(html, `${relPage} search trigger`).toContain('data-search-open');
        expect(html, `${relPage} theme switcher`).toContain('data-theme-toggle');
        expect(html, `${relPage} polite live region`).toContain('id="portal-live-region"');
        assertNoInlineScripts(html, relPage);
        assertNoBrokenInternalLinks(tmpOut, relPage, html, idCache);
        expect(html.toLowerCase(), relPage).not.toContain('even' + 'tools.io');
      }
    } finally {
      rmSync(tmpOut, { recursive: true, force: true });
    }
  });

  it('builds deterministic search entries for markdown headings and OpenAPI operations', () => {
    const sampleGuide = PORTAL_GUIDES[0];
    expect(sampleGuide).toBeDefined();
    if (!sampleGuide) return;
    const index = buildSearchIndex(
      [
        {
          guide: sampleGuide,
          htmlWithIds:
            '<h2 id="quick-start">Quick start</h2><p>Run Panoptes locally with &amp;lt;token&amp;gt; and Docker Compose.</p>',
        },
      ],
      {
        paths: {
          '/api/v1/capabilities/overview.get': {
            post: {
              operationId: 'overview.get',
              summary: 'Get the security overview',
              description: 'Returns high-level counts.',
              tags: ['overview'],
              'x-panoptes-capability': {
                scope: 'read',
                write: false,
                account_only: false,
                mcp: true,
                mcp_name: 'overview_get',
              },
            },
          },
        },
      }
    );

    expect(
      index.items.find((i) => i.id === `section:${sampleGuide.output}#quick-start`)
    ).toMatchObject({
      kind: 'section',
      title: 'Quick start',
      href: `${sampleGuide.output}#quick-start`,
      snippet: 'Run Panoptes locally with &lt;token&gt; and Docker Compose.',
    });
    expect(
      index.items.find((i) => i.id === 'api:POST:/api/v1/capabilities/overview.get')
    ).toMatchObject({
      kind: 'endpoint',
      method: 'POST',
      scope: 'read',
      mcp_name: 'overview_get',
      href: 'api-explorer.html#op-overview.get',
    });
  });
});
