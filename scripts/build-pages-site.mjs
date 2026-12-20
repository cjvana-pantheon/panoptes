/**
 * Builds the static Panoptes documentation portal into `dist/pages/` for GitHub Pages.
 * Follows docs/BRAND_GUIDE.md and docs/DESIGN_GUIDE.md: dark ink ground (#0a0a0b),
 * self-hosted WOFF2 fonts, brand.css tokens, embedded offline Brand/Design guides,
 * Design Tokens JSON, and sanitized Markdown guides with zero unsafe inline scripts.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, posix, resolve } from 'node:path';
import { marked } from 'marked';
import { isCommand } from './entrypoint.mjs';

const REPO_WEB_BASE = 'https://github.com/eventools-io/panoptes/blob/main/';
const REPO_URL = 'https://github.com/eventools-io/panoptes';

export const PORTAL_GUIDES = [
  {
    source: 'README.md',
    output: 'overview.html',
    title: 'Overview',
    section: 'Start here',
    group: 'Start here and deployment',
    summary:
      'What makes Panoptes different, comparison matrix, 5-minute GHCR quickstart, and strictly defensive scope.',
  },
  {
    source: 'docs/README.md',
    output: 'docs/index.html',
    title: 'Operator handbook',
    section: 'Start here',
    group: 'Start here and deployment',
    summary: 'Task-oriented index across intake, workspaces, incidents, and operations.',
  },
  {
    source: 'docs/setup.md',
    output: 'docs/setup.html',
    title: 'Setup and upgrades',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Install, configure PostgreSQL 17, create the first administrator, and upgrade safely.',
  },
  {
    source: 'docs/access-gateways.md',
    output: 'docs/access-gateways.html',
    title: 'Universal access gateways',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Configure Localhost, Tailscale Serve, Cloudflare Access, reverse proxies, OIDC SSO, Gateway JWT, or VPN/LAN.',
  },
  {
    source: 'docs/kubernetes.md',
    output: 'docs/kubernetes.html',
    title: 'Kubernetes Helm chart',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Deploy hardened non-root workloads with pre-upgrade migrations, ExternalSecrets, and NetworkPolicies.',
  },
  {
    source: 'docs/auto-updates.md',
    output: 'docs/auto-updates.html',
    title: 'Automatic GHCR updates',
    section: 'Deployment',
    group: 'Start here and deployment',
    summary:
      'Signed container updates with pre-upgrade backups, /healthz gating, and automatic rollback.',
  },
  {
    source: 'docs/auth-parity-scanner.md',
    output: 'docs/auth-parity-scanner.html',
    title: 'Auth-parity and route-outlier matrix',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Cross-layer route matrix across 6 frameworks, Supabase Edge verify_jwt, and 5 proxies catching auth outliers and BOLA.',
  },
  {
    source: 'docs/attack-path-delta-scanner.md',
    output: 'docs/attack-path-delta-scanner.html',
    title: 'Pre-merge attack-path delta gate',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Deterministic blast-radius graph diffing across IaC, K8s, Compose, GHA, IAM, CORS, and RLS with 7 toxic combinations.',
  },
  {
    source: 'docs/intent-drift-scanner.md',
    output: 'docs/intent-drift-scanner.html',
    title: 'Zero-day intent-drift scanner',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Pre-CVE supply-chain behavioral diffing, hash mutations, obfuscation, and typosquatting across pnpm, npm, Cargo, PyPI, and GHA.',
  },
  {
    source: 'docs/hndl-pqc-scanner.md',
    output: 'docs/hndl-pqc-scanner.html',
    title: 'HNDL PQC lifespan scanner',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      'Mosca (X + Y > Z) cryptographic urgency combining CycloneDX 1.7 CBOMs, TLS 1.3 X25519MLKEM768 probes, and data shelf life.',
  },
  {
    source: 'docs/agent-supply-chain-scanner.md',
    output: 'docs/agent-supply-chain-scanner.html',
    title: 'Agent and MCP supply-chain guard',
    section: 'Defensive scanners',
    group: 'Defensive scanners and dogfooding',
    summary:
      '25 deterministic rules for Unicode Tag smuggling, BiDi overrides, prompt smuggling, MCP rug-pull lockfiles, and IDE hooks.',
  },
  {
    source: 'docs/security-dogfooding.md',
    output: 'docs/security-dogfooding.html',
    title: 'Defensive security dogfooding',
    section: 'Defensive workflows',
    group: 'Defensive scanners and dogfooding',
    summary:
      '12 static surface kinds, risk-ordered review plans, dual-principal authz sign-off, and Not Checked coverage ledgers.',
  },
  {
    source: 'docs/cli.md',
    output: 'docs/cli.html',
    title: 'Operator CLI (panoptes)',
    section: 'Operations',
    group: 'CLI, CI, and engineering',
    summary:
      'Unified panoptes doctor diagnostics, live status checks, redacted MCP client configs, and argv-safe operator commands.',
  },
  {
    source: 'docs/github-action.md',
    output: 'docs/github-action.html',
    title: 'GitHub Action and SARIF gate',
    section: 'CI and automation',
    group: 'CLI, CI, and engineering',
    summary:
      'Run multi-engine scans in CI, redact secrets into SARIF 2.1.0, and gate pull requests.',
  },
  {
    source: 'docs/operations.md',
    output: 'docs/operations.html',
    title: 'Capability operations reference',
    section: 'CI and automation',
    group: 'CLI, CI, and engineering',
    summary:
      'Generated reference for REST and Streamable HTTP MCP scopes, access rules, and audit behavior.',
  },
  {
    source: 'docs/agents/README.md',
    output: 'docs/agents/index.html',
    title: 'Agent engineering handbook',
    section: 'Engineering',
    group: 'CLI, CI, and engineering',
    summary: 'Subsystem guides, mandatory brand compliance, and same-PR documentation sync rules.',
  },
];

const GUIDE_GROUPS = [
  {
    id: 'Start here and deployment',
    eyebrow: 'Self-hosting and zero-trust access',
  },
  {
    id: 'Defensive scanners and dogfooding',
    eyebrow: 'Deterministic static and posture engines',
  },
  {
    id: 'CLI, CI, and engineering',
    eyebrow: 'Automation, APIs, and contributor standards',
  },
];

const EXTRA_PNG_ASSETS = [
  'docs/panoptes-banner.png',
  'docs/argus-panoptes.png',
  'docs/overview.png',
  'docs/component-map.png',
];

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const ALLOWED_TAGS = new Set([
  'a',
  'blockquote',
  'br',
  'code',
  'del',
  'details',
  'div',
  'em',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'hr',
  'img',
  'li',
  'ol',
  'p',
  'pre',
  'span',
  'strong',
  'summary',
  'table',
  'tbody',
  'td',
  'th',
  'thead',
  'tr',
  'ul',
]);

const VOID_TAGS = new Set(['br', 'hr', 'img']);

const DROP_CONTENT_TAGS = new Set([
  'script',
  'style',
  'iframe',
  'object',
  'embed',
  'noscript',
  'template',
  'title',
]);

const ALLOWED_ATTRS_BY_TAG = {
  a: new Set(['href', 'title', 'id']),
  img: new Set(['src', 'alt', 'title', 'width', 'height']),
  th: new Set(['colspan', 'rowspan', 'align', 'id']),
  td: new Set(['colspan', 'rowspan', 'align', 'id']),
  details: new Set(['open', 'id']),
  p: new Set(['align', 'id']),
  div: new Set(['align', 'id']),
};

const DEFAULT_ALLOWED_ATTRS = new Set(['id', 'title']);

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isTagNameChar(code) {
  return isAsciiLetter(code) || (code >= 48 && code <= 57) || code === 45;
}

function isAttrNameChar(code) {
  return isTagNameChar(code) || code === 95;
}

function isSafeUrl(rawUrl) {
  const trimmed = String(rawUrl ?? '').trim();
  if (!trimmed) return false;
  let normalized = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code > 32 && code !== 127) {
      normalized += trimmed[i].toLowerCase();
    }
  }
  if (normalized.startsWith('#') || normalized.startsWith('/')) return true;
  if (
    normalized.startsWith('https://') ||
    normalized.startsWith('http://') ||
    normalized.startsWith('mailto:')
  ) {
    return true;
  }
  if (
    normalized.startsWith('data:image/png;base64,') ||
    normalized.startsWith('data:image/jpeg;base64,') ||
    normalized.startsWith('data:image/webp;base64,') ||
    normalized.startsWith('data:image/svg+xml;base64,')
  ) {
    return true;
  }
  const colonIdx = normalized.indexOf(':');
  const slashIdx = normalized.indexOf('/');
  const queryIdx = normalized.indexOf('?');
  const hashIdx = normalized.indexOf('#');
  const firstDelimiter = [slashIdx, queryIdx, hashIdx]
    .filter((idx) => idx >= 0)
    .reduce((min, idx) => Math.min(min, idx), normalized.length);
  // Relative path without a URL scheme before its first delimiter.
  return colonIdx < 0 || colonIdx > firstDelimiter;
}

function parseAttributes(rawAttrs) {
  const attrs = [];
  let i = 0;
  const len = rawAttrs.length;
  while (i < len) {
    while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
    if (i >= len || rawAttrs[i] === '/') break;
    const nameStart = i;
    while (i < len && isAttrNameChar(rawAttrs.charCodeAt(i))) i += 1;
    const name = rawAttrs.slice(nameStart, i).toLowerCase();
    if (!name) {
      i += 1;
      continue;
    }
    while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
    let value = '';
    if (i < len && rawAttrs[i] === '=') {
      i += 1;
      while (i < len && rawAttrs.charCodeAt(i) <= 32) i += 1;
      if (i < len && (rawAttrs[i] === '"' || rawAttrs[i] === "'")) {
        const quote = rawAttrs[i];
        i += 1;
        const valStart = i;
        while (i < len && rawAttrs[i] !== quote) i += 1;
        value = rawAttrs.slice(valStart, i);
        if (i < len && rawAttrs[i] === quote) i += 1;
      } else {
        const valStart = i;
        while (i < len && rawAttrs.charCodeAt(i) > 32 && rawAttrs[i] !== '>') i += 1;
        value = rawAttrs.slice(valStart, i);
      }
    }
    attrs.push([name, value]);
  }
  return attrs;
}

function findTagClose(source, start) {
  let quote = '';
  for (let i = start; i < source.length; i += 1) {
    const ch = source[i];
    if (quote) {
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return i;
    }
  }
  return -1;
}

/**
 * Deterministic allowlist HTML tokenizer and re-serializer.
 * Drops disallowed tags (and bodies of script/style/iframe/object/embed),
 * permits only explicit safe attributes, and enforces URL scheme allowlists.
 */
export function sanitizeHtml(html) {
  const input = String(html ?? '');
  let out = '';
  let i = 0;
  let skipUntilTag = '';

  while (i < input.length) {
    const lt = input.indexOf('<', i);
    if (lt < 0) {
      if (!skipUntilTag) out += input.slice(i);
      break;
    }
    if (!skipUntilTag && lt > i) {
      out += input.slice(i, lt);
    }
    if (input.startsWith('<!--', lt)) {
      const commentEnd = input.indexOf('-->', lt + 4);
      i = commentEnd < 0 ? input.length : commentEnd + 3;
      continue;
    }
    const gt = findTagClose(input, lt + 1);
    if (gt < 0) {
      break;
    }
    const rawInside = input.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!rawInside) continue;

    const isClosing = rawInside.startsWith('/');
    const body = isClosing ? rawInside.slice(1).trim() : rawInside;
    let nameEnd = 0;
    while (nameEnd < body.length && isTagNameChar(body.charCodeAt(nameEnd))) {
      nameEnd += 1;
    }
    const tagName = body.slice(0, nameEnd).toLowerCase();
    if (!tagName) continue;

    if (skipUntilTag) {
      if (isClosing && tagName === skipUntilTag) {
        skipUntilTag = '';
      }
      continue;
    }

    if (DROP_CONTENT_TAGS.has(tagName)) {
      if (!isClosing && !body.endsWith('/')) {
        skipUntilTag = tagName;
      }
      continue;
    }

    if (!ALLOWED_TAGS.has(tagName)) {
      continue;
    }

    if (isClosing) {
      if (!VOID_TAGS.has(tagName)) {
        out += `</${tagName}>`;
      }
      continue;
    }

    const allowedAttrs = ALLOWED_ATTRS_BY_TAG[tagName] ?? DEFAULT_ALLOWED_ATTRS;
    const rawAttrs = body.slice(nameEnd);
    const parsedAttrs = parseAttributes(rawAttrs);
    let serializedAttrs = '';
    for (const [attrName, attrVal] of parsedAttrs) {
      if (!allowedAttrs.has(attrName)) continue;
      if (attrName === 'href' || attrName === 'src') {
        const safeVal = isSafeUrl(attrVal) ? attrVal.trim() : '#';
        serializedAttrs += ` ${attrName}="${escapeHtml(safeVal)}"`;
      } else if (attrName === 'open') {
        serializedAttrs += ' open';
      } else {
        serializedAttrs += ` ${attrName}="${escapeHtml(attrVal)}"`;
      }
    }
    out += `<${tagName}${serializedAttrs}>`;
  }

  return out;
}

function stripTagsPlainText(html) {
  let plain = '';
  let inTag = false;
  for (let i = 0; i < html.length; i += 1) {
    const ch = html[i];
    if (ch === '<') {
      inTag = true;
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      plain += ch;
    }
  }
  return plain;
}

function headingSlug(text) {
  return stripTagsPlainText(text)
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_ -]/g, '')
    .replaceAll(' ', '-');
}

function addHeadingIds(html) {
  const seen = new Set();
  return html.replace(/<h([1-6])>([\s\S]*?)<\/h\1>/gi, (_match, level, inner) => {
    const base = headingSlug(inner) || 'section';
    let id = base;
    for (let i = 1; seen.has(id); i += 1) {
      id = `${base}-${i}`;
    }
    seen.add(id);
    return `<h${level} id="${escapeHtml(id)}">${inner}</h${level}>`;
  });
}

function relPrefix(outputPath) {
  const depth = outputPath.split('/').length - 1;
  return depth === 0 ? './' : '../'.repeat(depth);
}

function buildLinkMap() {
  const map = new Map();
  for (const guide of PORTAL_GUIDES) {
    map.set(guide.source, guide.output);
  }
  map.set('docs/BRAND_GUIDE.md', 'brand.html');
  map.set('docs/DESIGN_GUIDE.md', 'design.html');
  map.set('brand/panoptes-mark.svg', 'assets/panoptes-mark.svg');
  map.set('brand/panoptes-wordmark.svg', 'assets/panoptes-wordmark.svg');
  map.set('brand/panoptes-wordmark-light.svg', 'assets/panoptes-wordmark-light.svg');
  for (const img of EXTRA_PNG_ASSETS) {
    map.set(img, `assets/docs/${basename(img)}`);
  }
  return map;
}

function rewritePortalUrls(html, sourcePath, outputPath, linkMap) {
  const sourceDir = posix.dirname(sourcePath);
  const outDir = posix.dirname(outputPath);

  const mapRelative = (rawUrl) => {
    const trimmed = rawUrl.trim();
    if (
      !trimmed ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('https://') ||
      trimmed.startsWith('http://') ||
      trimmed.startsWith('mailto:') ||
      trimmed.startsWith('data:image/')
    ) {
      return trimmed;
    }
    const [pathPart, hashPart] = trimmed.split('#');
    const resolvedRepoPath = posix.normalize(
      sourceDir === '.' ? pathPart : posix.join(sourceDir, pathPart)
    );
    if (resolvedRepoPath.startsWith('../')) {
      return REPO_URL;
    }
    const mapped = linkMap.get(resolvedRepoPath);
    if (mapped) {
      const rel = posix.relative(outDir === '.' ? '' : outDir, mapped);
      return `${rel}${hashPart ? `#${hashPart}` : ''}`;
    }
    return `${REPO_WEB_BASE}${resolvedRepoPath}${hashPart ? `#${hashPart}` : ''}`;
  };

  return html.replace(/\b(href|src)="([^"]+)"/g, (_match, attr, url) => {
    return `${attr}="${escapeHtml(mapRelative(url))}"`;
  });
}

function buildPortalCss(rootDir, outAssetsDir) {
  const brandCss = readFileSync(join(rootDir, 'apps/site/src/brand.css'), 'utf8');
  const fontsDir = join(outAssetsDir, 'fonts');
  mkdirSync(fontsDir, { recursive: true });

  const rewrittenTokens = brandCss
    .replace(/font-display:\s*optional;/g, 'font-display: swap;')
    .replace(
      /@fontsource-variable\/([\w-]+)\/files\/([\w-]+\.woff2)/g,
      (relFontPath, _pkg, file) => {
        const src = join(rootDir, 'apps/site/node_modules', relFontPath);
        if (existsSync(src)) {
          copyFileSync(src, join(fontsDir, file));
          return `./fonts/${file}`;
        }
        return relFontPath;
      }
    );

  const portalStyles = `
*, *::before, *::after { box-sizing: border-box; }
html { background: var(--ink-0); color: var(--ink-fg); font-family: var(--face-body); font-size: 16px; line-height: 1.55; }
body { margin: 0; min-height: 100vh; background: var(--ink-0); color: var(--ink-fg); display: flex; flex-direction: column; }
a { color: var(--ink-fg); text-decoration-color: var(--ink-4); text-underline-offset: 3px; }
a:hover { color: var(--signal-hover); text-decoration-color: var(--signal-hover); }
a:focus-visible, button:focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; border-radius: var(--mark-radius); }
.skip-link { position: absolute; left: -9999px; top: 8px; background: var(--signal); color: var(--ink-0); padding: 8px 14px; font-weight: 600; text-decoration: none; border-radius: var(--control-radius); z-index: 100; }
.skip-link:focus { left: 16px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); clip-path: inset(50%); white-space: nowrap; border: 0; }
.masthead { position: sticky; top: 0; z-index: 20; height: var(--mast-height); background: var(--ink-1); border-bottom: 1px solid var(--ink-3); }
.masthead-inner { max-width: 1180px; height: 100%; margin: 0 auto; padding: 0 24px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.brand-home { display: inline-flex; align-items: center; gap: 10px; text-decoration: none; color: var(--ink-fg); font: 600 16px/1 var(--face-body); letter-spacing: -0.025em; }
.brand-home:hover { color: var(--ink-fg); }
.brand-home img { width: 20px; height: 20px; display: block; flex-shrink: 0; }
.top-nav { display: flex; align-items: center; gap: 16px; overflow-x: auto; }
.top-nav a { font: 500 13px/1.4 var(--face-body); color: var(--ink-fg-2); text-decoration: none; white-space: nowrap; padding: 6px 2px; border-bottom: 2px solid transparent; }
.top-nav a:hover { color: var(--ink-fg); }
.top-nav a[aria-current="page"] { color: var(--ink-fg); border-bottom-color: var(--signal); }
.hero { border-bottom: 1px solid var(--ink-3); background: var(--ink-1); padding: 56px 24px; }
.hero-inner { max-width: 1180px; margin: 0 auto; display: grid; gap: 20px; }
.hero-wordmark { width: 224px; height: 51px; display: block; }
.eyebrow { font: 500 11px/1.5 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); margin: 0; }
.hero h1 { font: 700 clamp(32px, 5vw, 56px)/1.04 var(--face-display); letter-spacing: -0.035em; margin: 0; max-width: 18ch; text-wrap: balance; }
.hero-lead { font: 400 17px/1.55 var(--face-body); color: var(--ink-fg-2); margin: 0; max-width: 66ch; }
.hero-actions { display: flex; flex-wrap: wrap; gap: 12px; padding-top: 8px; }
.btn-primary { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 8px 16px; border-radius: var(--control-radius); background: var(--signal); color: var(--ink-0); font: 600 13px/1.4 var(--face-body); text-decoration: none; border: 1px solid transparent; }
.btn-primary:hover { background: var(--signal-hover); color: var(--ink-0); }
.btn-secondary { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 8px 16px; border-radius: var(--control-radius); background: transparent; color: var(--ink-fg); font: 500 13px/1.4 var(--face-body); text-decoration: none; border: 1px solid var(--ink-4); }
.btn-secondary:hover { background: var(--ink-2); color: var(--ink-fg); border-color: var(--ink-fg-3); }
.portal-main { flex: 1; max-width: 1180px; width: 100%; margin: 0 auto; padding: 40px 24px 64px; }
.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin: 0 0 20px; padding-bottom: 12px; border-bottom: 1px solid var(--ink-3); }
.section-head h2 { font: 700 24px/1.15 var(--face-display); letter-spacing: -0.025em; margin: 0; }
.card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; margin-bottom: 48px; }
.card { display: flex; flex-direction: column; gap: 8px; padding: 20px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); text-decoration: none; transition: border-color var(--hover) var(--ease), background-color var(--hover) var(--ease); }
.card:hover { background: var(--ink-2); border-color: var(--ink-4); color: var(--ink-fg); }
.card-tag { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); }
.card-title { font: 600 16px/1.3 var(--face-body); color: var(--ink-fg); margin: 0; }
.card-desc { font: 400 14px/1.5 var(--face-body); color: var(--ink-fg-2); margin: 0; }
.status-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font: 500 12px/1.4 var(--face-data); border: 1px solid var(--ink-3); background: var(--ink-1); color: var(--ink-fg-2); }
.pill-go { color: var(--status-go); border-color: var(--ink-3); }
.pill-warn { color: var(--status-warn); border-color: var(--ink-3); }
.doc-shell { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 36px; align-items: start; }
.doc-sidebar { position: sticky; top: 72px; max-height: calc(100vh - 96px); overflow-y: auto; padding: 16px; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); }
.doc-sidebar h2 { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); margin: 16px 0 8px; }
.doc-sidebar h2:first-child { margin-top: 0; }
.doc-sidebar ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.doc-sidebar a { display: block; padding: 6px 10px; border-left: 2px solid transparent; border-radius: 0 var(--mark-radius) var(--mark-radius) 0; font: 500 13px/1.4 var(--face-body); color: var(--ink-fg-2); text-decoration: none; }
.doc-sidebar a:hover { background: var(--ink-2); color: var(--ink-fg); }
.doc-sidebar a[aria-current="page"] { background: var(--ink-2); border-left-color: var(--signal); color: var(--ink-fg); }
.doc-article { min-width: 0; background: var(--ink-1); border: 1px solid var(--ink-3); border-radius: var(--panel-radius); padding: 32px; }
.doc-article h1 { font: 700 32px/1.1 var(--face-display); letter-spacing: -0.03em; margin: 0 0 16px; }
.doc-article h2 { font: 700 22px/1.2 var(--face-display); letter-spacing: -0.02em; margin: 32px 0 12px; padding-top: 16px; border-top: 1px solid var(--ink-3); }
.doc-article h3 { font: 600 16px/1.35 var(--face-body); margin: 24px 0 8px; color: var(--ink-fg); }
.doc-article p, .doc-article li { color: var(--ink-fg-2); font-size: 15px; line-height: 1.65; }
.doc-article strong { color: var(--ink-fg); font-weight: 600; }
.doc-article img { max-width: 100%; height: auto; }
.doc-article img[src*="assets/docs/"] { border-radius: var(--control-radius); border: 1px solid var(--ink-3); }
.doc-article code { font: 500 13px/1.45 var(--face-data); font-variant-numeric: tabular-nums; font-variant-ligatures: none; background: var(--ink-2); color: var(--ink-fg); padding: 2px 6px; border-radius: var(--mark-radius); overflow-wrap: anywhere; }
.doc-article pre { background: var(--ink-0); border: 1px solid var(--ink-3); border-radius: var(--control-radius); padding: 16px; overflow-x: auto; }
.doc-article pre code { background: transparent; padding: 0; display: block; font-size: 13px; line-height: 1.5; }
.doc-article .table-wrap { width: 100%; overflow-x: auto; margin: 20px 0; -webkit-overflow-scrolling: touch; }
.doc-article table { width: 100%; border-collapse: collapse; margin: 0; font-size: 14px; display: table; }
.doc-article th, .doc-article td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--ink-3); vertical-align: top; min-width: 120px; }
.doc-article th { font: 500 11px/1.4 var(--face-data); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-fg-3); background: var(--ink-2); }
.doc-article td { color: var(--ink-fg-2); }
.doc-article blockquote { margin: 16px 0; padding: 12px 16px; border-left: 2px solid var(--signal); background: var(--ink-2); color: var(--ink-fg-2); border-radius: 0 var(--mark-radius) var(--mark-radius) 0; }
.portal-footer { border-top: 1px solid var(--ink-3); background: var(--ink-1); padding: 20px 24px; font-size: 13px; color: var(--ink-fg-3); }
.portal-footer-inner { max-width: 1180px; margin: 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; }
@media (max-width: 860px) {
  .doc-shell { grid-template-columns: 1fr; }
  .doc-sidebar { position: static; }
  .doc-article { padding: 20px; }
}
@media (forced-colors: active) {
  .btn-primary, .btn-secondary, .card, .doc-sidebar, .doc-article { border: 1px solid CanvasText; }
  .top-nav a[aria-current="page"], .doc-sidebar a[aria-current="page"] { border-color: Highlight; }
}
`;

  writeFileSync(
    join(outAssetsDir, 'portal.css'),
    `${rewrittenTokens}\n${portalStyles.trim()}\n`,
    'utf8'
  );
}

function renderMasthead(prefix, activeOutput) {
  const navItems = [
    { href: `${prefix}index.html`, label: 'Portal', output: 'index.html' },
    { href: `${prefix}overview.html`, label: 'Overview', output: 'overview.html' },
    { href: `${prefix}docs/setup.html`, label: 'Setup', output: 'docs/setup.html' },
    {
      href: `${prefix}docs/access-gateways.html`,
      label: 'Access',
      output: 'docs/access-gateways.html',
    },
    { href: `${prefix}docs/cli.html`, label: 'CLI', output: 'docs/cli.html' },
    { href: `${prefix}docs/kubernetes.html`, label: 'Kubernetes', output: 'docs/kubernetes.html' },
    {
      href: `${prefix}docs/github-action.html`,
      label: 'GitHub Action',
      output: 'docs/github-action.html',
    },
    { href: `${prefix}brand.html`, label: 'Brand guide', output: 'brand.html' },
    { href: `${prefix}design.html`, label: 'Design guide', output: 'design.html' },
  ];
  const links = navItems
    .map(
      (item) =>
        `<a href="${escapeHtml(item.href)}"${item.output === activeOutput ? ' aria-current="page"' : ''}>${escapeHtml(item.label)}</a>`
    )
    .join('');

  return `<header class="masthead"><div class="masthead-inner"><a class="brand-home" href="${escapeHtml(prefix)}index.html" aria-label="Panoptes"><img src="${escapeHtml(prefix)}assets/panoptes-mark.svg" alt="" aria-hidden="true" width="20" height="20"><span>Panoptes</span></a><nav class="top-nav" aria-label="Primary">${links}</nav></div></header>`;
}

function renderFooter(prefix) {
  return `<footer class="portal-footer"><div class="portal-footer-inner"><span>Panoptes -- MIT-licensed, self-hosted, strictly defensive security operations platform.</span><span><a href="${escapeHtml(prefix)}panoptes.tokens.json">Design tokens JSON</a> | <a href="${REPO_URL}">eventools-io/panoptes</a></span></div></footer>`;
}

function wrapHtmlPage({ title, description, prefix, activeOutput, bodyHtml }) {
  const csp =
    "default-src 'self'; img-src 'self' data: https://img.shields.io https://api.scorecard.dev https://github.com; style-src 'self'; font-src 'self' data:; script-src 'none'; base-uri 'self'; form-action 'none';";
  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width,initial-scale=1">',
    '  <meta name="referrer" content="no-referrer">',
    `  <meta http-equiv="Content-Security-Policy" content="${csp}">`,
    `  <meta name="description" content="${escapeHtml(description)}">`,
    `  <title>${escapeHtml(title)} | Panoptes</title>`,
    `  <link rel="icon" type="image/svg+xml" href="${escapeHtml(prefix)}assets/panoptes-mark.svg">`,
    `  <link rel="stylesheet" href="${escapeHtml(prefix)}assets/portal.css">`,
    '</head>',
    '<body>',
    '  <a class="skip-link" href="#main-content">Skip to main content</a>',
    `  ${renderMasthead(prefix, activeOutput)}`,
    bodyHtml,
    `  ${renderFooter(prefix)}`,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

function renderIndexPage() {
  const guideSections = GUIDE_GROUPS.map((group) => {
    const cards = PORTAL_GUIDES.filter((guide) => guide.group === group.id)
      .map(
        (guide) =>
          `<a class="card" href="${escapeHtml(guide.output)}"><span class="card-tag">${escapeHtml(guide.section)}</span><h3 class="card-title">${escapeHtml(guide.title)}</h3><p class="card-desc">${escapeHtml(guide.summary)}</p></a>`
      )
      .join('\n      ');
    return `<div class="section-head">
      <h2>${escapeHtml(group.id)}</h2>
      <span class="eyebrow">${escapeHtml(group.eyebrow)}</span>
    </div>
    <div class="card-grid">
      ${cards}
    </div>`;
  }).join('\n    ');

  const brandCards = [
    {
      href: 'brand.html',
      tag: 'Offline handbook',
      title: 'Panoptes Brand Guide',
      desc: 'Positioning, sentinel mark geometry, typography, verified WCAG 2.2 AA contrast, and calm evidence-first voice.',
    },
    {
      href: 'design.html',
      tag: 'Offline handbook',
      title: 'Panoptes Design Guide',
      desc: 'Dark-first console layout, interactive specimens, severity bars, status pills, and accessibility rules.',
    },
    {
      href: 'panoptes.tokens.json',
      tag: 'W3C Design Tokens',
      title: 'Design tokens JSON',
      desc: 'Machine-readable color, spacing, motion, and typography tokens exported from apps/site/src/brand.css.',
    },
  ]
    .map(
      (item) =>
        `<a class="card" href="${escapeHtml(item.href)}"><span class="card-tag">${escapeHtml(item.tag)}</span><h3 class="card-title">${escapeHtml(item.title)}</h3><p class="card-desc">${escapeHtml(item.desc)}</p></a>`
    )
    .join('\n      ');

  const bodyHtml = `  <section class="hero">
    <div class="hero-inner">
      <img class="hero-wordmark" src="./assets/panoptes-wordmark.svg" alt="Panoptes" width="224" height="51">
      <p class="eyebrow">All-seeing security operations, self-hosted on your terms.</p>
      <h1>Every scanner reports. Few tell you what connects.</h1>
      <p class="hero-lead">Panoptes runs deterministic multi-engine code, secret, SBOM, IaC, cloud posture, and post-quantum cryptography checks on your own infrastructure, links findings to services and attack paths, and keeps every decision in human hands.</p>
      <div class="hero-actions">
        <a class="btn-primary" href="docs/setup.html">Start self-hosting</a>
        <a class="btn-secondary" href="docs/kubernetes.html">Deploy with Helm</a>
        <a class="btn-secondary" href="docs/github-action.html">Add GitHub Action</a>
        <a class="btn-secondary" href="${REPO_URL}">View repository</a>
      </div>
      <div class="status-row">
        <span class="pill pill-go">MIT License</span>
        <span class="pill">PostgreSQL 17</span>
        <span class="pill">SARIF 2.1.0 PR Gate</span>
        <span class="pill">Hardened Helm Chart</span>
        <span class="pill pill-warn">Deterministic-first, AI off by default</span>
      </div>
    </div>
  </section>
  <main id="main-content" class="portal-main">
    ${guideSections}
    <div class="section-head">
      <h2>Brand, design, and tokens</h2>
      <span class="eyebrow">Embedded offline editions</span>
    </div>
    <div class="card-grid">
      ${brandCards}
    </div>
  </main>`;

  return wrapHtmlPage({
    title: 'Documentation portal',
    description:
      'Open-source, self-hosted security operations platform documentation, Kubernetes Helm chart, GitHub Action SARIF gate, and brand handbooks.',
    prefix: './',
    activeOutput: 'index.html',
    bodyHtml,
  });
}

function wrapTables(html) {
  return html
    .replace(/<table\b/gi, '<div class="table-wrap"><table')
    .replace(/<\/table>/gi, '</table></div>');
}

function ensureHeadingOne(html, guide) {
  if (/<h1\b/i.test(html)) return html;
  const headingText = guide.source === 'README.md' ? 'Panoptes' : guide.title;
  return `<h1 class="sr-only">${escapeHtml(headingText)}</h1>\n${html}`;
}

function renderGuidePage(guide, markdown, linkMap) {
  const prefix = relPrefix(guide.output);
  const rawHtml = marked.parse(markdown, { async: false });
  const sanitized = sanitizeHtml(rawHtml);
  const withIds = addHeadingIds(sanitized);
  const linked = rewritePortalUrls(withIds, guide.source, guide.output, linkMap);
  const articleHtml = ensureHeadingOne(wrapTables(linked), guide);

  const sidebarGroups = GUIDE_GROUPS.map((group) => {
    const links = PORTAL_GUIDES.filter((item) => item.group === group.id)
      .map((item) => {
        const href = `${prefix}${item.output}`;
        const current = item.output === guide.output ? ' aria-current="page"' : '';
        return `<li><a href="${escapeHtml(href)}"${current}>${escapeHtml(item.title)}</a></li>`;
      })
      .join('\n          ');
    return `<h2>${escapeHtml(group.id)}</h2>
        <ul>
          ${links}
        </ul>`;
  }).join('\n        ');

  const bodyHtml = `  <main id="main-content" class="portal-main">
    <div class="doc-shell">
      <aside class="doc-sidebar" aria-label="Documentation guides">
        ${sidebarGroups}
        <h2>Brand and tokens</h2>
        <ul>
          <li><a href="${escapeHtml(prefix)}brand.html">Brand guide</a></li>
          <li><a href="${escapeHtml(prefix)}design.html">Design guide</a></li>
          <li><a href="${escapeHtml(prefix)}panoptes.tokens.json">Design tokens JSON</a></li>
        </ul>
      </aside>
      <article class="doc-article">
        ${articleHtml}
      </article>
    </div>
  </main>`;

  return wrapHtmlPage({
    title: guide.title,
    description: guide.summary,
    prefix,
    activeOutput: guide.output,
    bodyHtml,
  });
}

/**
 * Build the complete static GitHub Pages documentation portal into `outDir`.
 */
export function buildPagesSite(options = {}) {
  const rootDir = resolve(options.rootDir ?? join(import.meta.dirname, '..'));
  const distDir = resolve(options.distDir ?? join(rootDir, 'dist'));
  const outDir = resolve(options.outDir ?? join(distDir, 'pages'));

  const requiredBrandOutputs = ['brand.html', 'design.html', 'panoptes.tokens.json'];
  const missingBrand = requiredBrandOutputs.filter((file) => !existsSync(join(distDir, file)));
  if (missingBrand.length > 0) {
    if (options.autoBuildBrand === false) {
      throw new Error(
        `Missing brand build outputs in ${distDir}: ${missingBrand.join(', ')}. Run pnpm run brand first.`
      );
    }
    execFileSync(process.execPath, [join(rootDir, 'scripts/brand.mjs')], {
      cwd: rootDir,
      stdio: 'inherit',
      timeout: 60_000,
    });
  }

  rmSync(outDir, { recursive: true, force: true });
  const outAssetsDir = join(outDir, 'assets');
  mkdirSync(outAssetsDir, { recursive: true });

  // Copy sentinel brand SVGs and guide images.
  copyFileSync(join(rootDir, 'brand/panoptes-mark.svg'), join(outAssetsDir, 'panoptes-mark.svg'));
  copyFileSync(
    join(rootDir, 'brand/panoptes-wordmark.svg'),
    join(outAssetsDir, 'panoptes-wordmark.svg')
  );
  copyFileSync(
    join(rootDir, 'brand/panoptes-wordmark-light.svg'),
    join(outAssetsDir, 'panoptes-wordmark-light.svg')
  );
  const outDocImagesDir = join(outAssetsDir, 'docs');
  mkdirSync(outDocImagesDir, { recursive: true });
  for (const relImg of EXTRA_PNG_ASSETS) {
    const srcImg = join(rootDir, relImg);
    if (existsSync(srcImg)) {
      copyFileSync(srcImg, join(outDocImagesDir, basename(relImg)));
    }
  }

  // Build self-hosted CSS + WOFF2 fonts directly from apps/site/src/brand.css.
  buildPortalCss(rootDir, outAssetsDir);

  // Copy embedded offline Brand Guide, Design Guide, and Design Tokens JSON.
  for (const file of requiredBrandOutputs) {
    copyFileSync(join(distDir, file), join(outDir, file));
  }

  const linkMap = buildLinkMap();
  const writtenPages = ['index.html', ...requiredBrandOutputs];

  // Write landing page.
  writeFileSync(join(outDir, 'index.html'), renderIndexPage(), 'utf8');

  // Render every configured Markdown guide.
  for (const guide of PORTAL_GUIDES) {
    const srcPath = join(rootDir, guide.source);
    if (!existsSync(srcPath)) {
      throw new Error(`Missing guide source file: ${guide.source}`);
    }
    const md = readFileSync(srcPath, 'utf8');
    const html = renderGuidePage(guide, md, linkMap);
    const dest = join(outDir, guide.output);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, html, 'utf8');
    writtenPages.push(guide.output);
  }

  // Ensure GitHub Pages serves static HTML/JSON without Jekyll filtering.
  writeFileSync(join(outDir, '.nojekyll'), '', 'utf8');

  return {
    outDir,
    pages: writtenPages,
  };
}

if (isCommand(import.meta)) {
  const result = buildPagesSite();
  console.log(
    `Built Panoptes documentation portal in ${result.outDir} (${result.pages.length} pages/artifacts).`
  );
}
