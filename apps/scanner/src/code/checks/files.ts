// The platform's checks of container, deploy and auth configuration files. Everything read is
// repository content; a value assigned to a secret-named variable is never kept.
// - Dockerfile and Containerfile (inventory/parse.ts isContainerFileName), instructions joined over
//   line continuations:
//   - docker-root-user: the final stage sets no USER, or its last USER is root or 0 (a base image
//     tagged `nonroot`, such as distroless, already runs as another user);
//   - docker-base-unpinned: a FROM image with no tag or the `latest` tag and no digest (a stage
//     name, `scratch` and an image named by a build argument are left alone);
//   - docker-build-secret: an ARG or ENV whose name says secret, token, password or key, so its
//     value is in the build history or the image;
//   - docker-download-piped: a RUN that pipes a download into a shell.
// - compose files (compose.yaml, docker-compose.yml and their variants): docker-compose-*:
//   privileged: true, network_mode: host, and the Docker socket mounted into a container.
// - netlify.toml (docs.netlify.com, file-based configuration, read 2026-12-11: [[headers]] with
//   `for` and [headers.values]; [[redirects]] with from, to and :placeholders):
//   - netlify-security-headers: the headers set on every page do not include
//     Content-Security-Policy, Strict-Transport-Security and X-Content-Type-Options, and frame
//     protection (X-Frame-Options or a CSP frame-ancestors). A header counts as set when
//     netlify.toml's "/*" headers, a _headers file in the site ("/*" blocks), or an edge function
//     that runs on every page (its own `config.path` or a netlify.toml [[edge_functions]] entry
//     for "/*") sets it (owner decision D3); the finding names what was read and what could not be.
//   - netlify-redirect-variable-host: a redirect whose target host is a placeholder, a splat or a
//     variable, so the request chooses where it is sent.
// - supabase/config.toml (supabase/cli config schema and init template, read 2026-12-11):
//   supabase-auth-weak: [auth] minimum_password_length below 8 (default 6, "recommended 8 or
//   more"), and in [auth.email] enable_confirmations false while email sign-up is on (default
//   false), secure_password_change false (default false), double_confirm_changes false (default
//   true). A value given as env(...) is not judged; a config without [auth] is not judged.

import { LineCounter, type Node, isMap, isScalar, isSeq, parseDocument } from 'yaml';
import { parse as parseToml } from 'smol-toml';
import { codeAnchor } from '@panoptes/core';
import { cutText } from '../../close.js';
import { isContainerFileName } from '../../inventory/parse.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../classification.js';
import type { CheckFinding } from './platform.js';
import { type LicenceJudge, builtInLicenceJudge } from '../../supply/licence.js';

export const FILE_CHECK_IDS = [
  'docker-root-user',
  'docker-base-unpinned',
  'docker-build-secret',
  'docker-download-piped',
  'compose-privileged',
  'compose-host-network',
  'compose-docker-socket',
  'netlify-security-headers',
  'netlify-redirect-variable-host',
  'supabase-auth-weak',
  'licence-copyleft',
  'licence-unknown',
] as const;
export type FileCheckId = (typeof FILE_CHECK_IDS)[number];

export interface FileCheckInput {
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
  /** The repository's license policy; the built-in one when none is given. */
  licences?: LicenceJudge;
}

const PIPED_TO_SHELL = /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b/;
const SECRET_NAME =
  /(SECRET|TOKEN|PASSW(OR)?D|PASSPHRASE|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)/i;
const COMPOSE_FILE = /(?:^|\/)(?:docker-)?compose(?:\.[A-Za-z0-9_-]+)*\.ya?ml$/;
const DOCKER_SOCKET = '/var/run/docker.sock';

/** Counts equal keys, so two identical hits in one file get different anchors: 0, 1, 2. */
function occurrences(): (key: string) => number {
  const counts = new Map<string, number>();
  return (key) => {
    const seen = counts.get(key) ?? 0;
    counts.set(key, seen + 1);
    return seen;
  };
}

function baseName(file: string): string {
  return file.slice(file.lastIndexOf('/') + 1);
}

function directoryOf(file: string): string {
  const slash = file.lastIndexOf('/');
  return slash < 0 ? '' : file.slice(0, slash);
}

/** A Dockerfile's instructions: the keyword, its arguments and the line it starts on. */
function instructions(text: string): { keyword: string; args: string; line: number }[] {
  const out: { keyword: string; args: string; line: number }[] = [];
  const lines = text.split('\n');
  let index = 0;
  while (index < lines.length) {
    const start = index;
    let joined = '';
    for (;;) {
      const raw = (lines[index] ?? '').replace(/\r$/, '');
      index += 1;
      if (raw.trimStart().startsWith('#') && joined !== '') continue;
      const continued = /\\\s*$/.test(raw);
      joined += `${continued ? raw.replace(/\\\s*$/, '') : raw} `;
      if (!continued || index >= lines.length) break;
    }
    const trimmed = joined.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const match = /^([A-Za-z]+)\s*(.*)$/.exec(trimmed);
    if (match === null) continue;
    out.push({ keyword: (match[1] ?? '').toUpperCase(), args: match[2] ?? '', line: start + 1 });
  }
  return out;
}

/** The names an ARG or ENV instruction sets (never their values). */
function setNames(keyword: string, args: string): string[] {
  const trimmed = args.trim();
  if (trimmed === '') return [];
  // Legacy `ENV <key> <value>` (no `=` in the first token before whitespace): only the first token
  // is a variable name, even if the value later contains `=` (e.g. a query string).
  if (keyword === 'ENV') {
    const legacy = /^([A-Za-z_][A-Za-z0-9_]*)(?:\s|$)/.exec(trimmed);
    if (legacy?.[1] !== undefined) return [legacy[1]];
  }
  const names: string[] = [];
  let i = 0;
  const n = trimmed.length;
  while (i < n) {
    while (i < n && /\s/.test(trimmed[i] ?? '')) i += 1;
    if (i >= n) break;
    const start = i;
    while (i < n && trimmed[i] !== '=' && !/\s/.test(trimmed[i] ?? '')) i += 1;
    const key = trimmed.slice(start, i);
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) names.push(key);
    if (i < n && trimmed[i] === '=') {
      i += 1;
      // Skip value respecting single/double quotes and backslash escapes.
      let quote: string | null = null;
      while (i < n) {
        const ch = trimmed[i] ?? '';
        if (quote !== null) {
          if (ch === '\\' && quote === '"') {
            i += 2;
            continue;
          }
          if (ch === quote) quote = null;
          i += 1;
          continue;
        }
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === '"' || ch === "'") {
          quote = ch;
          i += 1;
          continue;
        }
        if (/\s/.test(ch)) break;
        i += 1;
      }
    }
  }
  return names;
}

function checkDockerfile(file: string, text: string): CheckFinding[] {
  const found: CheckFinding[] = [];
  const occurrence = occurrences();
  const stages = new Set<string>();
  let finalFrom: { image: string; line: number } | undefined;
  let lastUser: string | undefined;
  for (const { keyword, args, line } of instructions(text)) {
    if (keyword === 'FROM') {
      const tokens = args.split(/\s+/).filter((token) => !token.startsWith('--'));
      const image = tokens[0] ?? '';
      const alias = tokens[1]?.toLowerCase() === 'as' ? tokens[2] : undefined;
      finalFrom = { image, line };
      lastUser = undefined;
      const lower = image.toLowerCase();
      if (image !== '' && !image.includes('$') && lower !== 'scratch' && !stages.has(lower)) {
        const lastSlash = image.lastIndexOf('/');
        const colon = image.lastIndexOf(':');
        const tag = colon > lastSlash ? image.slice(colon + 1) : '';
        if (!image.includes('@sha256:') && (tag === '' || tag === 'latest')) {
          const safeImage = cutText(image, 200);
          found.push({
            check: 'docker-base-unpinned',
            title: `The base image ${safeImage} in ${file} has no version and no digest`,
            path: file,
            line,
            anchor: `docker:${file}:from:${safeImage}`,
            evidence: { image: safeImage, tag: tag === '' ? 'none' : cutText(tag, 50) },
          });
        }
      }
      if (alias !== undefined) stages.add(alias.toLowerCase());
    } else if (keyword === 'USER') {
      lastUser = args.trim().split(/\s+/)[0] ?? '';
    } else if (keyword === 'ARG' || keyword === 'ENV') {
      const names = setNames(keyword, args).filter((name) => SECRET_NAME.test(name));
      if (names.length > 0) {
        found.push({
          check: 'docker-build-secret',
          title: `${keyword} ${cutText(names.join(', '), 200)} in ${file} is a secret in the build`,
          path: file,
          line,
          anchor: `docker:${file}:${keyword.toLowerCase()}:${cutText(names.join(','), 200)}`,
          evidence: { instruction: keyword, names: cutText(names.join(', '), 300) },
        });
      }
    } else if (keyword === 'RUN' && PIPED_TO_SHELL.test(args)) {
      // The command is hashed (codeAnchor), since it can hold a token.
      const command = args.replace(/\s+/g, ' ').trim();
      found.push({
        check: 'docker-download-piped',
        title: `A RUN in ${file} pipes a download into a shell`,
        path: file,
        line,
        anchor: codeAnchor(`docker:${file}:piped`, command, occurrence(command)),
        evidence: { instruction: 'RUN' },
      });
    }
  }
  if (finalFrom !== undefined && !/nonroot/i.test(finalFrom.image)) {
    const root = lastUser === undefined || /^(root|0)(:(root|0))?$/.test(lastUser);
    if (root) {
      found.push({
        check: 'docker-root-user',
        title: `The final stage of ${file} runs as root`,
        path: file,
        line: finalFrom.line,
        anchor: `docker:${file}:root`,
        evidence: { user: lastUser === undefined ? 'not set' : cutText(lastUser, 50) },
      });
    }
  }
  return found;
}

function lineOf(node: Node | null | undefined, counter: LineCounter): number {
  const start = node?.range?.[0];
  return start === undefined ? 1 : counter.linePos(start).line;
}

/** The path in the container that a volume entry (short or long form) mounts onto. */
function mountTarget(item: unknown): string {
  if (isMap(item)) {
    const target = item.get('target');
    return typeof target === 'string' ? cutText(target, 200) : '';
  }
  if (!isScalar(item)) return '';
  // source:target[:mode], where the source may be a variable with a default (`${NAME:-/path}`).
  const parts = cutText(String(item.value), 1_000).match(/(?:\$\{[^}]*\}|[^:])+/g) ?? [];
  return cutText(parts[1] ?? parts[0] ?? '', 200);
}

function checkCompose(file: string, text: string): CheckFinding[] {
  const counter = new LineCounter();
  const document = parseDocument(text, { lineCounter: counter, uniqueKeys: false });
  if (document.errors.length > 0) return [];
  const services = document.get('services', true);
  if (!isMap(services)) return [];
  const found: CheckFinding[] = [];
  const occurrence = occurrences();
  for (const pair of services.items) {
    const name = isScalar(pair.key) ? cutText(String(pair.key.value), 100) : '';
    const service = pair.value;
    if (!isMap(service)) continue;
    const privileged = service.get('privileged', true);
    if (isScalar(privileged) && privileged.value === true) {
      found.push({
        check: 'compose-privileged',
        title: `The ${name} service in ${file} runs privileged`,
        path: file,
        line: lineOf(privileged, counter),
        anchor: `compose:${file}:${name}:privileged`,
        evidence: { service: name },
      });
    }
    const network = service.get('network_mode', true);
    if (isScalar(network) && network.value === 'host') {
      found.push({
        check: 'compose-host-network',
        title: `The ${name} service in ${file} uses the host's network`,
        path: file,
        line: lineOf(network, counter),
        anchor: `compose:${file}:${name}:network`,
        evidence: { service: name },
      });
    }
    const volumes = service.get('volumes', true);
    if (!isSeq(volumes)) continue;
    for (const item of volumes.items) {
      let source: Node | undefined;
      if (isScalar(item) && typeof item.value === 'string' && item.value.includes(DOCKER_SOCKET)) {
        source = item;
      } else if (isMap(item)) {
        const value = item.get('source', true);
        if (
          isScalar(value) &&
          typeof value.value === 'string' &&
          value.value.includes(DOCKER_SOCKET)
        ) {
          source = value;
        }
      }
      if (source === undefined) continue;
      const mount = `compose:${file}:${name}:socket:${mountTarget(item)}`;
      found.push({
        check: 'compose-docker-socket',
        title: `The ${name} service in ${file} mounts the Docker socket`,
        path: file,
        line: lineOf(source, counter),
        anchor: `${mount}#${String(occurrence(mount))}`,
        evidence: { service: name },
      });
    }
  }
  return found;
}

/** The 1-based line of the n-th (0-based) line of `text` matching `pattern`, or undefined. */
function nthLine(text: string, pattern: RegExp, n: number): number | undefined {
  let seen = 0;
  const lines = text.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    if (pattern.test(lines[index] ?? '')) {
      if (seen === n) return index + 1;
      seen += 1;
    }
  }
  return undefined;
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  return Object.fromEntries(Object.entries(value));
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** A path that covers every page: `/*` or `/**`. */
const EVERY_PAGE = new Set(['/*', '/**']);

/** The headers a _headers file sets for every page (blocks for `/*` or `/**`), by lower-case name. */
function headersFileValues(text: string): Map<string, string> {
  const names = new Map<string, string>();
  let every = false;
  for (const line of text.split('\n')) {
    if (line.trim() === '' || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      every = EVERY_PAGE.has(line.trim());
      continue;
    }
    if (!every) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    names.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
  }
  return names;
}

/** The headers an edge function's source sets (headers.set or append with a literal name). */
function edgeFunctionHeaders(text: string): Set<string> {
  const names = new Set<string>();
  for (const match of text.matchAll(/\.(?:set|append)\(\s*['"`]([A-Za-z0-9-]+)['"`]/g)) {
    names.add((match[1] ?? '').toLowerCase());
  }
  return names;
}

/** Whether an edge function's own config runs it on every page (`path: '/*'`). */
function runsOnEveryPage(text: string): boolean {
  const config = /export\s+const\s+config\s*=\s*\{([\s\S]*?)\}\s*;?/.exec(text)?.[1] ?? '';
  const path = /\bpath\s*:\s*(?:\[\s*)?['"`]([^'"`]+)['"`]/.exec(config)?.[1];
  return path !== undefined && EVERY_PAGE.has(path);
}

async function checkNetlify(
  file: string,
  text: string,
  paths: readonly string[],
  read: (file: string) => Promise<string | undefined>
): Promise<CheckFinding[]> {
  let config: Record<string, unknown>;
  try {
    config = record(parseToml(text)) ?? {};
  } catch {
    return [];
  }
  const found: CheckFinding[] = [];
  const dir = directoryOf(file);
  const prefix = dir === '' ? '' : `${dir}/`;
  // Every source that can set a header on every HTML page: netlify.toml's "/*" headers, a
  // _headers file in the site, and an edge function that runs on every page.
  const names = new Map<string, string>();
  const readFrom: string[] = [file];
  const notRead: string[] = [];
  for (const block of list(config.headers)) {
    const entry = record(block);
    if (typeof entry?.for !== 'string' || !EVERY_PAGE.has(entry.for)) continue;
    for (const [header, value] of Object.entries(record(entry.values) ?? {})) {
      names.set(header.toLowerCase(), typeof value === 'string' ? value : '');
    }
  }
  for (const other of paths) {
    if (isTestOrFixturePath(other) || isStaticAnalysisRulePath(other)) continue;
    if (baseName(other) !== '_headers' || !other.startsWith(prefix)) continue;
    const headers = await read(other);
    if (headers === undefined) {
      notRead.push(other);
      continue;
    }
    readFrom.push(other);
    for (const [header, value] of headersFileValues(headers)) names.set(header, value);
  }
  const build = record(config.build);
  const edgeDir = `${prefix}${
    typeof build?.edge_functions === 'string'
      ? build.edge_functions.replace(/^\.\//, '').replace(/\/$/, '')
      : 'netlify/edge-functions'
  }`;
  // Functions netlify.toml runs on every page, by name.
  const declared = new Set<string>();
  for (const block of list(config.edge_functions)) {
    const entry = record(block);
    if (typeof entry?.path !== 'string' || !EVERY_PAGE.has(entry.path)) continue;
    if (typeof entry.function === 'string') declared.add(entry.function);
  }
  for (const other of paths) {
    if (isTestOrFixturePath(other) || isStaticAnalysisRulePath(other)) continue;
    if (!other.startsWith(`${edgeDir}/`) || !/\.(?:[cm]?[jt]s|[jt]sx)$/.test(other)) continue;
    const source = await read(other);
    if (source === undefined) {
      notRead.push(other);
      continue;
    }
    if (!declared.has(baseName(other).replace(/\.[^.]+$/, '')) && !runsOnEveryPage(source)) {
      continue;
    }
    const set = edgeFunctionHeaders(source);
    if (set.size === 0) continue;
    readFrom.push(other);
    for (const header of set) {
      // The value is built in code; frame-ancestors counts when the source names it.
      const framing = header === 'content-security-policy' && /frame-ancestors/i.test(source);
      names.set(header, framing ? 'frame-ancestors' : (names.get(header) ?? ''));
    }
  }
  const missing = [
    'content-security-policy',
    'strict-transport-security',
    'x-content-type-options',
  ].filter((header) => !names.has(header));
  const framed =
    names.has('x-frame-options') ||
    /frame-ancestors/i.test(names.get('content-security-policy') ?? '');
  if (!framed) missing.push('x-frame-options or frame-ancestors');
  if (missing.length > 0) {
    found.push({
      check: 'netlify-security-headers',
      title: `The site of ${file} does not set ${missing.length === 1 ? 'a security header' : 'security headers'} on every page`,
      path: file,
      line: nthLine(text, /^\s*\[\[headers\]\]/, 0) ?? 1,
      anchor: `netlify:${file}:headers`,
      evidence: {
        missing: missing.join(', '),
        read: readFrom.join(', '),
        not_read: notRead.length === 0 ? 'none' : notRead.join(', '),
      },
    });
  }
  list(config.redirects).forEach((block, index) => {
    const entry = record(block);
    const to = typeof entry?.to === 'string' ? entry.to : '';
    const host = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(to)?.[1];
    if (host === undefined || !/[:*$]/.test(host.replace(/:\d+$/, ''))) return;
    found.push({
      check: 'netlify-redirect-variable-host',
      title: `A redirect in ${file} sends visitors to a host the request chooses`,
      path: file,
      line:
        nthLine(text, /^\s*to\s*=/, index) ?? nthLine(text, /^\s*\[\[redirects\]\]/, index) ?? 1,
      anchor: `netlify:${file}:redirect:${cutText(to, 200)}`,
      evidence: {
        from: typeof entry?.from === 'string' ? cutText(entry.from, 200) : '',
        to: cutText(to, 200),
      },
    });
  });
  return found;
}

function checkSupabaseAuth(file: string, text: string): CheckFinding[] {
  let config: Record<string, unknown>;
  try {
    config = record(parseToml(text)) ?? {};
  } catch {
    return [];
  }
  const auth = record(config.auth);
  if (auth === undefined) return [];
  const email = record(auth.email) ?? {};
  const weak: { setting: string; key: string; value: string }[] = [];
  const judged = (value: unknown): boolean =>
    !(typeof value === 'string' && value.startsWith('env('));
  const length = auth.minimum_password_length ?? 6;
  if (judged(length) && typeof length === 'number' && length < 8) {
    weak.push({
      setting: 'auth.minimum_password_length',
      key: 'minimum_password_length',
      value: String(length),
    });
  }
  const double = email.double_confirm_changes ?? true;
  if (judged(double) && double === false) {
    weak.push({
      setting: 'auth.email.double_confirm_changes',
      key: 'double_confirm_changes',
      value: 'false',
    });
  }
  const signup = email.enable_signup ?? true;
  const confirmations = email.enable_confirmations ?? false;
  if (signup !== false && judged(confirmations) && confirmations === false) {
    weak.push({
      setting: 'auth.email.enable_confirmations',
      key: 'enable_confirmations',
      value: 'false',
    });
  }
  const secure = email.secure_password_change ?? false;
  if (judged(secure) && secure === false) {
    weak.push({
      setting: 'auth.email.secure_password_change',
      key: 'secure_password_change',
      value: 'false',
    });
  }
  if (weak.length === 0) return [];
  const lines = weak
    .map((item) => nthLine(text, new RegExp(`^\\s*${item.key}\\s*=`), 0))
    .filter((line): line is number => line !== undefined);
  return [
    {
      check: 'supabase-auth-weak',
      title: `Sign-in settings in ${file} are weaker than Supabase advises`,
      path: file,
      line: lines.length > 0 ? Math.min(...lines) : (nthLine(text, /^\s*\[auth\]/, 0) ?? 1),
      anchor: `supabase:${file}:auth`,
      evidence: {
        settings: weak.map((item) => `${item.setting} = ${item.value}`).join(', '),
      },
    },
  ];
}

/**
 * Licences of the packages a package-lock.json (lockfile 2 or 3) records as shipped (not dev or
 * devOptional) that the license policy does not allow. pnpm, Cargo and uv lockfiles record no
 * licence, so their packages are not judged here.
 */
function checkLicences(file: string, text: string, licences: LicenceJudge): CheckFinding[] {
  let lock: Record<string, unknown>;
  try {
    lock = record(JSON.parse(text)) ?? {};
  } catch {
    return [];
  }
  const packages = record(lock.packages);
  if (packages === undefined) return [];
  const found: CheckFinding[] = [];
  const seen = new Set<string>();
  // Pre-index JSON property keys to their first 1-based line in one O(L) pass.
  const keyLines = new Map<string, number>();
  const lockLines = text.split('\n');
  for (let i = 0; i < lockLines.length; i += 1) {
    const match = /^\s*"((?:[^"\\]|\\.)+)"\s*:/.exec(lockLines[i] ?? '');
    if (match?.[1] === undefined) continue;
    let decoded = match[1];
    if (decoded.includes('\\')) {
      try {
        decoded = JSON.parse(`"${decoded}"`) as string;
      } catch {
        // keep raw match
      }
    }
    if (!keyLines.has(decoded)) keyLines.set(decoded, i + 1);
  }
  for (const [key, raw] of Object.entries(packages)) {
    const entry = record(raw);
    if (key === '' || entry === undefined || entry.link === true) continue;
    if (entry.dev === true || entry.devOptional === true) continue;
    const name =
      typeof entry.name === 'string'
        ? entry.name
        : key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const version = typeof entry.version === 'string' ? entry.version : '';
    if (name === '' || version === '' || seen.has(name)) continue;
    const licence = typeof entry.license === 'string' ? entry.license : null;
    const problem = licences.judge({ name, version, ecosystem: 'npm', path: file }, licence);
    if (problem === null) continue;
    seen.add(name);
    const safeName = cutText(name, 200);
    const line = keyLines.get(key) ?? 1;
    found.push({
      check: problem.kind === 'unknown' ? 'licence-unknown' : 'licence-copyleft',
      severity: problem.severity,
      title: `${safeName} ${problem.ships}`,
      path: file,
      line,
      anchor: `licence:npm:${safeName}`,
      evidence: {
        package: safeName,
        version: cutText(version, 100),
        licence: licence === null ? 'none' : cutText(licence, 200),
        ...problem.evidence,
      },
    });
  }
  return found;
}

export async function checkFiles(input: FileCheckInput): Promise<CheckFinding[]> {
  const found: CheckFinding[] = [];
  for (const file of input.paths) {
    if (isTestOrFixturePath(file) || isStaticAnalysisRulePath(file)) continue;
    const base = baseName(file);
    const container = isContainerFileName(base);
    const compose = COMPOSE_FILE.test(file);
    const netlify = base === 'netlify.toml';
    const supabase = /(?:^|\/)supabase\/config\.toml$/.test(file);
    const npmLock = base === 'package-lock.json' && !file.includes('node_modules/');
    if (!container && !compose && !netlify && !supabase && !npmLock) continue;
    const text = await input.read(file);
    if (text === undefined) continue;
    if (isStaticAnalysisRuleContent(file, text)) continue;
    if (container) found.push(...checkDockerfile(file, text));
    if (compose) found.push(...checkCompose(file, text));
    if (netlify) found.push(...(await checkNetlify(file, text, input.paths, input.read)));
    if (supabase) found.push(...checkSupabaseAuth(file, text));
    if (npmLock) found.push(...checkLicences(file, text, input.licences ?? builtInLicenceJudge()));
  }
  return found;
}
