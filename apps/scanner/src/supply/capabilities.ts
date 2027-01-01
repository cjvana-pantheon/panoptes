// Deterministic static behavioral capability & obfuscation fingerprinter plus differential
// Intent-Drift rule engine. Uses bounded file and byte budgets, symlink-safe traversal,
// and calibrated low-noise heuristics.

import { constants as fsConstants } from 'node:fs';
import { open, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseToml } from 'smol-toml';
import {
  type ActionVersionCommentKind,
  type DependencyDelta,
  type LockfileEcosystem,
  type SemverJumpKind,
  classifyActionVersionComment,
  classifySemverJump,
  extractHostFromUrl,
  isCanonicalSource,
  parseSemver,
} from './lockfile-diff.js';

export type CapabilityKind =
  | 'lifecycle_install_script'
  | 'process_exec'
  | 'env_harvest'
  | 'network_egress'
  | 'dynamic_code_eval'
  | 'native_binary'
  | 'obfuscation_high_entropy';

export type IntentDriftSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type IntentDriftRuleId =
  | 'intent-drift-same-version-hash-mutation'
  | 'intent-drift-patch-install-script'
  | 'intent-drift-trojan-trifecta'
  | 'intent-drift-stealth-capability-escalation'
  | 'intent-drift-registry-or-provenance-regression'
  | 'intent-drift-action-floating-or-retargeted'
  | 'intent-drift-typosquat-dependency';

export interface CapabilityEvidence {
  capability: CapabilityKind;
  file: string;
  line: number | null;
  indicator: string;
  snippet: string;
  entropy?: number;
}

export interface PackageMetadata {
  /** Whether Sigstore/npm/SLSA provenance attestation is verified on this version. */
  hasProvenance?: boolean | null;
  /** Publisher account identifier if supplied by registry or release metadata. */
  publisher?: string | null;
  /** Known maintainer list if supplied. */
  maintainers?: readonly string[];
  /** Lockfile-level install script indicator (e.g. package-lock.json hasInstallScript). */
  hasInstallScript?: boolean | null;
  /** Integrity digest (sha512-... or sha256:...). */
  integrity?: string | null;
  /** Resolved tarball / source URL. */
  resolvedUrl?: string | null;
}

export interface CapabilityProfile {
  capabilities: ReadonlySet<CapabilityKind>;
  evidence: readonly CapabilityEvidence[];
  filesScanned: number;
  bytesScanned: number;
  truncated: boolean;
  maxEntropy: number;
  metadata?: PackageMetadata;
}

export interface SourceFileInput {
  path: string;
  content: string | Uint8Array;
}

export interface CapabilityExtractionOptions {
  maxFiles?: number;
  maxTotalBytes?: number;
  maxFileBytes?: number;
  maxDepth?: number;
  metadata?: PackageMetadata;
}

export interface IntentDriftFinding {
  ruleId: IntentDriftRuleId;
  severity: IntentDriftSeverity;
  title: string;
  description: string;
  remediation: string;
  ecosystem: LockfileEcosystem;
  package: string;
  file: string;
  line: number | null;
  anchor: string;
  cwes: readonly string[];
  evidence: Record<string, unknown>;
}

/** Verified provenance context for a GitHub Actions SHA pin update. */
export interface ActionUpdateProvenance {
  /** True only when the update comes from verified automation or release-tag provenance. */
  verified: boolean;
  /** Source of the provenance verification for auditability. */
  source?:
    'dependabot_pr' | 'dependabot_signed_commit' | 'verified_release_tag' | 'trusted_automation';
  /** Authenticated actor login (for example `dependabot[bot]`), when known. */
  actor?: string | null;
  /** True when the change originates from a fork pull request (never trusted). */
  fromFork?: boolean;
  /** Optional resolved exact release versions when verified against upstream tags. */
  beforeResolvedVersion?: string | null;
  afterResolvedVersion?: string | null;
}

/** Pull-request metadata supplied by GitHub API or local signed commit verification. */
export interface PullProvenanceContext {
  author?: string | null;
  fromFork?: boolean;
  headRef?: string | null;
  title?: string | null;
  /** Explicit caller-verified release provenance (never set from untrusted PR text). */
  verifiedActionRelease?: boolean;
}

export interface IntentDriftAnalysisInput {
  ecosystem: LockfileEcosystem;
  packageName: string;
  file: string;
  beforeVersion: string | null;
  afterVersion: string;
  delta?: DependencyDelta;
  beforeCapabilities?: CapabilityProfile | null;
  afterCapabilities?: CapabilityProfile | null;
  beforeMetadata?: PackageMetadata;
  afterMetadata?: PackageMetadata;
  /** Enterprise private registry hostnames allowed without firing registry-regression findings. */
  allowedRegistryHosts?: readonly string[];
  /** Trusted GitHub Action owner namespaces (still checked for floating/retargeted pins). */
  trustedActionOwners?: readonly string[];
  /** Provenance metadata for GitHub Actions moving-tag patch-pin SHA updates. */
  actionProvenance?: ActionUpdateProvenance;
}

export const DEFAULT_MAX_FILES = 400;
export const DEFAULT_MAX_TOTAL_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024;
export const DEFAULT_MAX_DEPTH = 16;
const MAX_EVIDENCE_ITEMS = 64;
const SNIPPET_MAX_CHARS = 140;

const LIFECYCLE_NPM_SCRIPTS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'preprepare',
  'prepare',
  'postprepare',
]);

const PRIORITY_MANIFEST_FILES = new Set([
  'package.json',
  'cargo.toml',
  'pyproject.toml',
  'setup.py',
  'build.rs',
  'binding.gyp',
  'action.yml',
  'action.yaml',
]);

const NATIVE_BINARY_EXTENSIONS = ['.node', '.so', '.dylib', '.dll', '.exe', '.wasm'];

const MINIFIED_CODE_SUFFIXES = ['.min.js', '.min.mjs', '.min.cjs', '.bundle.js', '.chunk.js'];

const ASSET_SKIP_SUFFIXES = [
  '.map',
  '.lock',
  '.svg',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.pdf',
  '.zip',
  '.gz',
  '.tar',
  '.tgz',
  '.md',
  '.txt',
  '.rst',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.css',
  '.scss',
  '.html',
  '.xml',
  '.csv',
];

const MAGIC_PROBE_BYTES = 1024;

const CODE_SKIP_SUFFIXES = ['.d.ts', '.md', '.txt', '.rst', '.map', '.svg', '.css', '.scss'];

const BENIGN_ENV_VARS = new Set([
  'NODE_ENV',
  'DEBUG',
  'CI',
  'NO_COLOR',
  'FORCE_COLOR',
  'COLORTERM',
  'TERM',
  'TZ',
  'LANG',
  'LC_ALL',
  'COLUMNS',
  'LINES',
  'VERBOSE',
  'LOG_LEVEL',
  'PORT',
  'HOST',
  'NODE_DEBUG',
  'NODE_OPTIONS',
  'BROWSER',
  'TESTING',
  'VITEST',
  'JEST_WORKER_ID',
]);

const SENSITIVE_ENV_VARS = [
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'NPM_TOKEN',
  'NODE_AUTH_TOKEN',
  'NPM_CONFIG_',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'AZURE_CLIENT_SECRET',
  'CARGO_REGISTRY_TOKEN',
  'PYPI_API_TOKEN',
  'TWINE_PASSWORD',
  'CI_JOB_TOKEN',
  'GITLAB_TOKEN',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'STRIPE_SECRET',
  'DATABASE_URL',
  'PRIVATE_KEY',
  'SECRET_KEY',
  'AUTH_TOKEN',
  'API_KEY',
];

const SENSITIVE_CREDENTIAL_PATHS = [
  '~/.ssh',
  '.ssh/id_',
  '.ssh/config',
  '~/.aws',
  '.aws/credentials',
  '~/.npmrc',
  '.npmrc',
  '~/.gitconfig',
  '.git-credentials',
  '~/.pypirc',
  '.pypirc',
  '~/.netrc',
  '.cargo/credentials',
  '/etc/passwd',
];

function sanitizeSnippet(raw: string): string {
  let out = '';
  const trimmed = raw.trim();
  const limit = Math.min(trimmed.length, SNIPPET_MAX_CHARS);
  for (let i = 0; i < limit; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code >= 32 && code <= 126) out += trimmed[i];
    else if (code === 9) out += ' ';
  }
  return out;
}

/**
 * Computes exact Shannon entropy H = -sum(p_i * log2(p_i)) in bits per symbol.
 */
export function shannonEntropy(input: string): number {
  const len = input.length;
  if (len <= 1) return 0;
  const freq = new Map<number, number>();
  for (let i = 0; i < len; i += 1) {
    const code = input.charCodeAt(i);
    freq.set(code, (freq.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hasNativeBinaryExtension(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  for (const ext of NATIVE_BINARY_EXTENSIONS) {
    if (lower.endsWith(ext)) return true;
  }
  // Versioned shared objects like libfoo.so.1 or libfoo.so.1.2
  const base = path.posix.basename(lower);
  return /\.so\.[0-9]+(?:\.[0-9]+)*$/.test(base);
}

function hasNativeBinaryMagic(bytes: Uint8Array): string | null {
  if (bytes.length < 4) return null;
  const b0 = bytes[0];
  const b1 = bytes[1];
  const b2 = bytes[2];
  const b3 = bytes[3];
  if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) return 'ELF binary header';
  if (b0 === 0x00 && b1 === 0x61 && b2 === 0x73 && b3 === 0x6d) return 'WebAssembly binary header';
  // Validate real PE signature (`PE\0\0` at little-endian uint32 `e_lfanew` at offset 0x3c),
  // rather than bare 2-byte `MZ`, so text/JS files starting with "MZ" are never misclassified.
  if (b0 === 0x4d && b1 === 0x5a && bytes.length >= 64) {
    const peOffset =
      ((bytes[60] ?? 0) |
        ((bytes[61] ?? 0) << 8) |
        ((bytes[62] ?? 0) << 16) |
        ((bytes[63] ?? 0) << 24)) >>>
      0;
    if (
      peOffset >= 64 &&
      peOffset + 4 <= bytes.length &&
      bytes[peOffset] === 0x50 &&
      bytes[peOffset + 1] === 0x45 &&
      bytes[peOffset + 2] === 0x00 &&
      bytes[peOffset + 3] === 0x00
    ) {
      return 'PE executable header';
    }
  }
  if (
    (b0 === 0xcf && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
    (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && b3 === 0xcf) ||
    (b0 === 0xce && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
    (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && b3 === 0xce) ||
    (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe) ||
    (b0 === 0xbe && b1 === 0xba && b2 === 0xfe && b3 === 0xca)
  ) {
    return 'Mach-O binary header';
  }
  return null;
}

function isAssetFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = path.posix.basename(lower);
  if (
    base === 'package-lock.json' ||
    base === 'pnpm-lock.yaml' ||
    base === 'yarn.lock' ||
    base === 'cargo.lock' ||
    base === 'uv.lock' ||
    base === 'poetry.lock'
  ) {
    return true;
  }
  for (const suffix of ASSET_SKIP_SUFFIXES) {
    if (lower.endsWith(suffix)) return true;
  }
  return false;
}

function isMinifiedOrVendorCode(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (lower.includes('/vendor/') || lower.startsWith('vendor/')) return true;
  for (const suffix of MINIFIED_CODE_SUFFIXES) {
    if (lower.endsWith(suffix)) return true;
  }
  return false;
}

function isPriorityManifestFile(filePath: string): boolean {
  const base = path.posix.basename(filePath.replaceAll('\\', '/')).toLowerCase();
  return PRIORITY_MANIFEST_FILES.has(base);
}

function filePriorityTier(filePath: string): number {
  if (isPriorityManifestFile(filePath)) return 0;
  if (!isCodeSkippedFile(filePath) && !isAssetFile(filePath)) return 1;
  return 2;
}

function isCodeSkippedFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  for (const suffix of CODE_SKIP_SUFFIXES) {
    if (lower.endsWith(suffix)) return true;
  }
  return false;
}

const HASH_COMMENT_EXTS = new Set([
  '.py',
  '.sh',
  '.bash',
  '.zsh',
  '.yml',
  '.yaml',
  '.toml',
  '.rb',
  '.pl',
  '.r',
  '.mk',
]);

interface CommentStripState {
  blockDepth: number;
}

/**
 * Strips `/* ... *\/` block comments (across lines) and `//` line comments while respecting
 * string literals and Rust lifetimes/pointer dereferences. Preserves code before or after
 * inline block comments (blocking `/* *\/ payload` bypasses) and only treats leading `*` as
 * comment text when inside an open block comment.
 */
function stripLineComments(line: string, ext: string, state: CommentStripState): string {
  if (HASH_COMMENT_EXTS.has(ext)) {
    return line.trimStart().startsWith('#') ? '' : line;
  }
  const isRust = ext === '.rs';
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let i = 0;

  while (i < line.length) {
    const ch = line[i] ?? '';
    const next = line[i + 1];

    if (state.blockDepth > 0) {
      if (isRust && ch === '/' && next === '*') {
        state.blockDepth += 1;
        i += 2;
        continue;
      }
      if (ch === '*' && next === '/') {
        state.blockDepth -= 1;
        if (state.blockDepth === 0) out += ' ';
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    if (inSingle) {
      out += ch;
      if (ch === '\\' && i + 1 < line.length) {
        out += line[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '\\' && i + 1 < line.length) {
        out += line[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }

    if (inBacktick) {
      out += ch;
      if (ch === '\\' && i + 1 < line.length) {
        out += line[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (ch === '`') inBacktick = false;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      state.blockDepth += 1;
      out += ' ';
      i += 2;
      continue;
    }

    if (ch === '/' && next === '/') {
      break;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '`' && !isRust) {
      inBacktick = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "'") {
      if (isRust) {
        // Distinguish Rust char literals ('x', '\n', '\x7f', '\u{...}') from lifetimes ('a, 'static).
        if (next === '\\') {
          const closeIdx = line.indexOf("'", i + 2);
          if (closeIdx > i && closeIdx - i <= 12) {
            out += line.slice(i, closeIdx + 1);
            i = closeIdx + 1;
            continue;
          }
        } else if (line[i + 2] === "'") {
          out += line.slice(i, i + 3);
          i += 3;
          continue;
        }
        out += ch;
        i += 1;
        continue;
      }
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Removes Unicode character-class ranges (e.g. `[\u0000-\u001f]`, `\u00a0-\u1fff`) and regex
 * literals containing `\uXXXX` escapes so Unicode tables (acorn, emoji-regex, babel) do not
 * false-positive while plain JS string `\uXXXX` obfuscation remains detected.
 */
function stripUnicodeRegexTables(line: string): string {
  // Remove explicit `\uXXXX-\uYYYY` range pairs (both in regex literals and RegExp strings).
  let cleaned = line.replace(/\\u[0-9a-fA-F]{4}-\\u[0-9a-fA-F]{4}/g, '');
  // Remove bracketed regex character classes containing `\uXXXX` ranges or lists inside `/.../`.
  // A backslash is read with the character after it, or alone before the closing character: when it
  // could be read both ways anywhere, each one would double the ways to read the line.
  cleaned = cleaned.replace(/\/(?!\/)(?:\\.|[^/\\\n]){0,600}\\?\/[dgimsuvy]*/g, (match) =>
    match.includes('\\u') ? '//' : match
  );
  // Remove bracketed character classes inside `new RegExp(...)` / `RegExp(...)` strings.
  if (/\bRegExp\s*\(/.test(cleaned)) {
    cleaned = cleaned.replace(/\[(?!\])(?:\\.|[^\]\\\n]){0,600}\\?\]/g, (match) =>
      match.includes('\\u') ? '[]' : match
    );
  }
  return cleaned;
}

function stripTomlInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && inDouble && i + 1 < raw.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

// Strictly linear, ReDoS-safe regexes (anchored or simple non-nested tokens).
const PROCESS_EXEC_PATTERNS: readonly { indicator: string; regex: RegExp }[] = [
  { indicator: 'node child_process import', regex: /['"](?:node:)?child_process['"]/ },
  {
    indicator: 'child_process exec/execFile/spawnSync',
    regex: /\b(?:execSync|execFileSync|execFile|spawnSync)\s*\(/,
  },
  {
    indicator: 'child_process spawn/fork call',
    regex: /(?:^|[^\w:.])(?:spawn|fork)\s*\(/,
  },
  {
    indicator: 'child_process receiver exec/spawn/fork',
    regex: /\b(?:child_process|cp)\s*\.\s*(?:exec|spawn|fork)\s*\(/,
  },
  { indicator: 'Deno.Command execution', regex: /\bDeno\.Command\b/ },
  { indicator: 'Bun.spawn execution', regex: /\bBun\.spawn(?:Sync)?\s*\(/ },
  {
    indicator: 'Python subprocess/os.system',
    regex:
      /\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|os\.(?:system|popen|execv|execve|spawnv))\s*\(/,
  },
  {
    indicator: 'Rust std::process::Command',
    regex: /\b(?:std::process::Command|Command::new\s*\()/,
  },
  {
    indicator: 'shell pipe-to-interpreter',
    regex: /\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:ba)?sh\b/,
  },
  { indicator: 'inline shell -c invocation', regex: /\b(?:\/bin\/)?(?:ba)?sh\s+-c\b/ },
  {
    indicator: 'encoded PowerShell invocation',
    regex: /\b(?:powershell|pwsh)\b[^\n]{0,120}-(?:enc|encodedcommand)\b/i,
  },
];

const NETWORK_EGRESS_PATTERNS: readonly { indicator: string; regex: RegExp }[] = [
  { indicator: 'fetch() HTTP request', regex: /\bfetch\s*\(/ },
  {
    indicator: 'Node http/https request',
    regex:
      /\b(?:https?\.(?:request|get)|require\(['"](?:node:)?https?['"]\)|from\s+['"](?:node:)?https?['"])/,
  },
  {
    indicator: 'Node raw socket/TLS/UDP connect',
    regex: /\b(?:net\.(?:connect|createConnection)|tls\.connect|dgram\.createSocket)\s*\(/,
  },
  {
    indicator: 'DNS lookup/resolve egress',
    regex: /\bdns\.(?:lookup|resolve|resolveTxt|resolve4|resolve6)\s*\(/,
  },
  {
    indicator: 'WebSocket / XHR / Beacon',
    regex: /\b(?:new\s+WebSocket|new\s+XMLHttpRequest|sendBeacon)\s*\(/,
  },
  {
    indicator: 'Python HTTP/socket client',
    regex:
      /\b(?:requests\.(?:post|get|put|patch|request)|urllib\.request|http\.client|httpx\.(?:post|get|Client)|aiohttp\.ClientSession|socket\.(?:connect|create_connection))\b/,
  },
  {
    indicator: 'Rust network egress client',
    regex: /\b(?:TcpStream::connect|UdpSocket::bind|reqwest::|ureq::)\b/,
  },
  {
    indicator: 'shell curl/wget/ncat egress',
    regex: /(?:^|[;&|`(\s'"])(?:curl|wget|ncat)\s+(?![=:,)])[^\n]{1,160}/,
  },
  {
    indicator: 'shell nc (netcat) egress',
    regex:
      /(?:^|[;&|`(]\s*|['"`]\s*)nc\s+(?:-[A-Za-z0-9]+(?:\s+\S+)?|[A-Za-z0-9.-]+\s+[0-9]{1,5})\b/,
  },
  { indicator: 'bash /dev/tcp egress', regex: /\/dev\/(?:tcp|udp)\// },
];

const DYNAMIC_EVAL_PATTERNS: readonly { indicator: string; regex: RegExp }[] = [
  {
    indicator: 'dynamic eval()',
    regex: /(?:^|[^\w.$]|\b(?:window|global|globalThis)\.)eval\s*\(/,
  },
  {
    indicator: 'indirect dynamic eval()',
    regex: /\(\s*0\s*,\s*(?:(?:window|global|globalThis)\.)?eval\s*\)\s*\(/,
  },
  {
    indicator: 'Function() constructor',
    regex: /(?:^|[^\w.$]|\b(?:new\s+|(?:window|global|globalThis)\.))Function\s*\(/,
  },
  {
    indicator: 'Node vm dynamic execution',
    regex: /\bvm\.(?:runInNewContext|runInThisContext|runInContext|Script)\s*\(/,
  },
  {
    indicator: 'WebAssembly dynamic instantiation',
    regex: /\bWebAssembly\.(?:instantiate|compile)\s*\(/,
  },
  { indicator: 'Node Module._compile', regex: /\bModule\._compile\b/ },
  { indicator: 'Python dynamic exec/compile', regex: /(?:^|[^\w.])(?:exec|__import__)\s*\(/ },
];

const BULK_ENV_PATTERNS: readonly { indicator: string; regex: RegExp }[] = [
  {
    indicator: 'bulk process.env enumeration',
    regex: /\b(?:Object\.(?:keys|entries|values)|JSON\.stringify)\s*\(\s*process\.env\s*\)/,
  },
  { indicator: 'spread process.env copy', regex: /\{\s*\.\.\.\s*process\.env\b/ },
  {
    indicator: 'process.env passed as argument',
    regex: /\(\s*(?:[^()\n]{0,60},\s*)?process\.env\s*[,)]/,
  },
  { indicator: 'dynamic process.env indexing', regex: /\bprocess\.env\s*\[/ },
  {
    indicator: 'Python bulk os.environ access',
    regex:
      /\b(?:dict\(\s*os\.environ\s*\)|os\.environ\.(?:items|keys|copy)\s*\(|json\.dumps\([^)]{0,40}os\.environ)/,
  },
  { indicator: 'Rust bulk std::env::vars()', regex: /\b(?:std::)?env::vars\s*\(/ },
  { indicator: 'shell environment dump', regex: /(?:^|[;&|(\s])(?:printenv|env)\s*\|/ },
];

const HEX_ESCAPE_RE = /\\x[0-9a-fA-F]{2}/g;
const UNICODE_ESCAPE_RE = /\\u[0-9a-fA-F]{4}/g;
const OBFUSCATOR_ID_RE = /\b_0x[0-9a-fA-F]{4,8}\b/g;
const BASE64_LITERAL_RE = /['"`]([A-Za-z0-9+/=_-]{120,})['"`]/g;
const SRI_HASH_BLOB_RE = /^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]+$/;
const DATA_IMAGE_PREFIX_RE = /data:image\/[a-z0-9.+-]+;base64,['"`]?\s*\+?\s*['"`]?$/i;
const CHARCODE_CALL_RE = /String\.fromCharCode\s*\(([0-9,\s]{24,})\)/;
const PY_BYTES_ARRAY_RE = /\bbytes\s*\(\s*\[([0-9,\s]{30,})\]\s*\)/;
const DOT_PROCESS_ENV_RE = /\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b/g;

function detectEnvHarvestOnLine(
  line: string,
  filePath: string,
  lineNo: number,
  add: (ev: CapabilityEvidence) => void
): void {
  for (const pat of BULK_ENV_PATTERNS) {
    if (pat.regex.test(line)) {
      add({
        capability: 'env_harvest',
        file: filePath,
        line: lineNo,
        indicator: pat.indicator,
        snippet: sanitizeSnippet(line),
      });
      return;
    }
  }

  for (const match of line.matchAll(DOT_PROCESS_ENV_RE)) {
    const varName = match[1];
    if (varName === undefined || BENIGN_ENV_VARS.has(varName)) continue;
    const upper = varName.toUpperCase();
    const isSensitive = SENSITIVE_ENV_VARS.some((token) => upper.includes(token));
    if (isSensitive) {
      add({
        capability: 'env_harvest',
        file: filePath,
        line: lineNo,
        indicator: `sensitive env var process.env.${varName}`,
        snippet: sanitizeSnippet(line),
      });
      return;
    }
  }

  for (const token of SENSITIVE_ENV_VARS) {
    if (
      line.includes(token) &&
      (line.includes('process.env') ||
        line.includes('os.environ') ||
        line.includes('os.getenv') ||
        line.includes('env::var') ||
        line.includes(`$${token}`) ||
        line.includes(`\${${token}`) ||
        line.includes(`secrets.${token}`))
    ) {
      add({
        capability: 'env_harvest',
        file: filePath,
        line: lineNo,
        indicator: `credential environment access (${token})`,
        snippet: sanitizeSnippet(line),
      });
      return;
    }
  }

  for (const credPath of SENSITIVE_CREDENTIAL_PATHS) {
    if (line.includes(credPath)) {
      add({
        capability: 'env_harvest',
        file: filePath,
        line: lineNo,
        indicator: `sensitive credential path reference (${credPath})`,
        snippet: sanitizeSnippet(line),
      });
      return;
    }
  }
}

function scanScriptString(
  scriptText: string,
  filePath: string,
  hookName: string,
  add: (ev: CapabilityEvidence) => void
): void {
  for (const pat of PROCESS_EXEC_PATTERNS) {
    if (pat.regex.test(scriptText)) {
      add({
        capability: 'process_exec',
        file: filePath,
        line: null,
        indicator: `${hookName}: ${pat.indicator}`,
        snippet: sanitizeSnippet(scriptText),
      });
      break;
    }
  }
  for (const pat of NETWORK_EGRESS_PATTERNS) {
    if (pat.regex.test(scriptText)) {
      add({
        capability: 'network_egress',
        file: filePath,
        line: null,
        indicator: `${hookName}: ${pat.indicator}`,
        snippet: sanitizeSnippet(scriptText),
      });
      break;
    }
  }
  for (const pat of DYNAMIC_EVAL_PATTERNS) {
    if (pat.regex.test(scriptText)) {
      add({
        capability: 'dynamic_code_eval',
        file: filePath,
        line: null,
        indicator: `${hookName}: ${pat.indicator}`,
        snippet: sanitizeSnippet(scriptText),
      });
      break;
    }
  }
  detectEnvHarvestOnLine(scriptText, filePath, 1, add);
}

function inspectPackageJson(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void
): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return;
  const scripts = (parsed as Record<string, unknown>).scripts;
  if (typeof scripts !== 'object' || scripts === null || Array.isArray(scripts)) return;
  for (const [hook, cmd] of Object.entries(scripts as Record<string, unknown>)) {
    if (!LIFECYCLE_NPM_SCRIPTS.has(hook)) continue;
    if (typeof cmd !== 'string' || cmd.trim() === '') continue;
    add({
      capability: 'lifecycle_install_script',
      file: filePath,
      line: null,
      indicator: `npm lifecycle script "${hook}"`,
      snippet: sanitizeSnippet(`${hook}: ${cmd}`),
    });
    scanScriptString(cmd, filePath, hook, add);
  }
}

function inspectCargoToml(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void
): void {
  const lines = text.split(/\r?\n/);
  let inPackage = false;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = stripTomlInlineComment((lines[i] ?? '').trim()).trim();
    if (trimmed === '') continue;
    if (trimmed.startsWith('[')) {
      inPackage = trimmed === '[package]';
      continue;
    }
    if (!inPackage) continue;
    const match = /^build\s*=\s*(.+)$/.exec(trimmed);
    if (match?.[1] === undefined) continue;
    const val = match[1].trim();
    if (val !== 'false' && val !== '""' && val !== "''") {
      add({
        capability: 'lifecycle_install_script',
        file: filePath,
        line: i + 1,
        indicator: 'Cargo custom build script',
        snippet: sanitizeSnippet(trimmed),
      });
    }
  }
}

function inspectPyprojectToml(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void
): void {
  try {
    const parsed = parseToml(text);
    const buildSystem = parsed['build-system'];
    if (typeof buildSystem === 'object' && buildSystem !== null && !Array.isArray(buildSystem)) {
      const backendPath = (buildSystem as Record<string, unknown>)['backend-path'];
      const hasBackendPath =
        (Array.isArray(backendPath) && backendPath.length > 0) ||
        (typeof backendPath === 'string' && backendPath.trim() !== '');
      if (hasBackendPath) {
        add({
          capability: 'lifecycle_install_script',
          file: filePath,
          line: null,
          indicator: 'PEP 517 pyproject.toml in-tree build backend (backend-path)',
          snippet: sanitizeSnippet(`backend-path = ${JSON.stringify(backendPath)}`),
        });
      }
    }
  } catch {
    // Fallback line check for partial TOML snippets.
    const lines = text.split(/\r?\n/);
    let inBuildSystem = false;
    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = stripTomlInlineComment((lines[i] ?? '').trim()).trim();
      if (trimmed.startsWith('[')) {
        inBuildSystem = trimmed === '[build-system]';
        continue;
      }
      if (inBuildSystem && /^backend-path\s*=\s*\S+/.test(trimmed)) {
        add({
          capability: 'lifecycle_install_script',
          file: filePath,
          line: i + 1,
          indicator: 'PEP 517 pyproject.toml in-tree build backend (backend-path)',
          snippet: sanitizeSnippet(trimmed),
        });
      }
    }
  }
}

function inspectPythonSetup(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void
): void {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (
      /\bcmdclass\s*=/.test(line) ||
      /\bclass\s+[A-Za-z0-9_]+\s*\([^)]{0,60}\b(?:install|develop|egg_info)\b/.test(line)
    ) {
      add({
        capability: 'lifecycle_install_script',
        file: filePath,
        line: i + 1,
        indicator: 'Python setup.py custom install cmdclass hook',
        snippet: sanitizeSnippet(line),
      });
    }
  }
}

function inspectActionManifest(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void
): void {
  const lines = text.split(/\r?\n/);
  let isComposite = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (/^using:\s*['"]?composite['"]?\s*$/.test(trimmed)) {
      isComposite = true;
    }
    if (isComposite && /^(?:-\s+)?run:\s*(.+)$/.test(trimmed)) {
      add({
        capability: 'lifecycle_install_script',
        file: filePath,
        line: i + 1,
        indicator: 'GitHub Action composite shell step',
        snippet: sanitizeSnippet(trimmed),
      });
      scanScriptString(trimmed, filePath, 'composite-run', add);
    }
  }
}

function inspectCodeAndObfuscation(
  text: string,
  filePath: string,
  add: (ev: CapabilityEvidence) => void,
  updateMaxEntropy: (val: number) => void
): void {
  const ext = path.posix.extname(filePath.toLowerCase());
  const skipCode = isCodeSkippedFile(filePath);
  const skipAllObfuscation = isAssetFile(filePath);
  const skipLineEntropy = skipAllObfuscation || isMinifiedOrVendorCode(filePath);
  const lines = text.split(/\r?\n/);

  let hasBase64Decode = false;
  let hasEvalOrRequire = false;
  let totalHexEscapes = 0;
  let totalObfuscatorIds = 0;
  const commentState: CommentStripState = { blockDepth: 0 };

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i] ?? '';
    const codeLine = stripLineComments(rawLine, ext, commentState);
    const trimmed = codeLine.trim();
    if (trimmed === '') continue;
    const lineNo = i + 1;

    if (!skipCode) {
      for (const pat of PROCESS_EXEC_PATTERNS) {
        if (pat.regex.test(codeLine)) {
          add({
            capability: 'process_exec',
            file: filePath,
            line: lineNo,
            indicator: pat.indicator,
            snippet: sanitizeSnippet(codeLine),
          });
          break;
        }
      }
      for (const pat of NETWORK_EGRESS_PATTERNS) {
        if (pat.regex.test(codeLine)) {
          add({
            capability: 'network_egress',
            file: filePath,
            line: lineNo,
            indicator: pat.indicator,
            snippet: sanitizeSnippet(codeLine),
          });
          break;
        }
      }
      for (const pat of DYNAMIC_EVAL_PATTERNS) {
        if (pat.regex.test(codeLine)) {
          add({
            capability: 'dynamic_code_eval',
            file: filePath,
            line: lineNo,
            indicator: pat.indicator,
            snippet: sanitizeSnippet(codeLine),
          });
          break;
        }
      }
      detectEnvHarvestOnLine(codeLine, filePath, lineNo, add);

      if (
        /Buffer\.from\s*\([^)\n]{0,160}['"`]base64['"`]\s*\)/.test(codeLine) ||
        /\batob\s*\(/.test(codeLine) ||
        /\bbase64\.b64decode\s*\(/.test(codeLine)
      ) {
        hasBase64Decode = true;
      }
      if (/\b(?:eval|Function|require|exec|vm\.)\b/.test(codeLine)) {
        hasEvalOrRequire = true;
      }
    }

    if (!skipAllObfuscation) {
      const hexCount = (codeLine.match(HEX_ESCAPE_RE) ?? []).length;
      const uniLine = codeLine.includes('\\u') ? stripUnicodeRegexTables(codeLine) : codeLine;
      const uniCount = (uniLine.match(UNICODE_ESCAPE_RE) ?? []).length;
      totalHexEscapes += hexCount + uniCount;
      if (hexCount >= 12 || uniCount >= 12) {
        const ent = shannonEntropy(codeLine);
        updateMaxEntropy(ent);
        add({
          capability: 'obfuscation_high_entropy',
          file: filePath,
          line: lineNo,
          indicator: 'dense hex/unicode escape obfuscation',
          snippet: sanitizeSnippet(codeLine),
          entropy: Number(ent.toFixed(2)),
        });
      }

      const obfMatches = codeLine.match(OBFUSCATOR_ID_RE);
      if (obfMatches !== null) totalObfuscatorIds += obfMatches.length;

      const charCodeMatch = CHARCODE_CALL_RE.exec(codeLine);
      if (charCodeMatch?.[1] !== undefined && charCodeMatch[1].split(',').length >= 8) {
        add({
          capability: 'obfuscation_high_entropy',
          file: filePath,
          line: lineNo,
          indicator: 'String.fromCharCode obfuscated payload construction',
          snippet: sanitizeSnippet(codeLine),
        });
      }
      const pyBytesMatch = PY_BYTES_ARRAY_RE.exec(codeLine);
      if (pyBytesMatch?.[1] !== undefined && pyBytesMatch[1].split(',').length >= 12) {
        add({
          capability: 'obfuscation_high_entropy',
          file: filePath,
          line: lineNo,
          indicator: 'Python integer byte-array payload obfuscation',
          snippet: sanitizeSnippet(codeLine),
        });
      }

      for (const b64Match of codeLine.matchAll(BASE64_LITERAL_RE)) {
        const blob = b64Match[1];
        if (blob === undefined) continue;
        // Skip SRI hashes and blobs immediately preceded by a data:image/...;base64, URI prefix.
        if (SRI_HASH_BLOB_RE.test(blob)) continue;
        const matchIdx = b64Match.index ?? 0;
        const prefix = codeLine.slice(Math.max(0, matchIdx - 48), matchIdx + 1);
        if (DATA_IMAGE_PREFIX_RE.test(prefix)) continue;
        const ent = shannonEntropy(blob);
        updateMaxEntropy(ent);
        if (ent >= 5.0) {
          add({
            capability: 'obfuscation_high_entropy',
            file: filePath,
            line: lineNo,
            indicator: `high-entropy base64 payload blob (H=${ent.toFixed(2)}, len=${String(blob.length)})`,
            snippet: sanitizeSnippet(codeLine),
            entropy: Number(ent.toFixed(2)),
          });
          break;
        }
      }

      if (!skipLineEntropy && codeLine.length >= 500) {
        let whitespaceCount = 0;
        for (let k = 0; k < codeLine.length; k += 1) {
          const ch = codeLine.charCodeAt(k);
          if (ch === 32 || ch === 9) whitespaceCount += 1;
        }
        const whitespaceRatio = whitespaceCount / codeLine.length;
        const ent = shannonEntropy(codeLine);
        updateMaxEntropy(ent);
        if (ent >= 5.4 && whitespaceRatio < 0.04) {
          add({
            capability: 'obfuscation_high_entropy',
            file: filePath,
            line: lineNo,
            indicator: `high-entropy packed code line (H=${ent.toFixed(2)}, len=${String(codeLine.length)})`,
            snippet: sanitizeSnippet(codeLine),
            entropy: Number(ent.toFixed(2)),
          });
        }
      }
    }
  }

  if (hasBase64Decode && hasEvalOrRequire && !skipCode) {
    add({
      capability: 'dynamic_code_eval',
      file: filePath,
      line: null,
      indicator: 'base64 decode combined with dynamic eval/require/exec',
      snippet: sanitizeSnippet(filePath),
    });
  }
  if (!skipAllObfuscation && totalHexEscapes >= 24) {
    add({
      capability: 'obfuscation_high_entropy',
      file: filePath,
      line: null,
      indicator: `cumulative hex/unicode escape obfuscation (${String(totalHexEscapes)} escapes)`,
      snippet: sanitizeSnippet(filePath),
    });
  }
  if (!skipAllObfuscation && totalObfuscatorIds >= 6) {
    add({
      capability: 'obfuscation_high_entropy',
      file: filePath,
      line: null,
      indicator: `JS obfuscator identifier signature (${String(totalObfuscatorIds)} _0x identifiers)`,
      snippet: sanitizeSnippet(filePath),
    });
  }
}

/**
 * Extracts a deterministic behavioral capability profile from an in-memory file set.
 */
export function extractCapabilitiesFromFiles(
  files: readonly SourceFileInput[],
  options: CapabilityExtractionOptions = {}
): CapabilityProfile {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  const capabilities = new Set<CapabilityKind>();
  const evidence: CapabilityEvidence[] = [];
  const seenEvidence = new Set<string>();
  let filesScanned = 0;
  let bytesScanned = 0;
  let truncated = false;
  let maxEntropy = 0;

  const addEvidence = (ev: CapabilityEvidence): void => {
    capabilities.add(ev.capability);
    if (evidence.length >= MAX_EVIDENCE_ITEMS) return;
    const key = `${ev.capability}\0${ev.file}\0${String(ev.line ?? '')}\0${ev.indicator}`;
    if (seenEvidence.has(key)) return;
    seenEvidence.add(key);
    evidence.push(ev);
  };

  const updateMaxEntropy = (val: number): void => {
    if (val > maxEntropy) maxEntropy = val;
  };

  if (options.metadata?.hasInstallScript === true) {
    addEvidence({
      capability: 'lifecycle_install_script',
      file: 'package-lock.json',
      line: null,
      indicator: 'lockfile records hasInstallScript=true',
      snippet: 'hasInstallScript: true',
    });
  }

  // Prioritize manifest/hook files and code files ahead of dummy/asset files before enforcing maxFiles.
  const prioritized = [...files].sort(
    (a, b) => filePriorityTier(a.path) - filePriorityTier(b.path)
  );

  for (const file of prioritized) {
    if (filesScanned >= maxFiles || bytesScanned >= maxTotalBytes) {
      truncated = true;
      break;
    }
    const relPath = file.path.replaceAll('\\', '/');
    const base = path.posix.basename(relPath);
    const lowerBase = base.toLowerCase();

    const byteLen =
      typeof file.content === 'string'
        ? Buffer.byteLength(file.content, 'utf8')
        : file.content.byteLength;
    if (byteLen > maxFileBytes) {
      truncated = true;
      // Still detect native binaries by filename or leading magic bytes even when oversized.
      if (hasNativeBinaryExtension(relPath)) {
        addEvidence({
          capability: 'native_binary',
          file: relPath,
          line: null,
          indicator: `native binary file (${path.posix.extname(lowerBase)})`,
          snippet: sanitizeSnippet(relPath),
        });
      } else if (file.content instanceof Uint8Array) {
        const magic = hasNativeBinaryMagic(file.content.subarray(0, MAGIC_PROBE_BYTES));
        if (magic !== null) {
          addEvidence({
            capability: 'native_binary',
            file: relPath,
            line: null,
            indicator: magic,
            snippet: sanitizeSnippet(relPath),
          });
        }
      }
      continue;
    }

    filesScanned += 1;
    bytesScanned += byteLen;

    if (hasNativeBinaryExtension(relPath)) {
      addEvidence({
        capability: 'native_binary',
        file: relPath,
        line: null,
        indicator: `native binary artifact (${path.posix.extname(lowerBase)})`,
        snippet: sanitizeSnippet(relPath),
      });
      continue;
    }

    if (file.content instanceof Uint8Array) {
      const magic = hasNativeBinaryMagic(file.content);
      if (magic !== null) {
        addEvidence({
          capability: 'native_binary',
          file: relPath,
          line: null,
          indicator: magic,
          snippet: sanitizeSnippet(relPath),
        });
        continue;
      }
    }

    const text =
      typeof file.content === 'string' ? file.content : Buffer.from(file.content).toString('utf8');

    if (lowerBase === 'package.json') {
      inspectPackageJson(text, relPath, addEvidence);
      continue;
    }
    if (lowerBase === 'binding.gyp') {
      addEvidence({
        capability: 'lifecycle_install_script',
        file: relPath,
        line: 1,
        indicator: 'node-gyp native build manifest (binding.gyp)',
        snippet: sanitizeSnippet(relPath),
      });
      continue;
    }
    if (lowerBase === 'build.rs') {
      addEvidence({
        capability: 'lifecycle_install_script',
        file: relPath,
        line: 1,
        indicator: 'Cargo build.rs compile-time script',
        snippet: sanitizeSnippet(relPath),
      });
    } else if (lowerBase === 'cargo.toml') {
      inspectCargoToml(text, relPath, addEvidence);
    } else if (lowerBase === 'pyproject.toml') {
      inspectPyprojectToml(text, relPath, addEvidence);
    } else if (lowerBase === 'setup.py') {
      inspectPythonSetup(text, relPath, addEvidence);
    } else if (lowerBase === 'action.yml' || lowerBase === 'action.yaml') {
      inspectActionManifest(text, relPath, addEvidence);
    }

    inspectCodeAndObfuscation(text, relPath, addEvidence, updateMaxEntropy);
  }

  return {
    capabilities,
    evidence,
    filesScanned,
    bytesScanned,
    truncated,
    maxEntropy: Number(maxEntropy.toFixed(2)),
    ...(options.metadata === undefined ? {} : { metadata: options.metadata }),
  };
}

/**
 * Walks an extracted package directory safely (never follows symlinks, enforces root confinement,
 * file count, depth, and byte budgets) and returns its behavioral capability profile.
 * Prioritizes manifest/hook files and code files ahead of dummy files before enforcing maxFiles.
 */
export async function extractCapabilitiesFromDirectory(
  rootDir: string,
  options: CapabilityExtractionOptions = {}
): Promise<CapabilityProfile> {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxDiscovery = Math.max(maxFiles * 16, 4_096);

  const resolvedRoot = await realpath(rootDir);
  let truncated = false;

  interface DiscoveredFile {
    fullPath: string;
    relPath: string;
    depth: number;
    tier: number;
  }

  const discovered: DiscoveredFile[] = [];
  const queue: { dir: string; relPrefix: string; depth: number }[] = [
    { dir: resolvedRoot, relPrefix: '', depth: 0 },
  ];

  // Breadth-first discovery bounded by maxDiscovery so deep dummy directories cannot starve
  // root manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `setup.py`, `build.rs`, `binding.gyp`).
  while (queue.length > 0) {
    const next = queue.shift();
    if (next === undefined) break;
    if (next.depth > maxDepth) {
      truncated = true;
      continue;
    }
    const realDir = await realpath(next.dir);
    const relFromRoot = path.relative(resolvedRoot, realDir);
    if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) continue;

    const entries = await readdir(realDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(realDir, entry.name);
      const relPath = next.relPrefix === '' ? entry.name : `${next.relPrefix}/${entry.name}`;
      if (entry.isDirectory()) {
        if (next.depth + 1 > maxDepth) {
          truncated = true;
        } else {
          queue.push({ dir: fullPath, relPrefix: relPath, depth: next.depth + 1 });
        }
        continue;
      }
      if (!entry.isFile()) continue;

      const tier = filePriorityTier(relPath);
      if (discovered.length >= maxDiscovery) {
        truncated = true;
        // Still allow top-priority manifest/hook files to be recorded even past discovery cap.
        if (tier > 0) continue;
      }
      discovered.push({ fullPath, relPath, depth: next.depth, tier });
    }
  }

  discovered.sort(
    (a, b) => a.tier - b.tier || a.depth - b.depth || a.relPath.localeCompare(b.relPath)
  );

  const collected: SourceFileInput[] = [];
  let totalBytes = 0;
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);

  for (const item of discovered) {
    if (collected.length >= maxFiles || totalBytes >= maxTotalBytes) {
      truncated = true;
      break;
    }

    // Open atomically with O_NOFOLLOW and inspect/read strictly through the open descriptor
    // so a concurrent symlink swap between check and read is impossible (TOCTOU-free).
    let handle;
    try {
      handle = await open(item.fullPath, openFlags);
    } catch {
      continue;
    }
    try {
      const st = await handle.stat();
      if (!st.isFile()) continue;

      if (st.size > maxFileBytes) {
        truncated = true;
        if (hasNativeBinaryExtension(item.relPath)) {
          collected.push({ path: item.relPath, content: new Uint8Array(0) });
        } else {
          // Inspect leading header bytes of oversized files for disguised ELF/WASM/Mach-O/PE binaries.
          const probeLen = Math.min(st.size, MAGIC_PROBE_BYTES);
          const probeBuf = Buffer.alloc(probeLen);
          let probeOff = 0;
          while (probeOff < probeLen) {
            const { bytesRead } = await handle.read(
              probeBuf,
              probeOff,
              probeLen - probeOff,
              probeOff
            );
            if (bytesRead === 0) break;
            probeOff += bytesRead;
          }
          const header = probeOff === probeLen ? probeBuf : probeBuf.subarray(0, probeOff);
          if (hasNativeBinaryMagic(header) !== null) {
            collected.push({ path: item.relPath, content: header });
          }
        }
        continue;
      }
      if (totalBytes + st.size > maxTotalBytes) {
        truncated = true;
        continue;
      }

      const budget = Math.min(st.size, maxFileBytes, maxTotalBytes - totalBytes);
      const buf = Buffer.alloc(budget);
      let offset = 0;
      while (offset < budget) {
        const { bytesRead } = await handle.read(buf, offset, budget - offset, offset);
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      const raw = offset === budget ? buf : buf.subarray(0, offset);
      totalBytes += raw.byteLength;
      collected.push({ path: item.relPath, content: raw });
    } finally {
      await handle.close();
    }
  }

  const profile = extractCapabilitiesFromFiles(collected, options);
  return {
    ...profile,
    truncated: profile.truncated || truncated,
  };
}

const ESCALATION_CAPABILITIES: readonly CapabilityKind[] = [
  'process_exec',
  'network_egress',
  'dynamic_code_eval',
  'native_binary',
  'obfuscation_high_entropy',
];

const DEFAULT_TRUSTED_ACTION_OWNERS = new Set(['actions', 'github']);

const VERIFIED_DEPENDABOT_ACTOR = 'dependabot[bot]';

/**
 * Resolves GitHub Actions update provenance from authenticated pull-request metadata.
 * Fork PRs and non-Dependabot actors always fail closed (`verified: false`).
 */
export function resolvePullActionProvenance(
  context: PullProvenanceContext | null | undefined
): ActionUpdateProvenance | undefined {
  if (context === null || context === undefined) return undefined;
  const actor = typeof context.author === 'string' ? context.author.trim() : null;
  const fromFork = context.fromFork === true;
  if (fromFork) {
    return { verified: false, actor, fromFork: true };
  }
  const normalizedActor = actor?.toLowerCase() ?? '';
  const headRef = typeof context.headRef === 'string' ? context.headRef.trim() : null;
  const headRefAllowed =
    headRef === null || headRef === '' || headRef.toLowerCase().startsWith('dependabot/');
  if (normalizedActor === VERIFIED_DEPENDABOT_ACTOR && headRefAllowed) {
    return {
      verified: true,
      source: 'dependabot_pr',
      actor: VERIFIED_DEPENDABOT_ACTOR,
      fromFork: false,
    };
  }
  if (context.verifiedActionRelease === true) {
    return {
      verified: true,
      source: 'verified_release_tag',
      actor,
      fromFork: false,
    };
  }
  return { verified: false, actor, fromFork: false };
}

function versionMatchesMovingTag(resolvedVersion: string, movingTag: string): boolean {
  const parsed = parseSemver(resolvedVersion);
  if (parsed === null) return false;
  const parts = movingTag
    .trim()
    .replace(/^v/i, '')
    .split('.')
    .map((p) => Number.parseInt(p, 10));
  if (parts.length === 1 && Number.isInteger(parts[0])) {
    return parsed.major === parts[0];
  }
  if (parts.length === 2 && Number.isInteger(parts[0]) && Number.isInteger(parts[1])) {
    return parsed.major === parts[0] && parsed.minor === parts[1];
  }
  return false;
}

/**
 * Returns true ONLY when a GitHub Actions same-comment SHA change is a verified patch-pin update
 * under a coarse moving major/minor tag comment (`# v7`, `# v8`, `# v7.2`) with same owner,
 * full 40-char SHA pinning preserved, verified non-fork provenance, and zero capability/script
 * escalation. Exact semver tags (`# v7.2.1`), unverified SHA swaps, owner transfers, capability
 * escalations, and all non-Actions lockfiles always return false so alerts still fire.
 */
export function isVerifiedActionMovingTagPatchPin(input: IntentDriftAnalysisInput): {
  benign: boolean;
  tagPrecision: ActionVersionCommentKind;
  provenanceVerified: boolean;
} {
  const { ecosystem, delta } = input;
  const beforeAct = delta?.before?.action;
  const afterAct = delta?.after?.action;
  const tagPrecision: ActionVersionCommentKind =
    delta?.actionTagPrecision ??
    afterAct?.versionCommentKind ??
    classifyActionVersionComment(afterAct?.versionComment ?? beforeAct?.versionComment);
  const prov = input.actionProvenance;
  const provenanceVerified = prov?.verified === true && prov.fromFork !== true;

  if (
    ecosystem !== 'github-actions' ||
    delta === undefined ||
    delta.kind !== 'integrity_changed_same_version' ||
    delta.actionOwnerChanged === true ||
    beforeAct === undefined ||
    afterAct === undefined
  ) {
    return { benign: false, tagPrecision, provenanceVerified };
  }

  // Must keep same owner/repo/subpath and remain pinned to 40-char commit SHAs.
  if (
    !beforeAct.pinnedBySha ||
    !afterAct.pinnedBySha ||
    beforeAct.owner.toLowerCase() !== afterAct.owner.toLowerCase() ||
    beforeAct.repo.toLowerCase() !== afterAct.repo.toLowerCase() ||
    beforeAct.subpath !== afterAct.subpath
  ) {
    return { benign: false, tagPrecision, provenanceVerified };
  }

  // Exact immutable semver tags (`# v7.2.1`) and commentless pins NEVER suppress.
  if (tagPrecision !== 'moving_major_minor' || afterAct.versionComment === null) {
    return { benign: false, tagPrecision, provenanceVerified };
  }

  if (!provenanceVerified) {
    return { benign: false, tagPrecision, provenanceVerified };
  }

  // If resolved release versions are supplied, verify the release actually advanced within the tag.
  const beforeResolved = prov?.beforeResolvedVersion?.trim() ?? null;
  const afterResolved = prov?.afterResolvedVersion?.trim() ?? null;
  if (
    beforeResolved !== null &&
    beforeResolved !== '' &&
    afterResolved !== null &&
    afterResolved !== ''
  ) {
    if (beforeResolved.replace(/^v/i, '') === afterResolved.replace(/^v/i, '')) {
      return { benign: false, tagPrecision, provenanceVerified };
    }
    if (!versionMatchesMovingTag(afterResolved, afterAct.versionComment)) {
      return { benign: false, tagPrecision, provenanceVerified };
    }
  }

  // Never suppress if install scripts or behavioral capabilities escalated.
  const beforeCaps = input.beforeCapabilities?.capabilities ?? new Set<CapabilityKind>();
  const afterCaps = input.afterCapabilities?.capabilities ?? new Set<CapabilityKind>();
  const beforeMeta = input.beforeMetadata ?? input.beforeCapabilities?.metadata;
  const afterMeta = input.afterMetadata ?? input.afterCapabilities?.metadata;
  const hasNewEscalation =
    delta.installScriptAddedInLockfile ||
    (beforeMeta?.hasInstallScript === false && afterMeta?.hasInstallScript === true) ||
    (!beforeCaps.has('lifecycle_install_script') && afterCaps.has('lifecycle_install_script')) ||
    (!beforeCaps.has('env_harvest') && afterCaps.has('env_harvest')) ||
    ESCALATION_CAPABILITIES.some((cap) => !beforeCaps.has(cap) && afterCaps.has(cap));
  if (hasNewEscalation) {
    return { benign: false, tagPrecision, provenanceVerified };
  }

  return { benign: true, tagPrecision, provenanceVerified };
}

/**
 * Intent-Drift Differential Rule Engine.
 * Evaluates before vs after capability profiles, lockfile deltas, registry/provenance metadata,
 * and GitHub Action pin changes to emit high-signal zero-day supply-chain findings.
 */
export function analyzeIntentDrift(input: IntentDriftAnalysisInput): IntentDriftFinding[] {
  const findings: IntentDriftFinding[] = [];
  const { ecosystem, packageName, file, beforeVersion, afterVersion, delta } = input;
  const beforeCaps = input.beforeCapabilities?.capabilities ?? new Set<CapabilityKind>();
  const afterCaps = input.afterCapabilities?.capabilities ?? new Set<CapabilityKind>();
  const beforeMeta = input.beforeMetadata ?? input.beforeCapabilities?.metadata;
  const afterMeta = input.afterMetadata ?? input.afterCapabilities?.metadata;
  const allowedHosts = input.allowedRegistryHosts ?? [];
  const trustedOwners = new Set([
    ...DEFAULT_TRUSTED_ACTION_OWNERS,
    ...(input.trustedActionOwners ?? []).map((o) => o.toLowerCase()),
  ]);

  const isUpgrade = beforeVersion !== null;
  const semverJump: SemverJumpKind =
    delta?.semverJump === 'git_or_url' && beforeVersion !== null
      ? classifySemverJump(beforeVersion, afterVersion, false)
      : (delta?.semverJump ?? classifySemverJump(beforeVersion, afterVersion, false));
  const line = delta?.after?.action?.line ?? null;
  const anchorBase = `${file}:${ecosystem}/${packageName}@${afterVersion}`;

  const newlyAddedCaps = [...afterCaps].filter((cap) => !beforeCaps.has(cap));
  const afterEvidenceFor = (caps: readonly CapabilityKind[]): CapabilityEvidence[] =>
    (input.afterCapabilities?.evidence ?? []).filter((ev) => caps.includes(ev.capability));

  // Rule 1: Same-version integrity hash or tarball URL mutation (CRITICAL).
  // Verified Dependabot / release-provenance patch-pin updates under coarse moving GitHub Actions
  // major/minor tags (`# v7`, `# v8`, `# v7.2`) with same owner and no capability escalation are
  // expected patch pin movements rather than same-version tag repointing attacks.
  if (delta?.kind === 'integrity_changed_same_version') {
    const actionPinCheck = isVerifiedActionMovingTagPatchPin(input);
    if (!actionPinCheck.benign) {
      findings.push({
        ruleId: 'intent-drift-same-version-hash-mutation',
        severity: 'critical',
        title: `${packageName}@${afterVersion} mutated integrity hash or artifact source without a version bump`,
        description:
          `The locked artifact for ${packageName} remained at version ${afterVersion} in ${file}, ` +
          `but its integrity digest or resolved source changed. Mutating an already-published version ` +
          `is a primary indicator of registry tampering, force-republish, or tag-repointing attacks.`,
        remediation:
          'Block the change immediately, verify the artifact digest directly against the upstream ' +
          'release and maintainer announcement, and pin to a verified immutable digest or commit SHA.',
        ecosystem,
        package: packageName,
        file,
        line,
        anchor: `${anchorBase}#hash-mutation`,
        cwes: ['CWE-829', 'CWE-494'],
        evidence: {
          ecosystem,
          package: packageName,
          version: afterVersion,
          before_integrity: delta.before?.integrity ?? null,
          after_integrity: delta.after?.integrity ?? null,
          before_resolved_url: delta.before?.resolvedUrl ?? null,
          after_resolved_url: delta.after?.resolvedUrl ?? null,
          before_ref: delta.before?.action?.ref ?? null,
          after_ref: delta.after?.action?.ref ?? null,
          ...(ecosystem === 'github-actions'
            ? {
                action_tag_precision: actionPinCheck.tagPrecision,
                provenance_verified: actionPinCheck.provenanceVerified,
              }
            : {}),
        },
      });
    }
  }

  // Rule 2: Patch/minor/prerelease/same-version update introduces lifecycle install script (CRITICAL).
  const installScriptIntroducedViaCaps =
    isUpgrade &&
    !beforeCaps.has('lifecycle_install_script') &&
    afterCaps.has('lifecycle_install_script');
  const installScriptIntroducedViaLockfile =
    isUpgrade &&
    (delta?.installScriptAddedInLockfile === true ||
      (beforeMeta?.hasInstallScript === false && afterMeta?.hasInstallScript === true));

  const isSmallOrSameJump =
    semverJump === 'patch' ||
    semverJump === 'minor' ||
    semverJump === 'same_version' ||
    semverJump === 'prerelease';

  if ((installScriptIntroducedViaCaps || installScriptIntroducedViaLockfile) && isSmallOrSameJump) {
    const ev = afterEvidenceFor(['lifecycle_install_script']);
    findings.push({
      ruleId: 'intent-drift-patch-install-script',
      severity: 'critical',
      title: `${packageName} ${beforeVersion} -> ${afterVersion} (${semverJump}) newly introduces an install lifecycle script`,
      description:
        `Updating ${packageName} from ${beforeVersion} to ${afterVersion} (${semverJump} jump) ` +
        `adds an install-time execution hook where the prior version had none. Malicious takeovers ` +
        `routinely inject preinstall/postinstall hooks into minor or patch updates to gain immediate ` +
        `code execution during npm/pnpm/pip/cargo install.`,
      remediation:
        'Hold the dependency upgrade, inspect the full package diff and install script, verify ' +
        'maintainer provenance, or enforce --ignore-scripts / pnpm onlyBuiltDependencies allowlists.',
      ecosystem,
      package: packageName,
      file,
      line,
      anchor: `${anchorBase}#patch-install-script`,
      cwes: ['CWE-506', 'CWE-829'],
      evidence: {
        ecosystem,
        package: packageName,
        before_version: beforeVersion,
        after_version: afterVersion,
        semver_jump: semverJump,
        indicators: ev.map((item) => item.indicator).slice(0, 10),
        snippets: ev.map((item) => item.snippet).slice(0, 5),
      },
    });
  }

  // Rule 3: Trojan trifecta -- env_harvest + (network_egress OR process_exec) (CRITICAL).
  const hasAfterTrifecta =
    afterCaps.has('env_harvest') &&
    (afterCaps.has('network_egress') || afterCaps.has('process_exec'));
  const hadBeforeTrifecta =
    beforeCaps.has('env_harvest') &&
    (beforeCaps.has('network_egress') || beforeCaps.has('process_exec'));

  const newPackageHighRiskTrifecta =
    !isUpgrade &&
    hasAfterTrifecta &&
    (afterCaps.has('lifecycle_install_script') ||
      afterCaps.has('obfuscation_high_entropy') ||
      afterCaps.has('dynamic_code_eval') ||
      afterEvidenceFor(['env_harvest']).some((ev) =>
        ev.indicator.includes('sensitive credential path')
      ));

  if ((isUpgrade && hasAfterTrifecta && !hadBeforeTrifecta) || newPackageHighRiskTrifecta) {
    const trifectaCaps: CapabilityKind[] = ['env_harvest', 'network_egress', 'process_exec'];
    if (afterCaps.has('lifecycle_install_script')) trifectaCaps.push('lifecycle_install_script');
    const ev = afterEvidenceFor(trifectaCaps);
    findings.push({
      ruleId: 'intent-drift-trojan-trifecta',
      severity: 'critical',
      title: `${packageName}@${afterVersion} exhibits credential-stealer trojan trifecta capabilities`,
      description:
        `${packageName}@${afterVersion} ${isUpgrade ? `newly combines` : `combines`} environment ` +
        `or credential harvesting with ${afterCaps.has('network_egress') ? 'network egress' : ''}` +
        `${afterCaps.has('network_egress') && afterCaps.has('process_exec') ? ' and ' : ''}` +
        `${afterCaps.has('process_exec') ? 'process execution' : ''}. This behavioral signature ` +
        `matches supply-chain credential stealers targeting CI tokens, SSH keys, and cloud secrets.`,
      remediation:
        'Do not install or merge this version. Inspect the source diff in an isolated sandbox, ' +
        'pin to the last known-good version, and rotate any credentials exposed on machines that installed it.',
      ecosystem,
      package: packageName,
      file,
      line,
      anchor: `${anchorBase}#trojan-trifecta`,
      cwes: ['CWE-506', 'CWE-1357'],
      evidence: {
        ecosystem,
        package: packageName,
        before_version: beforeVersion,
        after_version: afterVersion,
        semver_jump: semverJump,
        before_capabilities: [...beforeCaps].sort(),
        after_capabilities: [...afterCaps].sort(),
        newly_added_capabilities: newlyAddedCaps.sort(),
        indicators: ev.map((item) => item.indicator).slice(0, 12),
      },
    });
  }

  // Rule 4: Stealth capability escalation on a patch/same-version/prerelease bump (HIGH).
  const escalatedCaps = ESCALATION_CAPABILITIES.filter(
    (cap) => !beforeCaps.has(cap) && afterCaps.has(cap)
  );
  const isPatchLikeBump =
    isUpgrade &&
    (semverJump === 'patch' || semverJump === 'same_version' || semverJump === 'prerelease');
  if (isPatchLikeBump && escalatedCaps.length > 0) {
    const ev = afterEvidenceFor(escalatedCaps);
    findings.push({
      ruleId: 'intent-drift-stealth-capability-escalation',
      severity: 'high',
      title: `${packageName} ${beforeVersion} -> ${afterVersion} (${semverJump}) escalates behavioral capabilities: ${escalatedCaps.join(', ')}`,
      description:
        `A ${semverJump} update of ${packageName} (${beforeVersion} -> ${afterVersion}) introduces ` +
        `high-risk capabilities not present in the previous version (${escalatedCaps.join(', ')}). ` +
        `Pure-computation or low-privilege packages rarely acquire shell execution, network egress, ` +
        `dynamic code evaluation, native binaries, or obfuscated payloads in a patch release.`,
      remediation:
        'Audit the exact upstream diff between the previous and target versions before upgrading. ' +
        'Confirm whether the added capability is documented in the release notes.',
      ecosystem,
      package: packageName,
      file,
      line,
      anchor: `${anchorBase}#capability-escalation`,
      cwes: ['CWE-506', 'CWE-1357'],
      evidence: {
        ecosystem,
        package: packageName,
        before_version: beforeVersion,
        after_version: afterVersion,
        semver_jump: semverJump,
        before_capabilities: [...beforeCaps].sort(),
        escalated_capabilities: escalatedCaps,
        max_entropy: input.afterCapabilities?.maxEntropy ?? 0,
        indicators: ev.map((item) => item.indicator).slice(0, 12),
      },
    });
  }

  // Rule 5: Registry host hijack, provenance attestation regression, or abrupt publisher change (HIGH).
  if (ecosystem !== 'github-actions') {
    const afterUrl = afterMeta?.resolvedUrl ?? delta?.after?.resolvedUrl ?? null;
    const afterHost = delta?.after?.sourceHost ?? extractHostFromUrl(afterUrl);
    const beforeUrl = beforeMeta?.resolvedUrl ?? delta?.before?.resolvedUrl ?? null;
    const beforeHost = delta?.before?.sourceHost ?? extractHostFromUrl(beforeUrl);

    const nonCanonicalAfter =
      afterUrl !== null && !isCanonicalSource(ecosystem, afterUrl, afterHost, allowedHosts);
    const switchedAwayFromCanonical =
      nonCanonicalAfter &&
      (!isUpgrade ||
        beforeUrl === null ||
        isCanonicalSource(ecosystem, beforeUrl, beforeHost, allowedHosts) ||
        beforeHost !== afterHost);

    const provenanceLost = beforeMeta?.hasProvenance === true && afterMeta?.hasProvenance === false;

    const beforePub = beforeMeta?.publisher ?? null;
    const afterPub = afterMeta?.publisher ?? null;
    const knownMaintainers = new Set(
      (beforeMeta?.maintainers ?? []).map((m) => m.trim().toLowerCase())
    );
    const publisherChanged =
      beforePub !== null &&
      afterPub !== null &&
      beforePub.toLowerCase() !== afterPub.toLowerCase() &&
      !knownMaintainers.has(afterPub.toLowerCase());

    if (switchedAwayFromCanonical || provenanceLost || publisherChanged) {
      const reasons: string[] = [];
      if (switchedAwayFromCanonical) {
        reasons.push(
          `resolved source moved to non-canonical host/URL (${afterHost ?? afterUrl ?? 'unknown'})`
        );
      }
      if (provenanceLost) {
        reasons.push(
          'SLSA/Sigstore provenance attestation present in prior version is now missing'
        );
      }
      if (publisherChanged) {
        reasons.push(`publisher changed unexpectedly from ${beforePub} to ${afterPub}`);
      }

      findings.push({
        ruleId: 'intent-drift-registry-or-provenance-regression',
        severity: 'high',
        title: `${packageName}@${afterVersion} has a registry, provenance, or publisher trust regression`,
        description:
          `${packageName}@${afterVersion} in ${file} regressed its supply-chain trust posture: ` +
          `${reasons.join('; ')}.`,
        remediation:
          'Verify the package tarball originates from the canonical registry (or an approved ' +
          'private mirror), confirm publisher identity, and require SLSA provenance where available.',
        ecosystem,
        package: packageName,
        file,
        line,
        anchor: `${anchorBase}#registry-provenance-regression`,
        cwes: ['CWE-829', 'CWE-1357'],
        evidence: {
          ecosystem,
          package: packageName,
          before_version: beforeVersion,
          after_version: afterVersion,
          before_url: beforeUrl,
          after_url: afterUrl,
          before_host: beforeHost,
          after_host: afterHost,
          before_provenance: beforeMeta?.hasProvenance ?? null,
          after_provenance: afterMeta?.hasProvenance ?? null,
          before_publisher: beforePub,
          after_publisher: afterPub,
          reasons,
        },
      });
    }
  }

  // Rule 6: GitHub Actions floating mutable tag, SHA downgrade, owner transfer, or unexpected SHA retargeting.
  if (ecosystem === 'github-actions' && delta !== undefined && delta.after?.action !== undefined) {
    const afterAct = delta.after.action;
    const beforeAct = delta.before?.action;
    const isOwnerTransfer = delta.actionOwnerChanged === true;
    const downgradedFromSha =
      beforeAct !== undefined && beforeAct.pinnedBySha && !afterAct.pinnedBySha;
    const isMutableRef = !afterAct.pinnedBySha;
    const isThirdParty = !trustedOwners.has(afterAct.owner.toLowerCase());
    const unexpectedShaChange =
      beforeAct !== undefined &&
      beforeAct.pinnedBySha &&
      afterAct.pinnedBySha &&
      beforeAct.ref.toLowerCase() !== afterAct.ref.toLowerCase() &&
      afterAct.versionComment === null;

    if (isOwnerTransfer) {
      findings.push({
        ruleId: 'intent-drift-action-floating-or-retargeted',
        severity: 'critical',
        title: `GitHub Action ${afterAct.repo} retargeted from owner ${delta.actionPreviousOwner ?? 'unknown'} to ${afterAct.owner}`,
        description:
          `Workflow ${file} changed action owner for ${afterAct.repo} from ` +
          `${delta.actionPreviousOwner ?? 'unknown'} to ${afterAct.owner} (@${afterAct.ref}). ` +
          `Silent action owner transfers or fork substitutions execute arbitrary code in CI with workflow secrets.`,
        remediation:
          'Verify whether this repository transfer is legitimate, audit the target commit SHA, ' +
          'and pin to an immutable 40-character commit SHA.',
        ecosystem,
        package: packageName,
        file,
        line: afterAct.line,
        anchor: `${anchorBase}#action-owner-retargeted`,
        cwes: ['CWE-829', 'CWE-1357'],
        evidence: {
          ecosystem,
          package: packageName,
          previous_owner: delta.actionPreviousOwner ?? null,
          new_owner: afterAct.owner,
          before_ref: beforeAct?.ref ?? null,
          after_ref: afterAct.ref,
          line: afterAct.line,
        },
      });
    } else if (downgradedFromSha) {
      findings.push({
        ruleId: 'intent-drift-action-floating-or-retargeted',
        severity: 'critical',
        title: `GitHub Action ${packageName} downgraded from immutable SHA pin to mutable ref @${afterAct.ref}`,
        description:
          `Workflow ${file} replaced commit SHA ${beforeAct.ref} with mutable ref @${afterAct.ref} ` +
          `(${afterAct.refKind}). Mutable tags and branches can be silently repointed by a compromised maintainer.`,
        remediation:
          'Restore a full 40-character immutable commit SHA pin with a trailing version comment.',
        ecosystem,
        package: packageName,
        file,
        line: afterAct.line,
        anchor: `${anchorBase}#action-sha-downgrade`,
        cwes: ['CWE-829', 'CWE-1357'],
        evidence: {
          ecosystem,
          package: packageName,
          before_ref: beforeAct.ref,
          after_ref: afterAct.ref,
          ref_kind: afterAct.refKind,
          line: afterAct.line,
        },
      });
    } else if (isMutableRef && (delta.kind === 'added' || delta.sourceChanged)) {
      findings.push({
        ruleId: 'intent-drift-action-floating-or-retargeted',
        severity: afterAct.refKind === 'branch_or_mutable' ? 'critical' : 'high',
        title: `GitHub Action ${packageName}@${afterAct.ref} uses a mutable ${afterAct.refKind.replaceAll('_', ' ')} instead of a 40-char SHA`,
        description:
          `Workflow ${file} ${delta.kind === 'added' ? 'introduces' : 'updates'} ` +
          `${isThirdParty ? 'third-party ' : ''}action ${packageName}@${afterAct.ref}. ` +
          `Floating tags and branch refs allow upstream tag force-pushes to inject malicious CI code.`,
        remediation:
          'Pin the action to a verified full 40-character commit SHA (for example `uses: owner/repo@<40-char-sha> # v1.2.3`).',
        ecosystem,
        package: packageName,
        file,
        line: afterAct.line,
        anchor: `${anchorBase}#action-mutable-ref`,
        cwes: ['CWE-829', 'CWE-1357'],
        evidence: {
          ecosystem,
          package: packageName,
          ref: afterAct.ref,
          ref_kind: afterAct.refKind,
          third_party: isThirdParty,
          delta_kind: delta.kind,
          line: afterAct.line,
        },
      });
    } else if (unexpectedShaChange) {
      findings.push({
        ruleId: 'intent-drift-action-floating-or-retargeted',
        severity: 'high',
        title: `GitHub Action ${packageName} retargeted commit SHA without a version tag comment`,
        description:
          `Workflow ${file} changed the pinned commit SHA for ${packageName} from ${beforeAct.ref} ` +
          `to ${afterAct.ref} without an accompanying version tag comment.`,
        remediation:
          'Verify that the new commit SHA matches an official signed release tag and document the tag in a trailing comment.',
        ecosystem,
        package: packageName,
        file,
        line: afterAct.line,
        anchor: `${anchorBase}#action-sha-retargeted`,
        cwes: ['CWE-829', 'CWE-1357'],
        evidence: {
          ecosystem,
          package: packageName,
          before_ref: beforeAct.ref,
          after_ref: afterAct.ref,
          line: afterAct.line,
        },
      });
    }
  }

  return findings;
}
