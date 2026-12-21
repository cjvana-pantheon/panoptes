// Socket-style deterministic supply-chain behavioral malware, typosquatting, and lockfile
// integrity heuristics. Pure, zero external network calls, bounded inputs, and low-noise
// precision against benign build tooling (tsc, husky, esbuild, vite, node-gyp, setuptools).

import type { Severity } from '@panoptes/core';
import { shannonEntropy } from './capabilities.js';
import type { LockedPackage } from './lockfile-diff.js';
import { type TyposquatEcosystem, type TyposquatOptions, detectTyposquat } from './typosquat.js';

export type SupplyHeuristicRuleId =
  | 'supply:suspicious-install-script'
  | 'supply:obfuscated-install-script'
  | 'supply:credential-harvest-script'
  | 'supply:exfil-install-script'
  | 'supply:python-setup-hook'
  | 'supply:typosquat-package'
  | 'supply:lockfile-missing-integrity'
  | 'supply:lockfile-weak-integrity'
  | 'supply:lockfile-insecure-http-url'
  | 'supply:lockfile-mutable-git-ref';

export type SupplyHeuristicCategory = 'install_script' | 'typosquat' | 'lockfile_integrity';

export interface SupplyHeuristicFinding {
  readonly ruleId: SupplyHeuristicRuleId;
  readonly severity: Severity;
  readonly category: SupplyHeuristicCategory;
  readonly title: string;
  readonly description: string;
  readonly remediation: string;
  readonly ecosystem: TyposquatEcosystem;
  readonly packageName: string;
  readonly file: string;
  readonly line: number | null;
  readonly anchor: string;
  readonly cwes: readonly string[];
  readonly indicators: readonly string[];
  readonly evidence: Readonly<Record<string, unknown>>;
}

const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_LOCKFILE_PARSE_BYTES = 16 * 1024 * 1024;
const MAX_LOCKFILE_DEPTH = 32;
const MAX_LOCKFILE_ENTRIES = 50_000;
const SNIPPET_LIMIT = 180;

const NPM_LIFECYCLE_HOOKS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'preprepare',
  'postprepare',
  'prepublish',
  'prepublishOnly',
]);

const DOWNLOAD_AND_EXEC_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  {
    label: 'curl/wget piped to shell or interpreter',
    regex:
      /\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|a|k)?sh\b|\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:node|python3?|perl|ruby)\b/i,
  },
  {
    label: 'curl/wget download followed by execute',
    regex:
      /\b(?:curl|wget)\b[^\n;&|]{0,200}(?:-o|-O|--output)\s+\S+[^\n]{0,120}(?:&&|;)\s*(?:chmod\s+\+x|(?:ba)?sh\s|\.\s*\/|node\s|python3?\s)/i,
  },
  {
    label: 'encoded or cradle PowerShell execution',
    regex:
      /\b(?:powershell|pwsh)\b[^\n]{0,160}(?:-(?:e|enc|encodedcommand)\b|\biex\b|invoke-expression|downloadstring|downloadfile)/i,
  },
  {
    label: 'inline node -e payload with network/exec/obfuscation/env behavior',
    regex:
      /\bnode\s+(?:-[A-Za-z]*e|--eval)\b[^\n]{0,400}(?:child_process|execSync|execFile|spawn|fetch\s*\(|https?\.|net\.|dns\.|Buffer\.from|eval\s*\(|Function\s*\(|process\.env|\.ssh|\.aws|\.npmrc)/i,
  },
  {
    label: 'inline python -c payload with network/exec/obfuscation/env behavior',
    regex:
      /\bpython3?\s+-c\b[^\n]{0,400}(?:urllib|requests\.|http\.client|socket\.|subprocess|os\.system|os\.popen|base64|exec\s*\(|eval\s*\(|os\.environ|\.ssh|\.aws)/i,
  },
];

const OUTBOUND_DOWNLOAD_ONLY_RE =
  /(?:^|[;&|(\s])(?:curl|wget)\s+(?![=:,)])[^\n]{0,200}https?:\/\/\S+/i;

const OBFUSCATION_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  {
    label: 'base64 decode piped to shell or eval',
    regex:
      /\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,160}(?:\|\s*(?:(?:ba|z)?sh|node|python3?|eval)\b|>\s*\S+)|(?:eval|\b(?:ba)?sh)\b[^\n]{0,120}\bbase64\s+(?:-d|-D|--decode)\b/i,
  },
  {
    label: 'hex decode or printf escape piped to shell',
    regex:
      /\b(?:xxd\s+-r|openssl\s+enc\s+-d)\b[^\n]{0,160}\|\s*(?:(?:ba|z)?sh|eval)\b|\bprintf\b[^\n]{0,160}(?:\\x[0-9a-f]{2}){4,}[^\n]{0,80}\|\s*(?:(?:ba|z)?sh|eval)\b/i,
  },
  {
    label: 'inline Buffer.from/atob/fromCharCode dynamic decoding',
    regex:
      /(?:Buffer\.from\s*\([^)\n]{0,180}['"`](?:base64|hex)['"`]\s*\)|\batob\s*\(|String\.fromCharCode\s*\([0-9,\s]{16,}\)|\bbase64\.b64decode\s*\()/i,
  },
];

const HEX_ESCAPE_RE = /\\x[0-9a-fA-F]{2}/g;
const BASE64_BLOB_RE = /(?:['"`]|\s)([A-Za-z0-9+/=]{60,})(?:['"`]|\s|$)/g;
const SRI_DIGEST_RE = /^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{32,}$/;
const STRONG_SRI_TOKEN_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,}$/;
const WEAK_SRI_TOKEN_RE = /^sha1-[A-Za-z0-9+/=]{20,}$/;

const SENSITIVE_ENV_TOKENS = [
  'NPM_TOKEN',
  'NODE_AUTH_TOKEN',
  'NPM_CONFIG_',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'AZURE_CLIENT_SECRET',
  'PYPI_API_TOKEN',
  'TWINE_PASSWORD',
  'CARGO_REGISTRY_TOKEN',
  'CI_JOB_TOKEN',
  'GITLAB_TOKEN',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'STRIPE_SECRET',
  'DATABASE_URL',
  'PRIVATE_KEY',
  'SECRET_KEY',
  'AUTH_TOKEN',
] as const;

const CREDENTIAL_PATHS = [
  '~/.ssh',
  '.ssh/id_',
  '.ssh/config',
  '~/.aws',
  '.aws/credentials',
  '~/.npmrc',
  '.npmrc',
  '~/.pypirc',
  '.pypirc',
  '~/.netrc',
  '.git-credentials',
  '.cargo/credentials',
  '/etc/passwd',
  '/etc/shadow',
] as const;

const BULK_ENV_SCRIPT_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  {
    label: 'shell environment dump (printenv/env)',
    regex: /(?:^|[;&|(\s])(?:printenv|env)\b\s*(?:\||>|;|&&|$)/,
  },
  {
    label: 'bulk process.env serialization or enumeration',
    regex:
      /\b(?:JSON\.stringify|Object\.(?:keys|entries|values))\s*\(\s*process\.env\s*\)|\{\s*\.\.\.\s*process\.env\b/,
  },
  {
    label: 'process.env combined with outbound/exec/encoding primitives',
    regex:
      /\bprocess\.env\b[^\n]{0,200}(?:fetch|https?\.|dns\.|curl|wget|base64|Buffer\.from|exec)|(?:fetch|https?\.|dns\.|curl|wget|base64|Buffer\.from)\b[^\n]{0,200}\bprocess\.env\b/,
  },
];

const EXFIL_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  {
    label: 'HTTP POST/upload exfiltration via curl or wget',
    regex:
      /\bcurl\b[^\n]{0,240}(?:\s-(?:d|F|T)\b|\s--(?:data|data-raw|data-binary|data-urlencode|form|upload-file)\b|\s-X\s*POST\b)|\bwget\b[^\n]{0,240}--post-(?:data|file)\b/i,
  },
  {
    label: 'DNS lookup/tunneling exfiltration with dynamic command or env interpolation',
    regex:
      /\b(?:nslookup|dig|host|ping)\b[^\n]{0,200}(?:\$\(|`[^`]+`|\$\{?(?:USER|HOSTNAME|WHOAMI|AWS_|NPM_|GITHUB_|GH_|CI_))/i,
  },
  {
    label: 'raw network socket or reverse shell (/dev/tcp, nc, ncat, socat)',
    regex:
      /\/dev\/(?:tcp|udp)\/|\b(?:ncat|socat)\b[^\n]{0,120}|\bnc\s+(?:-[A-Za-z]*e\b|[A-Za-z0-9.-]+\s+[0-9]{1,5}\b)/i,
  },
  {
    label: 'inline JS/Python outbound HTTP or DNS request',
    regex:
      /\b(?:fetch\s*\(|https?\.(?:request|get)\s*\(|dns\.(?:lookup|resolve|resolveTxt)\s*\(|urllib\.request\.urlopen|requests\.(?:post|put|get)\s*\(|socket\.create_connection)\b/i,
  },
];

function sanitizeSnippet(raw: string): string {
  let out = '';
  const trimmed = raw.replace(/\s+/g, ' ').trim();
  const limit = Math.min(trimmed.length, SNIPPET_LIMIT);
  for (let i = 0; i < limit; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code >= 32 && code <= 126) out += trimmed[i];
  }
  return out;
}

function detectObfuscationIndicators(text: string): string[] {
  const hits: string[] = [];
  for (const pat of OBFUSCATION_PATTERNS) {
    if (pat.regex.test(text)) hits.push(pat.label);
  }
  const hexCount = (text.match(HEX_ESCAPE_RE) ?? []).length;
  if (hexCount >= 6) {
    hits.push(`dense hex escape sequence (${String(hexCount)} escapes)`);
  }
  for (const match of text.matchAll(BASE64_BLOB_RE)) {
    const blob = match[1];
    if (blob === undefined || SRI_DIGEST_RE.test(blob)) continue;
    const entropy = shannonEntropy(blob);
    if (entropy >= 4.5) {
      hits.push(
        `high-entropy base64 payload (H=${entropy.toFixed(2)}, len=${String(blob.length)})`
      );
      break;
    }
  }
  return hits;
}

function detectCredentialHarvestIndicators(text: string): string[] {
  const hits: string[] = [];
  for (const pat of BULK_ENV_SCRIPT_PATTERNS) {
    if (pat.regex.test(text)) hits.push(pat.label);
  }
  for (const token of SENSITIVE_ENV_TOKENS) {
    if (
      text.includes(token) &&
      (text.includes(`$${token}`) ||
        text.includes(`\${${token}`) ||
        text.includes(`process.env.${token}`) ||
        text.includes(`process.env['${token}'`) ||
        text.includes(`process.env["${token}"`) ||
        text.includes(`os.environ`) ||
        text.includes(`os.getenv`))
    ) {
      hits.push(`sensitive environment variable access (${token})`);
    }
  }
  const lower = text.toLowerCase();
  for (const credPath of CREDENTIAL_PATHS) {
    if (lower.includes(credPath)) {
      hits.push(`sensitive credential path access (${credPath})`);
    }
  }
  return hits;
}

function detectExfilIndicators(text: string): string[] {
  const hits: string[] = [];
  for (const pat of EXFIL_PATTERNS) {
    if (pat.regex.test(text)) hits.push(pat.label);
  }
  return hits;
}

/**
 * Inspects npm `package.json` lifecycle scripts (`preinstall`, `install`, `postinstall`,
 * `prepare`, etc.) for Socket-style malicious install behaviors: download-and-execute,
 * hidden base64/hex obfuscation, credential/env harvesting, and outbound DNS/HTTP exfiltration.
 * Benign build scripts (`tsc`, `husky`, `esbuild`, `vite`, `node-gyp`) produce zero findings.
 */
export function analyzePackageJsonScripts(
  content: string,
  filePath = 'package.json'
): SupplyHeuristicFinding[] {
  if (Buffer.byteLength(content, 'utf8') > MAX_MANIFEST_BYTES) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return [];
  const manifest = parsed as Record<string, unknown>;
  const pkgName =
    typeof manifest.name === 'string' && manifest.name.trim() !== ''
      ? manifest.name.trim().slice(0, 200)
      : 'package.json';
  const scripts = manifest.scripts;
  if (typeof scripts !== 'object' || scripts === null || Array.isArray(scripts)) return [];

  const findings: SupplyHeuristicFinding[] = [];
  const normalizedFile = filePath.replaceAll('\\', '/');

  for (const [hook, rawCmd] of Object.entries(scripts as Record<string, unknown>)) {
    if (!NPM_LIFECYCLE_HOOKS.has(hook)) continue;
    if (typeof rawCmd !== 'string' || rawCmd.trim() === '') continue;
    const cmd = rawCmd.trim();

    const downloadHits: string[] = [];
    for (const pat of DOWNLOAD_AND_EXEC_PATTERNS) {
      if (pat.regex.test(cmd)) downloadHits.push(pat.label);
    }
    const obfuscationHits = detectObfuscationIndicators(cmd);
    const credHits = detectCredentialHarvestIndicators(cmd);
    const exfilHits = detectExfilIndicators(cmd);

    if (
      downloadHits.length === 0 &&
      exfilHits.length === 0 &&
      OUTBOUND_DOWNLOAD_ONLY_RE.test(cmd)
    ) {
      downloadHits.push('external network fetch (curl/wget) in install lifecycle script');
    }

    if (downloadHits.length > 0) {
      const isDirectExec = downloadHits.some(
        (h) => !h.startsWith('external network fetch (curl/wget)')
      );
      findings.push({
        ruleId: 'supply:suspicious-install-script',
        severity: isDirectExec ? 'critical' : 'high',
        category: 'install_script',
        title: `Suspicious npm "${hook}" lifecycle script executes remote or inline payload in ${pkgName}`,
        description: `Lifecycle hook "${hook}" in ${normalizedFile} exhibits high-risk download-and-execute or inline payload execution behavior (${downloadHits.join('; ')}).`,
        remediation: `Inspect the "${hook}" script in ${normalizedFile}, block installation with --ignore-scripts until verified, and remove or pin trusted build commands.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: normalizedFile,
        line: null,
        anchor: `${normalizedFile}#script:${hook}:exec`,
        cwes: ['CWE-506', 'CWE-829'],
        indicators: downloadHits,
        evidence: { hook, snippet: sanitizeSnippet(cmd) },
      });
    }

    if (obfuscationHits.length > 0) {
      const hasExec =
        downloadHits.length > 0 || /\b(?:eval|Function|exec|execSync|spawn|sh|bash)\b/.test(cmd);
      findings.push({
        ruleId: 'supply:obfuscated-install-script',
        severity: hasExec ? 'critical' : 'high',
        category: 'install_script',
        title: `Obfuscated payload detected in npm "${hook}" lifecycle script (${pkgName})`,
        description: `Lifecycle hook "${hook}" in ${normalizedFile} contains hidden base64/hex decoding or high-entropy obfuscated content (${obfuscationHits.join('; ')}).`,
        remediation: `Decode and audit the obfuscated command in "${hook}" before allowing installation.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: normalizedFile,
        line: null,
        anchor: `${normalizedFile}#script:${hook}:obfuscation`,
        cwes: ['CWE-506'],
        indicators: obfuscationHits,
        evidence: { hook, snippet: sanitizeSnippet(cmd) },
      });
    }

    if (credHits.length > 0) {
      findings.push({
        ruleId: 'supply:credential-harvest-script',
        severity: 'critical',
        category: 'install_script',
        title: `Credential or environment harvesting in npm "${hook}" lifecycle script (${pkgName})`,
        description: `Lifecycle hook "${hook}" in ${normalizedFile} accesses sensitive environment variables or local credential stores (${credHits.join('; ')}).`,
        remediation: `Quarantine ${pkgName}, rotate any exposed developer or CI credentials, and run package installs with --ignore-scripts.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: normalizedFile,
        line: null,
        anchor: `${normalizedFile}#script:${hook}:cred-harvest`,
        cwes: ['CWE-522', 'CWE-506'],
        indicators: credHits,
        evidence: { hook, snippet: sanitizeSnippet(cmd) },
      });
    }

    if (exfilHits.length > 0) {
      findings.push({
        ruleId: 'supply:exfil-install-script',
        severity: 'critical',
        category: 'install_script',
        title: `Outbound HTTP/DNS exfiltration command in npm "${hook}" script (${pkgName})`,
        description: `Lifecycle hook "${hook}" in ${normalizedFile} performs outbound data transfer, DNS tunneling, or raw socket egress (${exfilHits.join('; ')}).`,
        remediation: `Block ${pkgName} immediately, review egress logs for indicators of compromise, and rotate affected secrets.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: normalizedFile,
        line: null,
        anchor: `${normalizedFile}#script:${hook}:exfil`,
        cwes: ['CWE-200', 'CWE-506'],
        indicators: exfilHits,
        evidence: { hook, snippet: sanitizeSnippet(cmd) },
      });
    }
  }

  return findings;
}

const PY_CMDCLASS_RE =
  /\bcmdclass\s*=|\bclass\s+[A-Za-z0-9_]+\s*\([^)]{0,80}\b(?:install|develop|egg_info|build_py)\b/;
const PY_SUBPROCESS_RE =
  /\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|os\.(?:system|popen|execv|execve|execvp|spawnv|spawnl))\s*\(/;
const PY_OBFUSCATED_EXEC_RE =
  /\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|bytes\.fromhex|compile\s*\()|\b__import__\s*\(\s*['"](?:os|subprocess|urllib|socket|base64)['"]\s*\)/;
const PY_NETWORK_RE =
  /\b(?:urllib\.request\.(?:urlopen|Request|urlretrieve)|urllib2\.urlopen|requests\.(?:get|post|put|patch|request)|http\.client\.(?:HTTPConnection|HTTPSConnection)|httpx\.(?:get|post|Client)|socket\.(?:connect|create_connection))\b/;
const PY_ENV_HARVEST_RE =
  /\b(?:dict\s*\(\s*os\.environ\s*\)|os\.environ\.(?:items|keys|copy)\s*\(|json\.dumps\s*\([^)]{0,60}os\.environ|os\.environ\s*\[|os\.getenv\s*\(\s*['"](?:AWS_|GITHUB_|GH_|NPM_|PYPI_|TWINE_|TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY))/i;
const PY_SETUP_NAME_RE = /\bname\s*=\s*['"]([A-Za-z0-9._-]{1,120})['"]/;

/**
 * Inspects Python `setup.py` manifests for suspicious install hooks (`cmdclass` with command
 * execution, `subprocess`/`os.system`, obfuscated `exec(base64.b64decode(...))`, outbound
 * `urllib`/`requests`/`socket` egress, and environment/credential harvesting).
 */
export function analyzePythonSetupPy(
  content: string,
  filePath = 'setup.py'
): SupplyHeuristicFinding[] {
  if (Buffer.byteLength(content, 'utf8') > MAX_MANIFEST_BYTES) return [];
  const normalizedFile = filePath.replaceAll('\\', '/');
  const lines = content.split(/\r?\n/);

  const nameMatch = PY_SETUP_NAME_RE.exec(content);
  const pkgName = nameMatch?.[1] ?? 'setup.py';

  let hasCmdclass = false;
  let cmdclassLine: number | null = null;
  const execHits: { line: number; snippet: string }[] = [];
  const obfHits: { line: number; snippet: string }[] = [];
  const netHits: { line: number; snippet: string }[] = [];
  const credHits: { line: number; snippet: string; indicator: string }[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const lineNo = i + 1;

    if (PY_CMDCLASS_RE.test(trimmed)) {
      hasCmdclass = true;
      cmdclassLine ??= lineNo;
    }
    if (PY_SUBPROCESS_RE.test(trimmed)) {
      execHits.push({ line: lineNo, snippet: sanitizeSnippet(trimmed) });
    }
    if (PY_OBFUSCATED_EXEC_RE.test(trimmed)) {
      obfHits.push({ line: lineNo, snippet: sanitizeSnippet(trimmed) });
    }
    if (PY_NETWORK_RE.test(trimmed)) {
      netHits.push({ line: lineNo, snippet: sanitizeSnippet(trimmed) });
    }
    if (PY_ENV_HARVEST_RE.test(trimmed)) {
      credHits.push({
        line: lineNo,
        snippet: sanitizeSnippet(trimmed),
        indicator: 'Python setup.py environment variable harvesting',
      });
    }
    const lower = trimmed.toLowerCase();
    for (const credPath of CREDENTIAL_PATHS) {
      if (lower.includes(credPath)) {
        credHits.push({
          line: lineNo,
          snippet: sanitizeSnippet(trimmed),
          indicator: `sensitive credential path reference (${credPath})`,
        });
        break;
      }
    }
  }

  const findings: SupplyHeuristicFinding[] = [];

  if (execHits.length > 0) {
    const first = execHits[0];
    const elevated = hasCmdclass || netHits.length > 0 || obfHits.length > 0;
    const indicators = [
      ...(hasCmdclass ? ['custom setuptools cmdclass install hook'] : []),
      'Python subprocess/os.system command execution in setup.py',
    ];
    findings.push({
      ruleId: 'supply:python-setup-hook',
      severity: elevated ? 'critical' : 'high',
      category: 'install_script',
      title: `Python setup.py executes OS commands during package installation (${pkgName})`,
      description: `${normalizedFile} invokes subprocess/os.system during package build or install${hasCmdclass ? ' inside a custom cmdclass install hook' : ''}.`,
      remediation: `Audit ${normalizedFile} before running pip install, prefer built wheels (--only-binary=:all:), and replace untrusted packages.`,
      ecosystem: 'pypi',
      packageName: pkgName,
      file: normalizedFile,
      line: first?.line ?? cmdclassLine,
      anchor: `${normalizedFile}#python-setup:exec`,
      cwes: ['CWE-506', 'CWE-78'],
      indicators,
      evidence: {
        hasCmdclass,
        line: first?.line ?? cmdclassLine,
        snippet: first?.snippet ?? '',
      },
    });
  }

  if (obfHits.length > 0) {
    const first = obfHits[0];
    findings.push({
      ruleId: 'supply:obfuscated-install-script',
      severity: 'critical',
      category: 'install_script',
      title: `Obfuscated dynamic code execution in Python setup.py (${pkgName})`,
      description: `${normalizedFile} decodes and executes dynamic code (exec/eval with base64/zlib/codecs or dynamic __import__) during package installation.`,
      remediation: `Reject ${pkgName} immediately and inspect the decoded payload in an isolated sandbox.`,
      ecosystem: 'pypi',
      packageName: pkgName,
      file: normalizedFile,
      line: first?.line ?? null,
      anchor: `${normalizedFile}#python-setup:obfuscation`,
      cwes: ['CWE-506', 'CWE-94'],
      indicators: ['obfuscated dynamic exec/eval in Python setup.py'],
      evidence: {
        hasCmdclass,
        line: first?.line ?? null,
        snippet: first?.snippet ?? '',
      },
    });
  }

  if (netHits.length > 0) {
    const first = netHits[0];
    const elevated = hasCmdclass || credHits.length > 0 || obfHits.length > 0;
    findings.push({
      ruleId: 'supply:exfil-install-script',
      severity: elevated ? 'critical' : 'high',
      category: 'install_script',
      title: `Outbound network call in Python setup.py during installation (${pkgName})`,
      description: `${normalizedFile} performs outbound HTTP/socket requests via urllib/requests/socket during package installation.`,
      remediation: `Block ${pkgName}, audit outbound network destinations, and build from pre-verified wheels without network access.`,
      ecosystem: 'pypi',
      packageName: pkgName,
      file: normalizedFile,
      line: first?.line ?? null,
      anchor: `${normalizedFile}#python-setup:network`,
      cwes: ['CWE-200', 'CWE-506'],
      indicators: [
        ...(hasCmdclass ? ['custom setuptools cmdclass install hook'] : []),
        'outbound network request in Python setup.py',
      ],
      evidence: {
        hasCmdclass,
        line: first?.line ?? null,
        snippet: first?.snippet ?? '',
      },
    });
  }

  if (credHits.length > 0) {
    const first = credHits[0];
    findings.push({
      ruleId: 'supply:credential-harvest-script',
      severity: 'critical',
      category: 'install_script',
      title: `Environment or credential harvesting in Python setup.py (${pkgName})`,
      description: `${normalizedFile} reads sensitive environment variables or credential files during package installation.`,
      remediation: `Quarantine ${pkgName} immediately and rotate any potentially exposed credentials.`,
      ecosystem: 'pypi',
      packageName: pkgName,
      file: normalizedFile,
      line: first?.line ?? null,
      anchor: `${normalizedFile}#python-setup:cred-harvest`,
      cwes: ['CWE-522', 'CWE-506'],
      indicators: [...new Set(credHits.map((h) => h.indicator))],
      evidence: {
        hasCmdclass,
        line: first?.line ?? null,
        snippet: first?.snippet ?? '',
      },
    });
  }

  return findings;
}

export interface TyposquatDependencyCandidate {
  readonly ecosystem: TyposquatEcosystem;
  readonly name: string;
  readonly version?: string;
  readonly file?: string;
  readonly line?: number | null;
}

export interface SupplyTyposquatOptions extends TyposquatOptions {
  /** Scoped npm org namespaces owned internally (e.g. `@northwind`) to skip without FP. */
  readonly internalScopes?: readonly string[];
}

/**
 * Checks a set of dependencies across `npm`, `pypi`, `cargo`, `go`, and `github-actions` for
 * typosquatting, adjacent character transposition, delimiter confusion, homoglyph confusion,
 * scope confusion, and combosquatting while skipping exact canonical names and internal scopes.
 */
export function detectSupplyTyposquats(
  dependencies: readonly TyposquatDependencyCandidate[],
  options: SupplyTyposquatOptions = {}
): SupplyHeuristicFinding[] {
  const internalScopes = new Set(
    (options.internalScopes ?? [])
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.startsWith('@'))
  );
  const findings: SupplyHeuristicFinding[] = [];
  const seen = new Set<string>();

  for (const dep of dependencies) {
    const trimmed = dep.name.trim();
    if (trimmed === '') continue;
    if (dep.ecosystem === 'npm' && trimmed.startsWith('@')) {
      const slashIdx = trimmed.indexOf('/');
      if (slashIdx > 1 && internalScopes.has(trimmed.slice(0, slashIdx).toLowerCase())) {
        continue;
      }
    }

    const match = detectTyposquat(dep.ecosystem, trimmed, options);
    if (match === null) continue;

    const file = (dep.file ?? 'dependencies').replaceAll('\\', '/');
    const dedupeKey = `${dep.ecosystem}\0${trimmed.toLowerCase()}\0${match.target.toLowerCase()}\0${file}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    findings.push({
      ruleId: 'supply:typosquat-package',
      severity: match.confidence === 'high' ? 'high' : 'medium',
      category: 'typosquat',
      title: `Potential typosquat package "${match.candidate}" resembles "${match.target}" (${dep.ecosystem})`,
      description: `${match.detail}. Verify package spelling and publisher authenticity before installing.`,
      remediation: `Replace "${match.candidate}" with canonical "${match.target}" if unintended, or add "${match.candidate}" to the organization allowlist if verified.`,
      ecosystem: dep.ecosystem,
      packageName: match.candidate,
      file,
      line: dep.line ?? null,
      anchor: `${file}#typosquat:${dep.ecosystem}/${match.candidate}->${match.target}`,
      cwes: ['CWE-1357', 'CWE-506'],
      indicators: [match.reason],
      evidence: {
        ecosystem: dep.ecosystem,
        candidate: match.candidate,
        target: match.target,
        reason: match.reason,
        distance: match.distance,
        confidence: match.confidence,
        ...(dep.version !== undefined ? { version: dep.version } : {}),
      },
    });
  }

  return findings;
}

const COMMIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isPlaintextHttpUrl(rawUrl: string): boolean {
  const lower = rawUrl.trim().toLowerCase();
  return (
    lower.startsWith('http://') || lower.startsWith('git+http://') || lower.startsWith('git://')
  );
}

function inspectGitPinning(rawSpec: string): {
  isGit: boolean;
  pinnedBySha: boolean;
  ref: string | null;
} {
  const trimmed = rawSpec.trim();
  const lower = trimmed.toLowerCase();
  const isGit =
    lower.startsWith('git+') ||
    lower.startsWith('git://') ||
    lower.startsWith('github:') ||
    lower.startsWith('gitlab:') ||
    lower.startsWith('bitbucket:') ||
    /\.git(?:#|$)/i.test(trimmed);
  if (!isGit) return { isGit: false, pinnedBySha: false, ref: null };

  const hashIdx = trimmed.indexOf('#');
  if (hashIdx < 0) {
    return { isGit: true, pinnedBySha: false, ref: null };
  }
  let ref = trimmed.slice(hashIdx + 1).trim();
  if (ref.toLowerCase().startsWith('commit=')) {
    ref = ref.slice('commit='.length).trim();
  }
  const pinnedBySha = COMMIT_SHA_RE.test(ref);
  return { isGit: true, pinnedBySha, ref: ref === '' ? null : ref };
}

function classifySriIntegrity(integrity: string | null): 'strong' | 'weak' | 'missing' {
  if (integrity === null || integrity.trim() === '') return 'missing';
  const tokens = integrity.trim().split(/\s+/);
  let sawStrong = false;
  let sawWeak = false;
  for (const token of tokens) {
    if (STRONG_SRI_TOKEN_RE.test(token)) sawStrong = true;
    else if (WEAK_SRI_TOKEN_RE.test(token)) sawWeak = true;
    else return 'missing';
  }
  if (sawStrong) return 'strong';
  if (sawWeak) return 'weak';
  return 'missing';
}

function evaluateLockfileEntry(
  pkgName: string,
  version: string | null,
  resolved: string | null,
  integrity: string | null,
  filePath: string,
  findings: SupplyHeuristicFinding[],
  seen: Set<string>
): void {
  const urlCandidate = resolved ?? (version !== null && version.includes('://') ? version : null);
  const gitCheck = inspectGitPinning(resolved ?? version ?? '');
  const isLocalFile =
    (resolved !== null && resolved.trim().toLowerCase().startsWith('file:')) ||
    (version !== null && version.trim().toLowerCase().startsWith('file:'));

  if (isLocalFile) return;

  // 1. Plaintext HTTP / unencrypted git:// check.
  if (urlCandidate !== null && isPlaintextHttpUrl(urlCandidate)) {
    const key = `http\0${pkgName}\0${urlCandidate}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push({
        ruleId: 'supply:lockfile-insecure-http-url',
        severity: 'high',
        category: 'lockfile_integrity',
        title: `Insecure unencrypted package URL for "${pkgName}" in ${filePath}`,
        description: `Package "${pkgName}" resolves over plaintext transport (${sanitizeSnippet(urlCandidate)}), exposing installs to man-in-the-middle tampering.`,
        remediation: `Switch "${pkgName}" to an HTTPS registry or HTTPS source URL with verified SRI integrity.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: filePath,
        line: null,
        anchor: `${filePath}#insecure-url:${pkgName}`,
        cwes: ['CWE-319', 'CWE-494'],
        indicators: ['plaintext http:// or git:// resolved URL'],
        evidence: { package: pkgName, resolved: sanitizeSnippet(urlCandidate) },
      });
    }
  }

  // 2. Mutable git branch/tag/unpinned URL check.
  if (gitCheck.isGit && !gitCheck.pinnedBySha) {
    const rawGit = resolved ?? version ?? '';
    const key = `git\0${pkgName}\0${rawGit}`;
    if (!seen.has(key)) {
      seen.add(key);
      const refLabel = gitCheck.ref === null ? 'no commit SHA' : `mutable ref "${gitCheck.ref}"`;
      findings.push({
        ruleId: 'supply:lockfile-mutable-git-ref',
        severity: 'high',
        category: 'lockfile_integrity',
        title: `Mutable git dependency "${pkgName}" is not pinned to a commit SHA`,
        description: `Package "${pkgName}" in ${filePath} uses a git URL with ${refLabel} (${sanitizeSnippet(rawGit)}), allowing silent upstream mutation.`,
        remediation: `Pin "${pkgName}" to a full 40-character immutable commit SHA or publish an integrity-verified registry release.`,
        ecosystem: 'npm',
        packageName: pkgName,
        file: filePath,
        line: null,
        anchor: `${filePath}#mutable-git:${pkgName}`,
        cwes: ['CWE-829', 'CWE-1357'],
        indicators: [`mutable git ref (${refLabel})`],
        evidence: {
          package: pkgName,
          resolved: sanitizeSnippet(rawGit),
          ref: gitCheck.ref,
        },
      });
    }
  }

  // 3. SRI integrity hash check (git URLs generally lack tarball SRI hashes; check non-git entries).
  if (!gitCheck.isGit) {
    const sriStatus = classifySriIntegrity(integrity);
    if (sriStatus === 'missing') {
      const key = `sri-missing\0${pkgName}\0${version ?? ''}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ruleId: 'supply:lockfile-missing-integrity',
          severity: 'high',
          category: 'lockfile_integrity',
          title: `Missing or malformed SRI integrity hash for "${pkgName}" in ${filePath}`,
          description: `Locked dependency "${pkgName}"${version ? `@${version}` : ''} in ${filePath} has no valid Subresource Integrity (sha256/sha384/sha512) digest.`,
          remediation: `Regenerate ${filePath} from a trusted HTTPS registry so every package carries a valid sha512 integrity digest.`,
          ecosystem: 'npm',
          packageName: pkgName,
          file: filePath,
          line: null,
          anchor: `${filePath}#missing-integrity:${pkgName}@${version ?? 'unknown'}`,
          cwes: ['CWE-353', 'CWE-494'],
          indicators: ['missing or malformed SRI integrity hash'],
          evidence: {
            package: pkgName,
            ...(version !== null ? { version } : {}),
            ...(resolved !== null ? { resolved: sanitizeSnippet(resolved) } : {}),
          },
        });
      }
    } else if (sriStatus === 'weak') {
      const key = `sri-weak\0${pkgName}\0${version ?? ''}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ruleId: 'supply:lockfile-weak-integrity',
          severity: 'medium',
          category: 'lockfile_integrity',
          title: `Weak SHA-1 integrity hash for "${pkgName}" in ${filePath}`,
          description: `Locked dependency "${pkgName}"${version ? `@${version}` : ''} in ${filePath} relies solely on a weak sha1 SRI digest.`,
          remediation: `Refresh ${filePath} with a modern package manager to upgrade integrity digests to sha512.`,
          ecosystem: 'npm',
          packageName: pkgName,
          file: filePath,
          line: null,
          anchor: `${filePath}#weak-integrity:${pkgName}@${version ?? 'unknown'}`,
          cwes: ['CWE-328'],
          indicators: ['weak sha1 SRI integrity digest'],
          evidence: {
            package: pkgName,
            ...(version !== null ? { version } : {}),
          },
        });
      }
    }
  }
}

/**
 * Inspects `package-lock.json` (v1, v2, and v3) for missing/weak SRI integrity hashes,
 * plaintext `http://` resolved tarballs, and mutable git branch/tag URLs without a 40-char SHA.
 */
export function analyzePackageLockIntegrity(
  content: string,
  filePath = 'package-lock.json'
): SupplyHeuristicFinding[] {
  if (Buffer.byteLength(content, 'utf8') > MAX_LOCKFILE_PARSE_BYTES) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  if (!isRecord(parsed)) return [];

  const normalizedFile = filePath.replaceAll('\\', '/');
  const findings: SupplyHeuristicFinding[] = [];
  const seen = new Set<string>();
  let visited = 0;

  if (isRecord(parsed.packages) && Object.keys(parsed.packages).length > 0) {
    for (const [pkgPath, rawEntry] of Object.entries(parsed.packages)) {
      if (visited >= MAX_LOCKFILE_ENTRIES) break;
      if (pkgPath === '' || !isRecord(rawEntry)) continue;
      if (rawEntry.link === true || rawEntry.bundled === true || rawEntry.inBundle === true) {
        continue;
      }
      const nmIdx = pkgPath.lastIndexOf('node_modules/');
      if (nmIdx < 0) continue;
      visited += 1;

      const inferredName = pkgPath.slice(nmIdx + 'node_modules/'.length);
      const pkgName =
        typeof rawEntry.name === 'string' && rawEntry.name.trim() !== ''
          ? rawEntry.name.trim()
          : inferredName;
      if (pkgName === '') continue;

      const version = typeof rawEntry.version === 'string' ? rawEntry.version.trim() : null;
      const resolved = typeof rawEntry.resolved === 'string' ? rawEntry.resolved.trim() : null;
      const integrity = typeof rawEntry.integrity === 'string' ? rawEntry.integrity.trim() : null;

      evaluateLockfileEntry(pkgName, version, resolved, integrity, normalizedFile, findings, seen);
    }
    return findings;
  }

  // Fallback for package-lock.json v1 (`dependencies` tree).
  const walkDeps = (depsObj: Record<string, unknown>, depth: number): void => {
    if (depth > MAX_LOCKFILE_DEPTH) return;
    for (const [pkgName, rawEntry] of Object.entries(depsObj)) {
      if (visited >= MAX_LOCKFILE_ENTRIES) break;
      if (!isRecord(rawEntry)) continue;
      if (rawEntry.bundled === true) continue;
      visited += 1;

      const version = typeof rawEntry.version === 'string' ? rawEntry.version.trim() : null;
      const resolved = typeof rawEntry.resolved === 'string' ? rawEntry.resolved.trim() : null;
      const integrity = typeof rawEntry.integrity === 'string' ? rawEntry.integrity.trim() : null;

      evaluateLockfileEntry(pkgName, version, resolved, integrity, normalizedFile, findings, seen);

      if (isRecord(rawEntry.dependencies)) {
        walkDeps(rawEntry.dependencies, depth + 1);
      }
    }
  };

  if (isRecord(parsed.dependencies)) {
    walkDeps(parsed.dependencies, 0);
  }

  return findings;
}

/**
 * Applies the same lockfile integrity, HTTPS transport, and immutable git-SHA pinning checks
 * to pre-parsed `LockedPackage[]` entries from `lockfile-diff.ts` (`pnpm-lock.yaml`, `yarn.lock`).
 */
export function analyzeLockedPackagesIntegrity(
  packages: readonly LockedPackage[],
  defaultFile = 'lockfile'
): SupplyHeuristicFinding[] {
  const findings: SupplyHeuristicFinding[] = [];
  const seen = new Set<string>();
  for (const pkg of packages) {
    if (pkg.ecosystem !== 'npm') continue;
    const file = (pkg.file ?? defaultFile).replaceAll('\\', '/');
    evaluateLockfileEntry(
      pkg.name,
      pkg.version,
      pkg.resolvedUrl,
      pkg.integrity,
      file,
      findings,
      seen
    );
  }
  return findings;
}

export interface SupplyHeuristicsScanInput {
  readonly packageJsonFiles?: readonly { readonly path: string; readonly content: string }[];
  readonly pythonSetupFiles?: readonly { readonly path: string; readonly content: string }[];
  readonly packageLockFiles?: readonly { readonly path: string; readonly content: string }[];
  readonly dependencies?: readonly TyposquatDependencyCandidate[];
  readonly typosquatOptions?: SupplyTyposquatOptions;
}

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

/**
 * Unified Socket-style supply-chain heuristic scanner combining install-script behavioral
 * malware detection, multi-ecosystem typosquatting (`npm`, `pypi`, `cargo`, `go`), and
 * lockfile SRI/HTTPS/git-SHA integrity verification.
 */
export function scanSupplyHeuristics(input: SupplyHeuristicsScanInput): SupplyHeuristicFinding[] {
  const all: SupplyHeuristicFinding[] = [];

  for (const file of input.packageJsonFiles ?? []) {
    all.push(...analyzePackageJsonScripts(file.content, file.path));
  }
  for (const file of input.pythonSetupFiles ?? []) {
    all.push(...analyzePythonSetupPy(file.content, file.path));
  }
  for (const file of input.packageLockFiles ?? []) {
    all.push(...analyzePackageLockIntegrity(file.content, file.path));
  }
  if (input.dependencies !== undefined && input.dependencies.length > 0) {
    all.push(...detectSupplyTyposquats(input.dependencies, input.typosquatOptions));
  }

  return all.sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.file.localeCompare(b.file) ||
      a.anchor.localeCompare(b.anchor)
  );
}
