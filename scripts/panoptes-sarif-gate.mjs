/**
 * Panoptes unified SARIF 2.1.0 normalizer, secret redactor, and PR severity gate.
 * Pure Node.js 24 ESM with zero third-party runtime dependencies so it executes
 * standalone inside reusable GitHub Actions (`uses: eventools-io/panoptes@v1`).
 */
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { isCommand } from './entrypoint.mjs';
import {
  describeLicenseGate,
  filterFindingsByChangedFiles,
  formatPrMarkdownReport,
  resolveDeterministicFixHint,
  resolveGitChangedFiles,
  validateGitDiffRef,
} from './panoptes-pr-gate.mjs';

export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const TOOL_NAME = 'Panoptes Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';

export const SUPPORTED_ENGINES = [
  'opengrep',
  'gitleaks',
  'kingfisher',
  'trivy',
  'osv-scanner',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'intent-drift',
  'hndl-pqc',
  'attack-delta',
];

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const FAIL_ON_LEVELS = ['critical', 'high', 'medium', 'low', 'none'];

const SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SARIF_SECURITY_SCORE = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
};

const ACTIONLINT_MEDIUM_KINDS = new Set([
  'credentials',
  'expression',
  'permissions',
  'syntax-check',
  'events',
]);

const ENGINE_ALIASES = {
  opengrep: 'opengrep',
  semgrep: 'opengrep',
  gitleaks: 'gitleaks',
  kingfisher: 'kingfisher',
  trivy: 'trivy',
  osv: 'osv-scanner',
  osv_scanner: 'osv-scanner',
  'osv-scanner': 'osv-scanner',
  zizmor: 'zizmor',
  actionlint: 'actionlint',
  pqc: 'pqc',
  'agent-guard': 'agent-guard',
  agent_guard: 'agent-guard',
  'auth-parity': 'auth-parity',
  auth_parity: 'auth-parity',
  'intent-drift': 'intent-drift',
  intent_drift: 'intent-drift',
  'hndl-pqc': 'hndl-pqc',
  hndl_pqc: 'hndl-pqc',
  'pqc-hndl': 'hndl-pqc',
  hndl: 'hndl-pqc',
  'attack-delta': 'attack-delta',
  attack_delta: 'attack-delta',
};

const SECRET_TEXT_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  /\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
  /([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)([^/\s@]+)(@)/gi,
  /\b((?:api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret)\s*[:=]\s*["']?)([^\s"',;}{]{8,})(["']?)/gi,
];

const CRITICAL_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /^(?:ghp|gho|ghu|ghs|ghr)_/,
  /^github_pat_/,
  /^(?:AKIA|ASIA)[0-9A-Z]{16}$/,
  /^(?:sk_live_|rk_live_|sk-ant-|sk-or-v1-|sk-proj-)/,
  /^xox[bp]-/,
];

/**
 * Strip control characters and redact credential-like substrings from freeform text.
 */
export function redactSecretsInText(value) {
  if (typeof value !== 'string' || value.length === 0) return '';
  let text = value.replace(/\r\n?/g, '\n');
  // Remove ASCII control characters except newline and tab.
  let cleaned = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 9 || code === 10 || (code >= 32 && code !== 127)) {
      cleaned += text[i];
    }
  }
  text = cleaned;
  text = text.replace(SECRET_TEXT_PATTERNS[0], '[REDACTED_PRIVATE_KEY]');
  for (let i = 1; i <= 8; i += 1) {
    text = text.replace(SECRET_TEXT_PATTERNS[i], '[REDACTED]');
  }
  text = text.replace(SECRET_TEXT_PATTERNS[9], '$1[REDACTED]');
  text = text.replace(SECRET_TEXT_PATTERNS[10], '$1[REDACTED]$3');
  text = text.replace(SECRET_TEXT_PATTERNS[11], '$1[REDACTED]$3');
  return text.trim();
}

/**
 * Sanitize untrusted freeform text for safe inclusion inside Markdown prose and table cells.
 * Redacts credentials, collapses line breaks/control chars, escapes HTML tags, and escapes
 * Markdown syntax (links, images, tables, emphasis, and code spans).
 */
export function sanitizeMarkdownText(value, maxLen = 200) {
  const redacted = redactSecretsInText(String(value ?? ''));
  if (!redacted) return '';
  const singleLine = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const bounded =
    singleLine.length > maxLen ? `${singleLine.slice(0, Math.max(1, maxLen - 3))}...` : singleLine;
  return bounded
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('\\', '\\\\')
    .replaceAll('`', '\\`')
    .replaceAll('|', '\\|')
    .replaceAll('[', '\\[')
    .replaceAll(']', '\\]')
    .replaceAll('(', '\\(')
    .replaceAll(')', '\\)')
    .replaceAll('*', '\\*')
    .replaceAll('_', '\\_')
    .replaceAll('~', '\\~')
    .replaceAll('!', '\\!');
}

/**
 * Sanitize an untrusted identifier or path for safe inclusion inside an inline Markdown code span.
 * Removes line breaks and backticks so the code span cannot be broken out of, escapes pipes for
 * GFM tables, and neutralizes HTML angle brackets.
 */
export function sanitizeMarkdownCodeSpan(value, maxLen = 160) {
  const redacted = redactSecretsInText(String(value ?? ''));
  if (!redacted) return '';
  const singleLine = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const bounded =
    singleLine.length > maxLen ? `${singleLine.slice(0, Math.max(1, maxLen - 3))}...` : singleLine;
  return bounded
    .replaceAll('`', "'")
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('|', '\\|');
}

/**
 * Sanitize a single-line plain ASCII summary fragment (for terminal tables and diagnostics).
 */
function sanitizePlainInline(value, maxLen = 160) {
  const redacted = redactSecretsInText(String(value ?? ''));
  if (!redacted) return '';
  const singleLine = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return singleLine.length > maxLen
    ? `${singleLine.slice(0, Math.max(1, maxLen - 3))}...`
    : singleLine;
}

/**
 * Convert a raw secret match into a safe, non-reversible summary.
 * Retains at most the first 4 characters and never more than 25% of total length.
 */
export function redactSecretValue(secret) {
  const raw = typeof secret === 'string' ? secret : '';
  const chars = [...raw];
  const length = chars.length;
  const keep = Math.min(4, Math.floor(length / 4));
  const prefix = keep > 0 ? chars.slice(0, keep).join('') : '';
  const sha256 = createHash('sha256').update(raw, 'utf8').digest('hex');
  return {
    prefix,
    length,
    digest12: sha256.slice(0, 12),
    sha256,
    label: prefix
      ? `${prefix}... (len ${length}, sha256:${sha256.slice(0, 12)})`
      : `(len ${length}, sha256:${sha256.slice(0, 12)})`,
  };
}

function secretSeverity(ruleId, rawSecret) {
  const lowerRule = String(ruleId || '').toLowerCase();
  if (
    lowerRule.includes('private-key') ||
    lowerRule.includes('private_key') ||
    lowerRule.includes('aws-access') ||
    lowerRule.includes('stripe') ||
    lowerRule.includes('github-pat') ||
    lowerRule.includes('github_pat')
  ) {
    return 'critical';
  }
  if (typeof rawSecret === 'string' && CRITICAL_SECRET_PATTERNS.some((re) => re.test(rawSecret))) {
    return 'critical';
  }
  return 'high';
}

export function normalizeEngineName(name) {
  const key = String(name || '')
    .trim()
    .toLowerCase();
  return Object.hasOwn(ENGINE_ALIASES, key) ? ENGINE_ALIASES[key] : null;
}

export function normalizeSeverity(raw, fallback = 'medium') {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    if (raw >= 9.0) return 'critical';
    if (raw >= 7.0) return 'high';
    if (raw >= 4.0) return 'medium';
    if (raw > 0) return 'low';
    return 'info';
  }
  const text = String(raw || '')
    .trim()
    .toLowerCase();
  if (!text) return fallback;
  const asNum = Number(text);
  if (Number.isFinite(asNum) && /^\d+(?:\.\d+)?$/.test(text)) {
    return normalizeSeverity(asNum, fallback);
  }
  if (text === 'critical' || text === 'crit') return 'critical';
  if (text === 'high' || text === 'error' || text === 'err') return 'high';
  if (
    text === 'medium' ||
    text === 'moderate' ||
    text === 'med' ||
    text === 'warning' ||
    text === 'warn'
  ) {
    return 'medium';
  }
  if (text === 'low' || text === 'note' || text === 'minor') return 'low';
  if (text === 'info' || text === 'informational' || text === 'none' || text === 'unknown') {
    return 'info';
  }
  return fallback;
}

function sanitizeRuleSegment(raw) {
  const clean = String(raw || '')
    .trim()
    .replace(/[^A-Za-z0-9_@:+#./~-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 140);
  return clean || 'finding';
}

function formatRuleId(namespace, rawRule) {
  const segment = sanitizeRuleSegment(rawRule);
  if (segment.startsWith(`${namespace}:`) || segment.startsWith('panoptes-')) {
    return segment.slice(0, 180);
  }
  return `${namespace}:${segment}`.slice(0, 180);
}

/**
 * Normalize any tool path into a safe workspace-relative POSIX URI accepted by
 * both GitHub Code Scanning and Panoptes SARIF intake.
 */
export function normalizeRelativePath(rawPath, rootDir = '') {
  if (typeof rawPath !== 'string' || rawPath.trim() === '') return 'repository';
  let candidate = rawPath.trim().toWellFormed().replaceAll('\\', '/');
  if (candidate.startsWith('file://')) {
    try {
      candidate = decodeURIComponent(new URL(candidate).pathname);
    } catch {
      candidate = candidate.slice('file://'.length);
    }
  }
  const normalizedRoot = rootDir ? rootDir.replaceAll('\\', '/').replace(/\/+$/, '') : '';
  if (normalizedRoot && candidate.startsWith(`${normalizedRoot}/`)) {
    candidate = candidate.slice(normalizedRoot.length + 1);
  } else if (candidate.startsWith('/work/')) {
    candidate = candidate.slice('/work/'.length);
  } else if (candidate.startsWith('/')) {
    candidate = candidate.replace(/^\/+/, '');
  }
  candidate = posix.normalize(candidate).replace(/^\.\//, '');
  if (!candidate || candidate === '.' || candidate === '..' || candidate.startsWith('../')) {
    return 'repository';
  }
  const safeSegments = candidate
    .split('/')
    .map((seg) => seg.trim().replace(/[\p{Cc}\p{Cf}<>%?#:\\]/gu, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  if (safeSegments.length === 0) return 'repository';
  return safeSegments.join('/').slice(0, 700);
}

function positiveLine(value) {
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 && num <= 2147483647 ? num : 1;
}

function optionalColumn(value) {
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 && num <= 2147483647 ? num : undefined;
}

function boundText(text, max = 4000) {
  const safe = redactSecretsInText(text);
  return safe.length > max ? `${safe.slice(0, max - 3)}...` : safe;
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseOpengrep(report, rootDir, namespace = 'opengrep') {
  if (!isObject(report) || !Array.isArray(report.results)) return [];
  const findings = [];
  for (const item of report.results) {
    if (!isObject(item) || typeof item.check_id !== 'string') continue;
    const extra = isObject(item.extra) ? item.extra : {};
    if (extra.is_ignored === true) continue;
    const start = isObject(item.start) ? item.start : {};
    const end = isObject(item.end) ? item.end : {};
    const meta = isObject(extra.metadata) ? extra.metadata : {};
    const path = normalizeRelativePath(item.path, rootDir);
    const startLine = positiveLine(start.line);
    const endLine = Math.max(startLine, positiveLine(end.line ?? startLine));
    const startColumn = optionalColumn(start.col);
    const ruleId = formatRuleId(namespace, item.check_id);
    const severity = normalizeSeverity(extra.severity, 'medium');
    const message = boundText(
      typeof extra.message === 'string' && extra.message.trim()
        ? extra.message
        : `Static check ${ruleId} matched in ${path}.`
    );
    const remediation =
      typeof meta.remediation === 'string' && meta.remediation.trim()
        ? boundText(meta.remediation)
        : undefined;
    findings.push({
      engine: namespace,
      ruleId,
      severity,
      path,
      startLine,
      endLine,
      ...(startColumn !== undefined ? { startColumn } : {}),
      title: boundText(`${ruleId} in ${path}`, 240),
      message,
      ...(remediation ? { remediation } : {}),
    });
  }
  return findings;
}

function parseGitleaks(report, rootDir) {
  const entries = Array.isArray(report)
    ? report
    : isObject(report) && Array.isArray(report.findings)
      ? report.findings
      : [];
  const findings = [];
  for (const item of entries) {
    if (!isObject(item) || typeof item.RuleID !== 'string') continue;
    const path = normalizeRelativePath(item.File, rootDir);
    const startLine = positiveLine(item.StartLine);
    const endLine = Math.max(startLine, positiveLine(item.EndLine ?? startLine));
    const startColumn = optionalColumn(item.StartColumn);
    const rawSecret =
      typeof item.Secret === 'string'
        ? item.Secret
        : typeof item.Match === 'string'
          ? item.Match
          : '';
    const redacted = redactSecretValue(rawSecret);
    const ruleId = formatRuleId('gitleaks', item.RuleID);
    const severity = secretSeverity(item.RuleID, rawSecret);
    const desc =
      typeof item.Description === 'string' && item.Description.trim()
        ? boundText(item.Description, 240)
        : `Secret matched rule ${item.RuleID}`;
    findings.push({
      engine: 'gitleaks',
      ruleId,
      severity,
      path,
      startLine,
      endLine,
      ...(startColumn !== undefined ? { startColumn } : {}),
      title: boundText(`Secret detected (${item.RuleID}) in ${path}`, 240),
      message: `${desc}. Redacted secret fingerprint: ${redacted.label}. Revoke and rotate the credential.`,
      remediation:
        'Revoke and rotate the exposed credential at its provider, remove it from git history, and inject it from a secret store.',
      dedupKey: `secret:${path}:${startLine}:${redacted.digest12}`,
    });
  }
  return findings;
}

function parseKingfisher(report, rootDir) {
  let entries = [];
  if (Array.isArray(report)) entries = report;
  else if (isObject(report)) {
    if (Array.isArray(report.findings)) entries = report.findings;
    else if (Array.isArray(report.results)) entries = report.results;
    else if (Array.isArray(report.matches)) entries = report.matches;
  }
  const findings = [];
  for (const item of entries) {
    if (!isObject(item)) continue;
    const ruleObj = isObject(item.rule) ? item.rule : {};
    const findingObj = isObject(item.finding) ? item.finding : {};
    const rawRule = ruleObj.id ?? item.rule_id;
    const rawPath = findingObj.path ?? item.path ?? item.file;
    const rawSecret = findingObj.secret ?? item.secret ?? item.match ?? '';
    if (typeof rawRule !== 'string' || typeof rawPath !== 'string') continue;
    const path = normalizeRelativePath(rawPath, rootDir);
    const startLine = positiveLine(findingObj.line ?? item.start_line ?? item.line);
    const endLine = Math.max(
      startLine,
      positiveLine(findingObj.end_line ?? item.end_line ?? startLine)
    );
    const redacted = redactSecretValue(String(rawSecret));
    const ruleId = formatRuleId('kingfisher', rawRule);
    const severity = secretSeverity(rawRule, String(rawSecret));
    const ruleName = boundText(String(ruleObj.name ?? item.rule_name ?? rawRule), 200);
    findings.push({
      engine: 'kingfisher',
      ruleId,
      severity,
      path,
      startLine,
      endLine,
      title: boundText(`Secret detected (${rawRule}) in ${path}`, 240),
      message: `Kingfisher rule ${ruleName} matched a secret candidate. Redacted secret fingerprint: ${redacted.label}.`,
      remediation:
        'Revoke and rotate the credential where it was issued, purge it from version control, and supply it via mounted secret files.',
      dedupKey: `secret:${path}:${startLine}:${redacted.digest12}`,
    });
  }
  return findings;
}

function parseTrivy(report, rootDir) {
  if (!isObject(report) || !Array.isArray(report.Results)) return [];
  const findings = [];
  for (const result of report.Results) {
    if (!isObject(result) || typeof result.Target !== 'string') continue;
    const path = normalizeRelativePath(result.Target, rootDir);
    if (Array.isArray(result.Vulnerabilities)) {
      for (const vuln of result.Vulnerabilities) {
        if (!isObject(vuln) || typeof vuln.VulnerabilityID !== 'string') continue;
        const pkg = typeof vuln.PkgName === 'string' ? vuln.PkgName : 'package';
        const installed =
          typeof vuln.InstalledVersion === 'string' ? vuln.InstalledVersion : 'unknown';
        const fixed =
          typeof vuln.FixedVersion === 'string' && vuln.FixedVersion ? vuln.FixedVersion : null;
        const ruleId = formatRuleId('trivy_vuln', vuln.VulnerabilityID);
        const severity = normalizeSeverity(vuln.Severity, 'medium');
        const detail =
          vuln.Title ||
          vuln.Description ||
          `Vulnerability ${vuln.VulnerabilityID} in ${pkg}@${installed}.`;
        findings.push({
          engine: 'trivy',
          ruleId,
          severity,
          path,
          startLine: 1,
          endLine: 1,
          title: boundText(`${vuln.VulnerabilityID} in ${pkg}@${installed}`, 240),
          message: boundText(`${vuln.VulnerabilityID} affecting ${pkg}@${installed}: ${detail}`),
          remediation: fixed
            ? boundText(`Upgrade ${pkg} from ${installed} to ${fixed} or later.`)
            : boundText(
                `Review ${vuln.VulnerabilityID} in ${pkg}@${installed} and apply upstream mitigations.`
              ),
          dedupKey: `trivy_vuln:${path}:${pkg}@${installed}:${vuln.VulnerabilityID}`,
        });
      }
    }
    if (Array.isArray(result.Misconfigurations)) {
      for (const mis of result.Misconfigurations) {
        if (!isObject(mis)) continue;
        if (typeof mis.Status === 'string' && mis.Status.toUpperCase() !== 'FAIL') continue;
        const rawId = mis.AVDID ?? mis.ID;
        if (typeof rawId !== 'string') continue;
        const cause = isObject(mis.CauseMetadata) ? mis.CauseMetadata : {};
        const startLine = positiveLine(cause.StartLine);
        const endLine = Math.max(startLine, positiveLine(cause.EndLine ?? startLine));
        const ruleId = formatRuleId('trivy_config', rawId);
        const severity = normalizeSeverity(mis.Severity, 'medium');
        const title = mis.Title || mis.Message || rawId;
        const message =
          mis.Message ||
          mis.Description ||
          `Trivy misconfiguration check ${rawId} failed in ${path}.`;
        findings.push({
          engine: 'trivy',
          ruleId,
          severity,
          path,
          startLine,
          endLine,
          title: boundText(title, 240),
          message: boundText(message),
          remediation: boundText(
            mis.Resolution ||
              'Harden the infrastructure or container manifest so the Trivy check passes.'
          ),
        });
      }
    }
  }
  return findings;
}

function parseOsvScanner(report, rootDir) {
  if (!isObject(report) || !Array.isArray(report.results)) return [];
  const findings = [];
  for (const res of report.results) {
    if (!isObject(res) || !isObject(res.source) || typeof res.source.path !== 'string') continue;
    const path = normalizeRelativePath(res.source.path, rootDir);
    if (!Array.isArray(res.packages)) continue;
    for (const pkgEntry of res.packages) {
      if (
        !isObject(pkgEntry) ||
        !isObject(pkgEntry.package) ||
        typeof pkgEntry.package.name !== 'string'
      ) {
        continue;
      }
      const pkg = pkgEntry.package;
      const version = typeof pkg.version === 'string' ? pkg.version : 'unknown';
      const ecosystem = typeof pkg.ecosystem === 'string' ? pkg.ecosystem : 'unknown';
      const groupMax = new Map();
      if (Array.isArray(pkgEntry.groups)) {
        for (const group of pkgEntry.groups) {
          if (!isObject(group) || !Array.isArray(group.ids) || group.max_severity === undefined)
            continue;
          for (const id of group.ids) {
            if (typeof id === 'string') groupMax.set(id, group.max_severity);
          }
        }
      }
      if (Array.isArray(pkgEntry.vulnerabilities)) {
        for (const vuln of pkgEntry.vulnerabilities) {
          if (!isObject(vuln) || typeof vuln.id !== 'string') continue;
          const dbSpec = isObject(vuln.database_specific) ? vuln.database_specific : {};
          const severity = normalizeSeverity(groupMax.get(vuln.id) ?? dbSpec.severity, 'medium');
          const ruleId = formatRuleId('osv', vuln.id);
          const summary =
            vuln.summary ||
            vuln.details ||
            `Advisory ${vuln.id} affects ${ecosystem} package ${pkg.name}@${version}.`;
          findings.push({
            engine: 'osv-scanner',
            ruleId,
            severity,
            path,
            startLine: 1,
            endLine: 1,
            title: boundText(`${vuln.id} in ${pkg.name}@${version}`, 240),
            message: boundText(`${vuln.id} (${ecosystem} ${pkg.name}@${version}): ${summary}`),
            remediation: boundText(
              `Upgrade ${pkg.name} (${ecosystem}) to a patched release and update ${path}.`
            ),
            dedupKey: `osv:${path}:${ecosystem}:${pkg.name}@${version}:${vuln.id}`,
          });
        }
      }
      if (Array.isArray(pkgEntry.license_violations)) {
        for (const lic of pkgEntry.license_violations) {
          if (typeof lic !== 'string' || !lic.trim()) continue;
          const ruleId = formatRuleId('osv', `license_${lic}`);
          findings.push({
            engine: 'osv-scanner',
            ruleId,
            severity: 'medium',
            path,
            startLine: 1,
            endLine: 1,
            title: boundText(`Disallowed license ${lic} on ${pkg.name}@${version}`, 240),
            message: boundText(
              `OSV-Scanner flagged license ${lic} on ${ecosystem} package ${pkg.name}@${version}.`
            ),
            remediation:
              'Replace the dependency with a permissively licensed package (MIT, Apache-2.0, BSD, or ISC).',
            dedupKey: `osv-lic:${path}:${ecosystem}:${pkg.name}@${version}:${lic}`,
          });
        }
      }
    }
  }
  return findings;
}

function parseZizmor(report, rootDir) {
  if (!Array.isArray(report)) return [];
  const findings = [];
  for (const item of report) {
    if (!isObject(item) || typeof item.ident !== 'string') continue;
    const locations = Array.isArray(item.locations) ? item.locations : [];
    const primary = isObject(locations[0]) ? locations[0] : {};
    const symbolic = isObject(primary.symbolic) ? primary.symbolic : {};
    const concrete = isObject(primary.concrete) ? primary.concrete : {};
    const keyObj = isObject(symbolic.key) ? symbolic.key : {};
    const localObj = isObject(keyObj.Local) ? keyObj.Local : {};
    const givenPath = localObj.given_path ?? '.github/workflows';
    const path = normalizeRelativePath(givenPath, rootDir);
    const symLoc = isObject(symbolic.location) ? symbolic.location : {};
    const conLoc = isObject(concrete.location) ? concrete.location : {};
    const startRow =
      (isObject(symLoc.start_point) ? symLoc.start_point.row : undefined) ??
      (isObject(conLoc.start_point) ? conLoc.start_point.row : undefined) ??
      0;
    const endRow =
      (isObject(symLoc.end_point) ? symLoc.end_point.row : undefined) ??
      (isObject(conLoc.end_point) ? conLoc.end_point.row : undefined) ??
      startRow;
    const startLine = positiveLine(Number(startRow) + 1);
    const endLine = Math.max(startLine, positiveLine(Number(endRow) + 1));
    const det = isObject(item.determinations) ? item.determinations : {};
    const severity = normalizeSeverity(det.severity, 'medium');
    const ruleId = formatRuleId('zizmor', item.ident);
    const desc =
      typeof item.desc === 'string' && item.desc.trim()
        ? item.desc
        : `Zizmor audit ${item.ident} triggered.`;
    const annotation =
      typeof symbolic.annotation === 'string' && symbolic.annotation.trim()
        ? ` Detail: ${symbolic.annotation}`
        : '';
    findings.push({
      engine: 'zizmor',
      ruleId,
      severity,
      path,
      startLine,
      endLine,
      title: boundText(`${desc} (${path})`, 240),
      message: boundText(`${desc}${annotation}`),
      remediation: boundText(
        typeof item.url === 'string' && item.url
          ? `Harden ${path} per Zizmor guidance (${item.url}).`
          : `Harden ${path} to resolve the Zizmor ${item.ident} finding.`
      ),
    });
  }
  return findings;
}

function parseActionlint(report, rootDir) {
  if (!Array.isArray(report)) return [];
  const findings = [];
  for (const item of report) {
    if (!isObject(item) || typeof item.message !== 'string' || typeof item.filepath !== 'string')
      continue;
    const kind = typeof item.kind === 'string' && item.kind ? item.kind : 'workflow';
    const path = normalizeRelativePath(item.filepath, rootDir);
    const startLine = positiveLine(item.line);
    const startColumn = optionalColumn(item.column);
    const ruleId = formatRuleId('actionlint', kind);
    const severity = ACTIONLINT_MEDIUM_KINDS.has(kind) ? 'medium' : 'low';
    findings.push({
      engine: 'actionlint',
      ruleId,
      severity,
      path,
      startLine,
      endLine: startLine,
      ...(startColumn !== undefined ? { startColumn } : {}),
      title: boundText(`Actionlint ${kind} issue in ${path}`, 240),
      message: boundText(item.message),
      remediation: boundText(
        `Fix the GitHub Actions workflow ${kind} issue in ${path} at line ${startLine}.`
      ),
    });
  }
  return findings;
}

function parseSarifEngineReport(report, rootDir, engine) {
  if (!isObject(report) || !Array.isArray(report.runs)) return [];
  const findings = [];
  for (const run of report.runs) {
    if (!isObject(run)) continue;
    const driver = isObject(run.tool) && isObject(run.tool.driver) ? run.tool.driver : {};
    const rulesById = new Map();
    if (Array.isArray(driver.rules)) {
      for (const rule of driver.rules) {
        if (isObject(rule) && typeof rule.id === 'string' && rule.id.trim()) {
          rulesById.set(rule.id.trim(), rule);
        }
      }
    }
    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      if (!isObject(res) || typeof res.ruleId !== 'string' || !res.ruleId.trim()) continue;
      const ruleMeta = rulesById.get(res.ruleId.trim());
      const props = isObject(res.properties) ? res.properties : {};
      const locs = Array.isArray(res.locations) ? res.locations : [];
      const firstLoc = isObject(locs[0]) ? locs[0] : {};
      const phys = isObject(firstLoc.physicalLocation) ? firstLoc.physicalLocation : {};
      const art = isObject(phys.artifactLocation) ? phys.artifactLocation : {};
      const reg = isObject(phys.region) ? phys.region : {};

      const path = normalizeRelativePath(String(art.uri ?? 'repository'), rootDir);
      const startLine = positiveLine(reg.startLine);
      const endLine = Math.max(startLine, positiveLine(reg.endLine ?? startLine));
      const startColumn = optionalColumn(reg.startColumn);
      const ruleId = formatRuleId(engine, res.ruleId);
      const severity = normalizeSeverity(
        props.severity ?? props['security-severity'] ?? res.level,
        'medium'
      );
      const msgObj = isObject(res.message) ? res.message : {};
      const message = boundText(
        typeof msgObj.text === 'string' && msgObj.text.trim()
          ? msgObj.text
          : `Finding ${ruleId} in ${path}.`
      );
      const shortDesc =
        ruleMeta &&
        isObject(ruleMeta.shortDescription) &&
        typeof ruleMeta.shortDescription.text === 'string'
          ? ruleMeta.shortDescription.text
          : `${ruleId} in ${path}`;
      const helpText =
        ruleMeta && isObject(ruleMeta.help) && typeof ruleMeta.help.text === 'string'
          ? ruleMeta.help.text
          : undefined;
      const fpObj = isObject(res.partialFingerprints) ? res.partialFingerprints : {};
      const fp =
        typeof fpObj.primaryLocationLineHash === 'string' && fpObj.primaryLocationLineHash.trim()
          ? fpObj.primaryLocationLineHash.trim()
          : undefined;
      const sanitizedCodeFlows = sanitizeSarifCodeFlows(res.codeFlows, rootDir);
      findings.push({
        engine,
        ruleId,
        severity,
        path,
        startLine,
        endLine,
        ...(startColumn !== undefined ? { startColumn } : {}),
        title: boundText(shortDesc, 240),
        message,
        ...(helpText ? { remediation: boundText(helpText) } : {}),
        ...(fp ? { dedupKey: `${engine}:${ruleId}:${path}:${startLine}:${fp}` } : {}),
        ...(sanitizedCodeFlows ? { codeFlows: sanitizedCodeFlows } : {}),
      });
    }
  }
  return findings;
}

function sanitizeSarifCodeFlows(rawCodeFlows, rootDir) {
  if (!Array.isArray(rawCodeFlows) || rawCodeFlows.length === 0) return undefined;
  const flows = [];
  for (const flow of rawCodeFlows) {
    if (!isObject(flow) || !Array.isArray(flow.threadFlows)) continue;
    const threadFlows = [];
    for (const tf of flow.threadFlows) {
      if (!isObject(tf) || !Array.isArray(tf.locations)) continue;
      const locations = [];
      for (const locEntry of tf.locations) {
        if (!isObject(locEntry) || !isObject(locEntry.location)) continue;
        const loc = locEntry.location;
        const phys = isObject(loc.physicalLocation) ? loc.physicalLocation : {};
        const art = isObject(phys.artifactLocation) ? phys.artifactLocation : {};
        const reg = isObject(phys.region) ? phys.region : {};
        const msg = isObject(loc.message) ? loc.message : {};
        locations.push({
          location: {
            message: {
              text: boundText(typeof msg.text === 'string' ? msg.text : 'Flow step', 500),
            },
            physicalLocation: {
              artifactLocation: {
                uri: normalizeRelativePath(String(art.uri ?? 'repository'), rootDir),
              },
              region: {
                startLine: positiveLine(reg.startLine),
              },
            },
          },
        });
      }
      if (locations.length > 0) {
        threadFlows.push({ locations });
      }
    }
    if (threadFlows.length > 0) {
      flows.push({ threadFlows });
    }
  }
  return flows.length > 0 ? flows : undefined;
}

function buildCodeFlowsFromSteps(steps, fallbackUri, fallbackLine, rootDir) {
  if (!Array.isArray(steps) || steps.length === 0) return undefined;
  const locations = [];
  for (let idx = 0; idx < steps.length; idx += 1) {
    const step = steps[idx];
    if (!isObject(step)) continue;
    const stepSource = isObject(step.source) ? step.source : {};
    const uri = normalizeRelativePath(
      typeof stepSource.path === 'string' && stepSource.path.trim() ? stepSource.path : fallbackUri,
      rootDir
    );
    const startLine = positiveLine(stepSource.line ?? fallbackLine);
    const fromLabel = redactSecretsInText(String(step.from ?? 'source'));
    const toLabel = redactSecretsInText(String(step.to ?? 'target'));
    const edgeKind = redactSecretsInText(String(step.edgeKind ?? 'reaches'));
    const barrier = redactSecretsInText(String(step.barrier ?? 'unknown'));
    locations.push({
      location: {
        message: {
          text: boundText(
            `Hop ${idx + 1}: ${fromLabel} --[${edgeKind}, barrier=${barrier}]--> ${toLabel}`,
            500
          ),
        },
        physicalLocation: {
          artifactLocation: { uri },
          region: { startLine },
        },
      },
    });
  }
  if (locations.length === 0) return undefined;
  return [{ threadFlows: [{ locations }] }];
}

function parsePqc(report, rootDir) {
  // Accept SARIF 2.1.0 (e.g. hndl-pqc), OpenGrep JSON (rules/opengrep/pqc.yaml), or native PQC JSON.
  if (isObject(report) && Array.isArray(report.runs)) {
    return parseSarifEngineReport(report, rootDir, 'pqc');
  }
  if (isObject(report) && Array.isArray(report.results)) {
    const first = report.results[0];
    if (isObject(first) && typeof first.check_id === 'string') {
      return parseOpengrep(report, rootDir, 'pqc');
    }
  }
  let entries = [];
  if (Array.isArray(report)) entries = report;
  else if (isObject(report)) {
    if (Array.isArray(report.assets)) entries = report.assets;
    else if (Array.isArray(report.findings)) entries = report.findings;
    else if (Array.isArray(report.results)) entries = report.results;
  }
  const findings = [];
  for (const item of entries) {
    if (!isObject(item)) continue;
    const rawRule = item.ruleId ?? item.rule_id ?? item.algorithm ?? 'crypto_finding';
    const rawPath = item.sourcePath ?? item.source_path ?? item.path ?? 'repository';
    const path = normalizeRelativePath(String(rawPath), rootDir);
    const startLine = positiveLine(
      item.lineNumber ?? item.line_number ?? item.start_line ?? item.line
    );
    const ruleId = formatRuleId('pqc', String(rawRule));
    const severity = normalizeSeverity(item.severity, 'medium');
    const algorithm =
      typeof item.algorithm === 'string' ? item.algorithm : 'cryptographic primitive';
    const target =
      typeof item.cnsa2Target === 'string'
        ? item.cnsa2Target
        : typeof item.cnsa2_target === 'string'
          ? item.cnsa2_target
          : '';
    const desc =
      typeof item.description === 'string' && item.description.trim()
        ? item.description
        : `Post-quantum readiness finding for ${algorithm}${target ? ` (target: ${target})` : ''}.`;
    findings.push({
      engine: 'pqc',
      ruleId,
      severity,
      path,
      startLine,
      endLine: startLine,
      title: boundText(`PQC ${algorithm} in ${path}`, 240),
      message: boundText(desc),
      remediation: boundText(
        typeof item.remediation === 'string' && item.remediation.trim()
          ? item.remediation
          : 'Migrate vulnerable asymmetric algorithms to NIST FIPS 203/204/205 (CNSA 2.0) primitives.'
      ),
    });
  }
  return findings;
}

/**
 * Normalize one engine's raw JSON document into Panoptes redacted findings.
 */
export function normalizeEngineFindings(engineName, rawDocument, options = {}) {
  const engine = normalizeEngineName(engineName);
  if (!engine) {
    throw new Error(`Unsupported scanner engine: ${String(engineName)}`);
  }
  const rootDir = options.rootDir ?? '';
  switch (engine) {
    case 'opengrep':
      return parseOpengrep(rawDocument, rootDir, 'opengrep');
    case 'gitleaks':
      return parseGitleaks(rawDocument, rootDir);
    case 'kingfisher':
      return parseKingfisher(rawDocument, rootDir);
    case 'trivy':
      return parseTrivy(rawDocument, rootDir);
    case 'osv-scanner':
      return parseOsvScanner(rawDocument, rootDir);
    case 'zizmor':
      return parseZizmor(rawDocument, rootDir);
    case 'actionlint':
      return parseActionlint(rawDocument, rootDir);
    case 'pqc':
      return parsePqc(rawDocument, rootDir);
    case 'agent-guard':
    case 'auth-parity':
    case 'intent-drift':
    case 'hndl-pqc':
      return parseSarifEngineReport(rawDocument, rootDir, engine);
    case 'attack-delta':
      if (isObject(rawDocument) && Array.isArray(rawDocument.runs)) {
        return parseSarifEngineReport(rawDocument, rootDir, 'attack-delta');
      }
      return parseAttackDeltaReport(rawDocument, rootDir).findings;
    default:
      return [];
  }
}

/**
 * Deduplicate findings deterministically, keeping the highest-severity instance.
 */
export function deduplicateFindings(findings) {
  const byKey = new Map();
  let duplicatesRemoved = 0;
  for (const item of findings) {
    const key = item.dedupKey ?? `${item.ruleId}\0${item.path}\0${item.startLine}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, item);
      continue;
    }
    duplicatesRemoved += 1;
    if (SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]) {
      byKey.set(key, item);
    }
  }
  const deduped = [...byKey.values()].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.path !== b.path) return a.path < b.path ? -1 : 1;
    if (a.startLine !== b.startLine) return a.startLine - b.startLine;
    return a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0;
  });
  return { findings: deduped, duplicatesRemoved };
}

/**
 * Build a valid SARIF 2.1.0 document compatible with GitHub Code Scanning and Panoptes intake.
 */
export function buildSarifDocument(findings, metadata = {}) {
  const { findings: deduped } = deduplicateFindings(findings);
  const rulesById = new Map();

  for (const item of deduped) {
    const existing = rulesById.get(item.ruleId);
    if (!existing || SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]) {
      rulesById.set(item.ruleId, item);
    }
  }

  const ruleIds = [...rulesById.keys()].sort();
  const ruleIndexById = new Map(ruleIds.map((id, idx) => [id, idx]));

  const rules = ruleIds.map((id) => {
    const sample = rulesById.get(id);
    const level = SARIF_LEVEL[sample.severity];
    const score = SARIF_SECURITY_SCORE[sample.severity];
    return {
      id,
      name: id,
      shortDescription: { text: sample.title || id },
      fullDescription: { text: sample.message || id },
      ...(sample.remediation ? { help: { text: sample.remediation } } : {}),
      defaultConfiguration: { level },
      properties: {
        'security-severity': score,
        tags: ['security', 'panoptes', sample.engine],
      },
    };
  });

  const results = deduped.map((item) => {
    const level = SARIF_LEVEL[item.severity];
    const score = SARIF_SECURITY_SCORE[item.severity];
    const fingerprint = createHash('sha256')
      .update(JSON.stringify([item.ruleId, item.path, item.startLine, item.dedupKey ?? '']))
      .digest('hex');
    const region = {
      startLine: item.startLine,
      ...(item.endLine && item.endLine > item.startLine ? { endLine: item.endLine } : {}),
      ...(item.startColumn ? { startColumn: item.startColumn } : {}),
    };
    return {
      ruleId: item.ruleId,
      ruleIndex: ruleIndexById.get(item.ruleId),
      level,
      message: { text: item.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: item.path },
            region,
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      ...(Array.isArray(item.codeFlows) && item.codeFlows.length > 0
        ? { codeFlows: item.codeFlows }
        : {}),
      properties: {
        engine: item.engine,
        severity: item.severity,
        'security-severity': score,
        ...(item.licenseAction ? { licenseAction: item.licenseAction } : {}),
      },
    };
  });

  const enginesFailed = metadata.enginesFailed ?? [];
  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: metadata.toolName ?? TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: TOOL_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: enginesFailed.length === 0,
            properties: {
              enginesRequested: metadata.enginesRequested ?? [],
              enginesExecuted: metadata.enginesExecuted ?? [],
              enginesFailed,
              enginesNotRun: metadata.enginesNotRun ?? [],
            },
          },
        ],
        results,
      },
    ],
  };
}

const LICENSE_STATUSES = ['evaluated', 'incomplete', 'not_run'];
const LICENSE_CONTEXTS = [
  'saas_internal',
  'distributed_customer',
  'open_source_library',
  'internal_only',
];
const LICENSE_POLICY_SOURCES = ['service', 'repo', 'org', 'built_in'];
const LICENSE_TIER_WORDS = {
  permissive: 'permissive',
  weak_copyleft: 'weak copyleft',
  strong_copyleft: 'strong copyleft',
  network_copyleft: 'network copyleft',
  prohibited: 'use-restricted',
  unknown: 'not recognized',
};

/**
 * Reads the license report the scanner image writes. Anything that is not a whole report of a
 * known shape comes back as `not_run`: this script has no classifier to fall back on.
 */
export function parseLicenseReport(rawText, rootDir = '') {
  const count = (value) => (Number.isInteger(value) && value >= 0 ? value : null);
  const gap = (reason) => ({
    status: 'not_run',
    reason,
    policySource: 'built_in',
    distributionContext: 'distributed_customer',
    packages: 0,
    withoutLicense: 0,
    ecosystemsWithoutLicenses: [],
    warnCount: 0,
    warningsCut: false,
    ignoredCount: 0,
    findings: [],
  });
  if (typeof rawText !== 'string') return gap('missing_report');
  let report;
  try {
    report = JSON.parse(rawText);
  } catch {
    return gap('invalid_report');
  }
  if (
    !isObject(report) ||
    report.version !== 1 ||
    !LICENSE_STATUSES.includes(report.status) ||
    !LICENSE_CONTEXTS.includes(report.distribution_context) ||
    !LICENSE_POLICY_SOURCES.includes(report.policy_source) ||
    !isObject(report.counts) ||
    !Array.isArray(report.findings) ||
    !Array.isArray(report.ecosystems_without_licenses) ||
    [
      report.packages,
      report.without_license,
      report.counts.deny,
      report.counts.warn,
      report.counts.ignored,
    ].some((value) => count(value) === null)
  ) {
    return gap('invalid_report');
  }
  const policy = `The ${report.policy_source === 'built_in' ? 'built-in' : report.policy_source} license policy (${report.distribution_context})`;
  const findings = [];
  for (const item of report.findings) {
    if (
      !isObject(item) ||
      (item.action !== 'deny' && item.action !== 'warn') ||
      typeof item.license !== 'string' ||
      typeof item.package !== 'string'
    ) {
      return gap('invalid_report');
    }
    const denied = item.action === 'deny';
    const path = normalizeRelativePath(item.path, rootDir);
    const pkg = `${item.package}@${item.version || 'unknown'}`;
    const tier = Object.hasOwn(LICENSE_TIER_WORDS, item.tier)
      ? LICENSE_TIER_WORDS[item.tier]
      : LICENSE_TIER_WORDS.unknown;
    findings.push({
      engine: 'osv-scanner',
      ruleId: formatRuleId('osv', `license_${item.license}`),
      severity: denied ? 'medium' : 'low',
      path,
      startLine: 1,
      endLine: 1,
      title: boundText(
        `${denied ? 'Denied' : 'Unreviewed'} license ${item.license} on ${pkg}`,
        240
      ),
      message: boundText(
        `${policy} ${denied ? 'denies' : 'asks for a review of'} ${item.license} (${tier}) on ${item.ecosystem ?? 'unknown'} package ${pkg}.`
      ),
      remediation: denied
        ? 'Replace the dependency with one under an allowed license, or ask an administrator for a scoped license ignore rule.'
        : 'Read the license of the dependency, then allow it in the license policy or replace the dependency.',
      dedupKey: `osv-lic:${path}:${item.ecosystem}:${pkg}:${item.license}`,
      licenseAction: item.action,
    });
  }
  const listed = (action) => findings.filter((item) => item.licenseAction === action).length;
  const warningsCut = report.findings_truncated === true;
  if (
    listed('deny') !== report.counts.deny ||
    (warningsCut ? listed('warn') >= report.counts.warn : listed('warn') !== report.counts.warn)
  ) {
    return gap('invalid_report');
  }
  return {
    status: report.status,
    reason: typeof report.reason === 'string' ? sanitizePlainInline(report.reason, 40) : null,
    policySource: report.policy_source,
    distributionContext: report.distribution_context,
    packages: report.packages,
    withoutLicense: report.without_license,
    ecosystemsWithoutLicenses: report.ecosystems_without_licenses
      .slice(0, 20)
      .map((ecosystem) => sanitizePlainInline(ecosystem, 40)),
    warnCount: report.counts.warn,
    warningsCut,
    ignoredCount: report.counts.ignored,
    findings,
  };
}

/**
 * Evaluate findings against a `--fail-on` threshold (`critical|high|medium|low|none`).
 */
export function evaluateGate(findings, failOn = 'high') {
  const threshold = String(failOn || 'high')
    .trim()
    .toLowerCase();
  if (!FAIL_ON_LEVELS.includes(threshold)) {
    throw new Error(
      `Invalid --fail-on threshold "${failOn}". Expected one of: ${FAIL_ON_LEVELS.join(', ')}.`
    );
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of findings) {
    counts[item.severity] = (counts[item.severity] ?? 0) + 1;
  }
  const minRank = threshold === 'none' ? Infinity : SEVERITY_RANK[threshold];
  const blocking = findings.filter((item) => SEVERITY_RANK[item.severity] >= minRank);
  const passed = blocking.length === 0;
  return {
    passed,
    exitCode: passed ? 0 : 1,
    failOn: threshold,
    totalCount: findings.length,
    blockingCount: blocking.length,
    counts,
    blockingFindings: blocking,
  };
}

export function formatSummaryTable(gate, engineStatuses = [], attackDelta = null, findings = []) {
  const failedRows = engineStatuses.filter((row) => row.status === 'failed');
  const notRunRows = engineStatuses.filter((row) => row.status === 'not_run');
  const partialCount = failedRows.length + notRunRows.length;
  const lines = [
    'Panoptes Security Gate Summary',
    '------------------------------',
    `Result     : ${gate.passed ? 'PASS' : 'FAIL'} (fail-on: ${gate.failOn}${gate.failOnPartialEngine ? ', fail-on-partial-engine: on' : ''})`,
    `Findings   : ${gate.totalCount} total, ${gate.blockingCount} blocking`,
  ];
  if (partialCount > 0) {
    const parts = [];
    if (failedRows.length > 0) {
      parts.push(`failed: ${failedRows.map((row) => row.engine).join(', ')}`);
    }
    if (notRunRows.length > 0) {
      parts.push(`not_run: ${notRunRows.map((row) => row.engine).join(', ')}`);
    }
    lines.push(
      `Coverage   : ${gate.partialEngineBlocked ? 'BLOCKED' : 'WARNING'} partial engine coverage (${parts.join('; ')})`
    );
  }
  const licenseLine = describeLicenseGate(gate.licenseGate);
  if (licenseLine) lines.push(`Licenses   : ${licenseLine}`);
  lines.push(
    '',
    'Severity | Count',
    '---------+------',
    `critical | ${gate.counts.critical}`,
    `high     | ${gate.counts.high}`,
    `medium   | ${gate.counts.medium}`,
    `low      | ${gate.counts.low}`,
    `info     | ${gate.counts.info}`
  );
  if (engineStatuses.length > 0) {
    lines.push('', 'Engine       | Status   | Findings', '-------------+----------+---------');
    for (const row of engineStatuses) {
      const detailParts = [];
      if (typeof row.exitCode === 'number') detailParts.push(`exit=${row.exitCode}`);
      if (row.error) detailParts.push(sanitizePlainInline(row.error, 120));
      const suffix = detailParts.length > 0 ? ` (${detailParts.join('; ')})` : '';
      lines.push(`${row.engine.padEnd(12)} | ${row.status.padEnd(8)} | ${row.findings}${suffix}`);
    }
  }
  const displayFindings =
    Array.isArray(findings) && findings.length > 0
      ? findings
      : Array.isArray(gate.blockingFindings)
        ? gate.blockingFindings
        : [];
  if (displayFindings.length > 0) {
    const shown = displayFindings.slice(0, 10);
    lines.push('', 'Top Findings', '------------');
    for (const item of shown) {
      const loc = `${sanitizePlainInline(item.path, 100)}:${positiveLine(item.startLine)}`;
      const msg = sanitizePlainInline(item.message || item.title || item.ruleId, 110);
      lines.push(
        `[${String(item.severity).toUpperCase().padEnd(8)}] ${sanitizePlainInline(item.engine, 16)} ${sanitizePlainInline(item.ruleId, 48)} ${loc} -- ${msg}`
      );
    }
    if (displayFindings.length > shown.length) {
      lines.push(`... and ${displayFindings.length - shown.length} more finding(s)`);
    }
  }
  if (attackDelta && attackDelta.status === 'executed') {
    const signedRisk =
      attackDelta.netRiskDelta > 0 ? `+${attackDelta.netRiskDelta}` : `${attackDelta.netRiskDelta}`;
    lines.push(
      '',
      'Pre-Merge Attack-Path Delta',
      '---------------------------',
      `Verdict             : ${String(attackDelta.verdict).toUpperCase()}`,
      `New Attack Paths    : ${attackDelta.newPathCount}`,
      `Shortened Paths     : ${attackDelta.shortenedPathCount}`,
      `Elevated Paths      : ${attackDelta.elevatedPathCount}`,
      `New Toxic Combos    : ${attackDelta.newToxicCombinationCount}`,
      `New Crown Jewels    : ${attackDelta.newlyReachableCrownJewelCount}`,
      `Removed / Hardened  : ${attackDelta.removedPathCount + attackDelta.hardenedPathCount}`,
      `Net Risk Delta      : ${signedRisk}`
    );
    if (Array.isArray(attackDelta.blockingReasons) && attackDelta.blockingReasons.length > 0) {
      lines.push(
        `Gate Blockers       : ${attackDelta.blockingReasons.map((r) => sanitizePlainInline(r, 160)).join('; ')}`
      );
    }
  }
  return lines.join('\n');
}

export function formatAttackDeltaMarkdownSection(attackDelta) {
  if (!attackDelta || attackDelta.status !== 'executed') return '';
  const signed = (n) => (n > 0 ? `+${n}` : `${n}`);
  const lines = [
    '',
    '### Pre-Merge Attack-Path Delta',
    '',
    `- **Delta verdict:** \`${sanitizeMarkdownCodeSpan(String(attackDelta.verdict).toUpperCase(), 32)}\``,
    `- **Attack-delta gate:** ${attackDelta.passed ? 'Pass' : 'Fail'}`,
    '',
    '| Blast-Radius Metric | Count / Delta |',
    '| ------------------- | ------------- |',
    `| Newly reachable crown jewels | ${attackDelta.newlyReachableCrownJewelCount} |`,
    `| New attack paths | ${attackDelta.newPathCount} |`,
    `| Shortened / weakened paths | ${attackDelta.shortenedPathCount} |`,
    `| Elevated-risk paths | ${attackDelta.elevatedPathCount} |`,
    `| New toxic combinations | ${attackDelta.newToxicCombinationCount} |`,
    `| Removed / hardened paths | ${attackDelta.removedPathCount + attackDelta.hardenedPathCount} |`,
    `| Net risk delta | ${signed(attackDelta.netRiskDelta)} |`,
  ];

  if (Array.isArray(attackDelta.blockingReasons) && attackDelta.blockingReasons.length > 0) {
    lines.push('', '**Blocking reasons:**');
    for (const reason of attackDelta.blockingReasons) {
      lines.push(`- ${sanitizeMarkdownText(String(reason), 240)}`);
    }
  }

  if (Array.isArray(attackDelta.newChains) && attackDelta.newChains.length > 0) {
    lines.push('', '#### Newly Introduced Attack Paths', '');
    for (const chain of attackDelta.newChains.slice(0, 10)) {
      const safeSev = sanitizeMarkdownCodeSpan(String(chain.severity).toUpperCase(), 16);
      lines.push(
        `- **[${safeSev} | risk ${chain.riskScore}/100]** \`${sanitizeMarkdownCodeSpan(chain.asciiChain, 240)}\``
      );
    }
  }

  if (Array.isArray(attackDelta.toxicCombinations) && attackDelta.toxicCombinations.length > 0) {
    lines.push(
      '',
      '#### New Multi-Layer Toxic Combinations',
      '',
      '| Rule | Severity | Attack Chain |',
      '| ---- | -------- | ------------ |'
    );
    for (const tc of attackDelta.toxicCombinations.slice(0, 10)) {
      const safeRule = sanitizeMarkdownCodeSpan(tc.ruleId, 120);
      const safeSev = sanitizeMarkdownCodeSpan(String(tc.severity).toUpperCase(), 16);
      const safeChain = sanitizeMarkdownCodeSpan(tc.asciiChain, 240);
      lines.push(`| \`${safeRule}\` | **${safeSev}** | \`${safeChain}\` |`);
    }
  }

  return lines.join('\n');
}

export function formatMarkdownSummary(
  gate,
  engineStatuses = [],
  sarifPath = 'panoptes-results.sarif',
  attackDelta = null,
  findings = [],
  options = {}
) {
  const safeSarifPath = sanitizeMarkdownCodeSpan(sarifPath || 'panoptes-results.sarif', 200);
  const safeFailOn = sanitizeMarkdownCodeSpan(gate.failOn, 32);
  const includeFixHints = Boolean(options?.includeFixHints);
  const diffScope = options?.diffScope ?? null;
  const failedRows = engineStatuses.filter((row) => row.status === 'failed');
  const notRunRows = engineStatuses.filter((row) => row.status === 'not_run');
  const partialCount = failedRows.length + notRunRows.length;

  const lines = [
    '## Panoptes Security Gate',
    '',
    `- **Outcome:** ${gate.passed ? 'Pass' : 'Fail'} (\`fail-on: ${safeFailOn}\`${gate.failOnPartialEngine ? ', `fail-on-partial-engine: true`' : ''})`,
    `- **Findings:** ${gate.totalCount} total (${gate.blockingCount} blocking)`,
    `- **SARIF 2.1.0 report:** \`${safeSarifPath}\``,
  ];
  const licenseLine = describeLicenseGate(gate.licenseGate);
  if (licenseLine) lines.push(`- **License gate:** ${sanitizeMarkdownText(licenseLine, 320)}`);

  if (diffScope && typeof diffScope === 'object') {
    const refPart = diffScope.ref
      ? ` against \`${sanitizeMarkdownCodeSpan(diffScope.ref, 120)}\``
      : '';
    const filteredPart =
      typeof diffScope.filteredOutFindings === 'number' && diffScope.filteredOutFindings > 0
        ? `, ${diffScope.filteredOutFindings} outside diff excluded`
        : '';
    const lockfilePart = diffScope.hasLockfileChange ? ', lockfile/manifest findings included' : '';
    lines.push(
      `- **Diff scope:** \`${sanitizeMarkdownCodeSpan(diffScope.mode || 'diff', 16)}\`${refPart} (${diffScope.changedFilesScanned ?? 0} changed file(s) scanned${filteredPart}${lockfilePart})`
    );
  }

  if (partialCount > 0) {
    const details = [];
    if (failedRows.length > 0) {
      details.push(
        `failed: ${failedRows.map((row) => `\`${sanitizeMarkdownCodeSpan(row.engine, 40)}\``).join(', ')}`
      );
    }
    if (notRunRows.length > 0) {
      details.push(
        `not_run: ${notRunRows.map((row) => `\`${sanitizeMarkdownCodeSpan(row.engine, 40)}\``).join(', ')}`
      );
    }
    const enforcementNote = gate.partialEngineBlocked
      ? 'Gate blocked because `fail-on-partial-engine` is enabled.'
      : 'Warning only (enable `--fail-on-partial-engine` / `fail-on-partial-engine: true` to block merges on incomplete engine runs).';
    lines.push(
      '',
      '> [!WARNING]',
      `> **Partial engine coverage:** ${partialCount} requested engine(s) did not complete cleanly (${details.join('; ')}). ${enforcementNote}`
    );
  }

  lines.push(
    '',
    '| Severity | Count |',
    '| -------- | ----- |',
    `| critical | ${gate.counts.critical} |`,
    `| high | ${gate.counts.high} |`,
    `| medium | ${gate.counts.medium} |`,
    `| low | ${gate.counts.low} |`,
    `| info | ${gate.counts.info} |`
  );

  if (engineStatuses.length > 0) {
    lines.push(
      '',
      '### Engine Coverage',
      '',
      '| Engine | Status | Findings | Detail |',
      '| ------ | ------ | -------- | ------ |'
    );
    for (const row of engineStatuses) {
      const detailParts = [];
      if (typeof row.exitCode === 'number') detailParts.push(`exit ${row.exitCode}`);
      if (row.error) detailParts.push(row.error);
      const safeDetail =
        detailParts.length > 0 ? sanitizeMarkdownText(detailParts.join(': '), 160) : '-';
      lines.push(
        `| \`${sanitizeMarkdownCodeSpan(row.engine, 48)}\` | \`${sanitizeMarkdownCodeSpan(row.status, 24)}\` | ${row.findings} | ${safeDetail} |`
      );
    }
  }

  const displayFindings =
    Array.isArray(findings) && findings.length > 0
      ? findings
      : Array.isArray(gate.blockingFindings)
        ? gate.blockingFindings
        : [];
  if (displayFindings.length > 0) {
    const maxShown = 15;
    const shown = displayFindings.slice(0, maxShown);
    const renderRow = (item) => {
      const safeSev = sanitizeMarkdownCodeSpan(String(item.severity).toUpperCase(), 16);
      const safeEngine = sanitizeMarkdownCodeSpan(item.engine, 40);
      const safeRule = sanitizeMarkdownCodeSpan(item.ruleId, 96);
      const safeLocation = sanitizeMarkdownCodeSpan(
        `${item.path}:${positiveLine(item.startLine)}`,
        120
      );
      const safeMessage = sanitizeMarkdownText(item.message || item.title || item.ruleId, 140);
      if (includeFixHints) {
        const safeFix = sanitizeMarkdownText(resolveDeterministicFixHint(item), 160);
        return `| **${safeSev}** | \`${safeEngine}\` | \`${safeRule}\` | \`${safeLocation}\` | ${safeMessage} | ${safeFix || '-'} |`;
      }
      return `| **${safeSev}** | \`${safeEngine}\` | \`${safeRule}\` | \`${safeLocation}\` | ${safeMessage} |`;
    };
    const headerRow = includeFixHints
      ? '| Severity | Engine | Rule | Location | Message | Suggested Fix |'
      : '| Severity | Engine | Rule | Location | Message |';
    const delimRow = includeFixHints
      ? '| -------- | ------ | ---- | -------- | ------- | ------------- |'
      : '| -------- | ------ | ---- | -------- | ------- |';
    lines.push('', '### Top Findings', '', headerRow, delimRow);
    for (const item of shown) {
      lines.push(renderRow(item));
    }
    if (displayFindings.length > shown.length) {
      const remaining = displayFindings.slice(maxShown, maxShown + 200);
      lines.push(
        '',
        '<details>',
        `<summary>Show remaining ${displayFindings.length - shown.length} finding(s)</summary>`,
        '',
        headerRow,
        delimRow
      );
      for (const item of remaining) {
        lines.push(renderRow(item));
      }
      if (displayFindings.length > maxShown + remaining.length) {
        lines.push(
          '',
          `_Showing top ${maxShown + remaining.length} of ${displayFindings.length} finding(s). Inspect the SARIF 2.1.0 report for the complete list._`
        );
      }
      lines.push('', '</details>');
    }
  }

  const deltaSection = formatAttackDeltaMarkdownSection(attackDelta);
  if (deltaSection) {
    lines.push(deltaSection);
  }
  return `${lines.join('\n')}\n`;
}

export function formatPrCommentMarkdown(
  gate,
  engineStatuses = [],
  sarifPath = 'panoptes-results.sarif',
  attackDelta = null,
  findings = [],
  options = {}
) {
  const displayFindings =
    Array.isArray(findings) && findings.length > 0
      ? findings
      : Array.isArray(gate.blockingFindings)
        ? gate.blockingFindings
        : [];
  const deltaSection = formatAttackDeltaMarkdownSection(attackDelta);
  return formatPrMarkdownReport(
    {
      passed: Boolean(gate.passed),
      failOn: gate.failOn,
      failOnPartialEngine: Boolean(gate.failOnPartialEngine),
      partialEngine: Boolean(gate.partialEngine),
      partialEngineCount: gate.partialEngineCount,
      partialEngineBlocked: Boolean(gate.partialEngineBlocked),
      totalFindings: gate.totalCount,
      blockingFindings: gate.blockingCount,
      counts: gate.counts,
      engineStatuses,
      findings: displayFindings,
      sarifOutput: sarifPath,
      diffScope: options?.diffScope ?? null,
      licenseGate: gate.licenseGate ?? null,
    },
    {
      includeFixHints: options?.includeFixHints !== false,
      ...(deltaSection ? { attackDeltaMarkdown: deltaSection } : {}),
    }
  );
}

/**
 * Parse and normalize a Pre-Merge Attack-Path Delta JSON report into redacted SARIF findings
 * and structured blast-radius counts with zero external dependencies.
 */
export function parseAttackDeltaReport(rawDocument, rootDir = '') {
  if (!isObject(rawDocument)) {
    throw new Error('Invalid --attack-delta JSON: expected an object.');
  }
  const blast = isObject(rawDocument.blastRadiusDelta) ? rawDocument.blastRadiusDelta : {};
  const rawNewPaths = Array.isArray(rawDocument.newPaths) ? rawDocument.newPaths : [];
  const rawShortened = Array.isArray(rawDocument.shortenedPaths) ? rawDocument.shortenedPaths : [];
  const rawElevated = Array.isArray(rawDocument.elevatedPaths) ? rawDocument.elevatedPaths : [];
  const rawRemoved = Array.isArray(rawDocument.removedPaths) ? rawDocument.removedPaths : [];
  const rawHardened = Array.isArray(rawDocument.hardenedPaths) ? rawDocument.hardenedPaths : [];
  const rawToxics = Array.isArray(rawDocument.newToxicCombinations)
    ? rawDocument.newToxicCombinations
    : [];
  const rawResolvedToxics = Array.isArray(rawDocument.resolvedToxicCombinations)
    ? rawDocument.resolvedToxicCombinations
    : [];

  const nonNegInt = (val, fallback) => {
    const num = Number(val);
    return Number.isInteger(num) && num >= 0 ? num : fallback;
  };
  const signedInt = (val, fallback = 0) => {
    const num = Number(val);
    return Number.isInteger(num) ? num : fallback;
  };

  const rawVerdict =
    typeof rawDocument.verdict === 'string' ? rawDocument.verdict.toLowerCase() : '';
  const verdict = ['block', 'warn', 'pass', 'improved'].includes(rawVerdict)
    ? rawVerdict
    : rawNewPaths.length > 0 || rawToxics.length > 0
      ? 'block'
      : rawShortened.length > 0 || rawElevated.length > 0
        ? 'warn'
        : rawRemoved.length > 0 || rawHardened.length > 0 || rawResolvedToxics.length > 0
          ? 'improved'
          : 'pass';

  const findings = [];
  const newChains = [];
  const toxicCombinations = [];

  for (const item of rawNewPaths) {
    if (!isObject(item)) continue;
    const severity = normalizeSeverity(item.severity, 'high');
    const source = isObject(item.primarySource) ? item.primarySource : {};
    const path = normalizeRelativePath(source.path ?? 'repository', rootDir);
    const startLine = positiveLine(source.line);
    const asciiChain = boundText(
      typeof item.asciiChain === 'string' && item.asciiChain.trim()
        ? item.asciiChain
        : `${String(item.entrypointId ?? 'entrypoint')} -> ${String(item.crownJewelId ?? 'crown-jewel')}`,
      500
    );
    const riskScore = nonNegInt(item.pathRiskScore, 75);
    const pathId = typeof item.pathId === 'string' && item.pathId ? item.pathId : asciiChain;
    const codeFlows = buildCodeFlowsFromSteps(item.steps, path, startLine, rootDir);
    newChains.push({ severity, riskScore, asciiChain, pathId });
    findings.push({
      engine: 'attack-delta',
      ruleId: 'panoptes-attack-delta:new-attack-path',
      severity,
      path,
      startLine,
      endLine: startLine,
      title: boundText(`New attack path (risk ${riskScore}/100) in ${path}`, 240),
      message: boundText(
        `New attack path introduced (risk ${riskScore}/100, hops ${nonNegInt(item.hopCount, 1)}, barrier ${nonNegInt(item.totalBarrier, 0)}): ${asciiChain}`
      ),
      remediation:
        'Break the newly introduced graph edge or enforce authentication, MFA, and least-privilege access before merging.',
      dedupKey: `attack-delta:new-path:${pathId}`,
      ...(codeFlows ? { codeFlows } : {}),
    });
  }

  let blockingShortenedPathCount = 0;
  for (const item of rawShortened) {
    if (!isObject(item)) continue;
    const cand = isObject(item.candidatePath) ? item.candidatePath : {};
    const severity = normalizeSeverity(cand.severity ?? item.severity, 'high');
    const source = isObject(cand.primarySource) ? cand.primarySource : {};
    const path = normalizeRelativePath(source.path ?? 'repository', rootDir);
    const startLine = positiveLine(source.line);
    const asciiChain = boundText(
      typeof cand.asciiChain === 'string' && cand.asciiChain.trim()
        ? cand.asciiChain
        : `${String(item.entrypointId ?? 'entrypoint')} -> ${String(item.crownJewelId ?? 'crown-jewel')}`,
      500
    );
    const candidateBarrier = nonNegInt(item.candidateBarrier, nonNegInt(cand.totalBarrier, 1));
    const baselineBarrier =
      item.baselineBarrier !== undefined && item.baselineBarrier !== null
        ? nonNegInt(item.baselineBarrier, -1)
        : isObject(item.baselinePath)
          ? nonNegInt(item.baselinePath.totalBarrier, -1)
          : -1;
    const barrierWeakened = baselineBarrier >= 0 && candidateBarrier < baselineBarrier;
    if (
      (severity === 'critical' || severity === 'high') &&
      (candidateBarrier === 0 || barrierWeakened)
    ) {
      blockingShortenedPathCount += 1;
    }
    const reason = boundText(
      typeof item.reason === 'string' && item.reason.trim()
        ? item.reason
        : 'Defensive barrier or hop count decreased',
      240
    );
    const pathId = typeof item.pathId === 'string' && item.pathId ? item.pathId : asciiChain;
    const codeFlows = buildCodeFlowsFromSteps(cand.steps ?? item.steps, path, startLine, rootDir);
    findings.push({
      engine: 'attack-delta',
      ruleId: 'panoptes-attack-delta:shortened-attack-path',
      severity,
      path,
      startLine,
      endLine: startLine,
      title: boundText(`Shortened attack path in ${path}`, 240),
      message: boundText(`Shortened attack path (${reason}): ${asciiChain}`),
      remediation:
        'Restore removed authentication/MFA middleware or remove the shortcut trust edge.',
      dedupKey: `attack-delta:shortened:${pathId}:${candidateBarrier}`,
      ...(codeFlows ? { codeFlows } : {}),
    });
  }

  for (const item of rawElevated) {
    if (!isObject(item)) continue;
    const cand = isObject(item.candidatePath) ? item.candidatePath : {};
    const severity = normalizeSeverity(cand.severity ?? item.severity, 'medium');
    const source = isObject(cand.primarySource) ? cand.primarySource : {};
    const path = normalizeRelativePath(source.path ?? 'repository', rootDir);
    const startLine = positiveLine(source.line);
    const asciiChain = boundText(
      typeof cand.asciiChain === 'string' && cand.asciiChain.trim()
        ? cand.asciiChain
        : `${String(item.entrypointId ?? 'entrypoint')} -> ${String(item.crownJewelId ?? 'crown-jewel')}`,
      500
    );
    const reason = boundText(
      typeof item.reason === 'string' && item.reason.trim()
        ? item.reason
        : 'Attack-path risk score increased',
      240
    );
    const pathId = typeof item.pathId === 'string' && item.pathId ? item.pathId : asciiChain;
    const codeFlows = buildCodeFlowsFromSteps(cand.steps ?? item.steps, path, startLine, rootDir);
    findings.push({
      engine: 'attack-delta',
      ruleId: 'panoptes-attack-delta:elevated-attack-path',
      severity,
      path,
      startLine,
      endLine: startLine,
      title: boundText(`Elevated attack path risk in ${path}`, 240),
      message: boundText(`Elevated attack path (${reason}): ${asciiChain}`),
      remediation: 'Patch vulnerable dependencies or reduce privileges along this reachable path.',
      dedupKey: `attack-delta:elevated:${pathId}`,
      ...(codeFlows ? { codeFlows } : {}),
    });
  }

  for (const item of rawToxics) {
    if (!isObject(item) || typeof item.ruleId !== 'string') continue;
    const severity = normalizeSeverity(item.severity, 'critical');
    const source = isObject(item.source) ? item.source : {};
    const path = normalizeRelativePath(source.path ?? 'repository', rootDir);
    const startLine = positiveLine(source.line);
    const ruleSegment = sanitizeRuleSegment(item.ruleId);
    const ruleId = formatRuleId('panoptes-attack-delta:toxic', ruleSegment);
    const asciiChain = boundText(
      typeof item.asciiChain === 'string' && item.asciiChain.trim() ? item.asciiChain : ruleSegment,
      500
    );
    const title = boundText(
      typeof item.title === 'string' && item.title.trim()
        ? item.title
        : `Toxic combination ${ruleSegment}`,
      240
    );
    const remediation = boundText(
      typeof item.remediation === 'string' && item.remediation.trim()
        ? item.remediation
        : 'Eliminate one or more layers of this toxic combination before merging.',
      500
    );
    const findingId =
      typeof item.findingId === 'string' && item.findingId
        ? item.findingId
        : `${ruleSegment}:${asciiChain}`;
    toxicCombinations.push({ ruleId: item.ruleId, severity, title, asciiChain, findingId });
    findings.push({
      engine: 'attack-delta',
      ruleId,
      severity,
      path,
      startLine,
      endLine: startLine,
      title,
      message: boundText(`Toxic combination (${item.ruleId}): ${title} -- ${asciiChain}`),
      remediation,
      dedupKey: `attack-delta:toxic:${findingId}`,
    });
  }

  const summary = {
    status: 'executed',
    verdict,
    newPathCount: nonNegInt(blast.newPathCount, rawNewPaths.length),
    shortenedPathCount: nonNegInt(blast.shortenedPathCount, rawShortened.length),
    blockingShortenedPathCount,
    elevatedPathCount: nonNegInt(blast.elevatedPathCount, rawElevated.length),
    removedPathCount: nonNegInt(blast.removedPathCount, rawRemoved.length),
    hardenedPathCount: nonNegInt(blast.hardenedPathCount, rawHardened.length),
    newToxicCombinationCount: nonNegInt(blast.newToxicCombinationCount, rawToxics.length),
    resolvedToxicCombinationCount: nonNegInt(
      blast.resolvedToxicCombinationCount,
      rawResolvedToxics.length
    ),
    newlyReachableCrownJewelCount: nonNegInt(
      blast.newlyReachableCrownJewelCount,
      Array.isArray(blast.newlyReachableCrownJewels) ? blast.newlyReachableCrownJewels.length : 0
    ),
    netRiskDelta: signedInt(blast.netRiskDelta, 0),
    newChains,
    toxicCombinations,
  };

  return { summary, findings };
}

/**
 * Evaluate attack-path delta gating policies (`--fail-on-new-attack-paths` and
 * `--fail-on-toxic-combinations`).
 */
export function evaluateAttackDeltaGate(
  attackDeltaSummary,
  { failOnNewAttackPaths = false, failOnToxicCombinations = false } = {}
) {
  if (!attackDeltaSummary || attackDeltaSummary.status !== 'executed') {
    if (failOnNewAttackPaths || failOnToxicCombinations) {
      return {
        evaluated: false,
        passed: false,
        blockingCount: 1,
        blockingReasons: [
          'Attack-path delta gate enabled (--fail-on-new-attack-paths / --fail-on-toxic-combinations) without an executed --attack-delta report (fail-closed).',
        ],
      };
    }
    return {
      evaluated: false,
      passed: true,
      blockingCount: 0,
      blockingReasons: [],
    };
  }
  const blockingReasons = [];
  let blockingCount = 0;

  if (failOnNewAttackPaths) {
    const pathBlockers =
      attackDeltaSummary.newPathCount + attackDeltaSummary.blockingShortenedPathCount;
    if (pathBlockers > 0 || attackDeltaSummary.newlyReachableCrownJewelCount > 0) {
      const effectiveCount = Math.max(
        pathBlockers,
        attackDeltaSummary.newlyReachableCrownJewelCount
      );
      blockingCount += effectiveCount;
      blockingReasons.push(
        `PR introduces ${attackDeltaSummary.newPathCount} new attack path(s), ${attackDeltaSummary.blockingShortenedPathCount} weakened critical/high shortened path(s), and ${attackDeltaSummary.newlyReachableCrownJewelCount} newly reachable crown jewel(s)`
      );
    }
  }

  if (failOnToxicCombinations && attackDeltaSummary.newToxicCombinationCount > 0) {
    blockingCount += attackDeltaSummary.newToxicCombinationCount;
    blockingReasons.push(
      `PR introduces ${attackDeltaSummary.newToxicCombinationCount} new multi-layer toxic combination(s)`
    );
  }

  return {
    evaluated: true,
    passed: blockingReasons.length === 0,
    blockingCount,
    blockingReasons,
  };
}

async function uploadReceiptToPanoptes({
  panoptesUrl,
  token,
  sarifText,
  repository,
  workspace,
  branch,
  commitSha,
  channel,
}) {
  let parsed;
  try {
    parsed = new URL(panoptesUrl);
  } catch {
    throw new Error('Invalid --panoptes-url value. Provide a valid https:// origin.');
  }
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error(
      'Refusing non-HTTPS --panoptes-url (only loopback http://127.0.0.1 is permitted for local tests).'
    );
  }
  const base = parsed.origin;
  const payload = {
    repository,
    workspace: workspace || '.',
    branch,
    commit_sha: commitSha,
    channel: channel || 'Panoptes Action',
    report: sarifText,
  };
  const headers = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };
  const previewRes = await fetch(`${base}/api/v1/capabilities/intake.preview`, {
    method: 'POST',
    redirect: 'error',
    signal: globalThis.AbortSignal.timeout(30_000),
    headers,
    body: JSON.stringify(payload),
  });
  if (!previewRes.ok) {
    throw new Error(`Panoptes intake preview failed with HTTP ${previewRes.status}.`);
  }
  const previewBody = await previewRes.json();
  const digest = previewBody?.result?.digest;
  if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) {
    throw new Error('Panoptes intake preview returned an unexpected response.');
  }
  const applyRes = await fetch(`${base}/api/v1/capabilities/intake.apply`, {
    method: 'POST',
    redirect: 'error',
    signal: globalThis.AbortSignal.timeout(30_000),
    headers,
    body: JSON.stringify({ ...payload, digest }),
  });
  if (!applyRes.ok) {
    throw new Error(`Panoptes intake apply failed with HTTP ${applyRes.status}.`);
  }
  const applyBody = await applyRes.json();
  const rawId = applyBody?.result?.id;
  if (
    typeof rawId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(rawId)
  ) {
    return null;
  }
  // Reconstruct validated UUID strictly from a constant alphabet so untrusted network strings
  // never propagate directly into local summary files.
  const alphabet = '0123456789abcdef-';
  const lower = rawId.toLowerCase();
  let safeId = '';
  for (let i = 0; i < 36; i += 1) {
    const idx = alphabet.indexOf(lower[i]);
    if (idx < 0) return null;
    safeId += alphabet[idx];
  }
  return safeId;
}

export function parseEngineStatusRecords(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return [];
  const entries = [];
  const pushItem = (item) => {
    if (!isObject(item) || typeof item.engine !== 'string') return;
    const engine = normalizeEngineName(item.engine);
    if (!engine) return;
    const rawStatus = typeof item.status === 'string' ? item.status.trim().toLowerCase() : 'failed';
    const status =
      rawStatus === 'executed' || rawStatus === 'failed' || rawStatus === 'not_run'
        ? rawStatus
        : 'failed';
    const exitCode =
      typeof item.exitCode === 'number' && Number.isInteger(item.exitCode)
        ? item.exitCode
        : typeof item.exit_code === 'number' && Number.isInteger(item.exit_code)
          ? item.exit_code
          : undefined;
    const rawErr =
      typeof item.error === 'string'
        ? item.error
        : typeof item.message === 'string'
          ? item.message
          : typeof item.reason === 'string'
            ? item.reason
            : '';
    const error = rawErr.trim() ? sanitizePlainInline(rawErr, 200) : undefined;
    entries.push({
      engine,
      status,
      ...(exitCode !== undefined ? { exitCode } : {}),
      ...(error ? { error } : {}),
    });
  };

  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      for (const item of parsed) pushItem(item);
      return entries;
    }
    if (isObject(parsed) && Array.isArray(parsed.engines)) {
      for (const item of parsed.engines) pushItem(item);
      return entries;
    }
    if (isObject(parsed)) {
      pushItem(parsed);
      return entries;
    }
  } catch {
    // Fall through to JSONL parsing.
  }

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    try {
      pushItem(JSON.parse(line));
    } catch {
      // Ignore malformed lines in JSONL status stream.
    }
  }
  return entries;
}

export function usageText() {
  return [
    'Panoptes unified SARIF 2.1.0 normalizer and PR gate',
    '',
    'Usage:',
    '  node scripts/panoptes-sarif-gate.mjs [options]',
    '',
    'Options:',
    '  --input <engine=file>        Add an engine JSON report (repeatable)',
    '  --input-dir <dir>            Auto-discover <engine>.json files in directory',
    '  --engines <csv>              Requested engine list for executed/failed/not_run accounting',
    '  --engine-status-file <file>  Optional JSON/JSONL file listing per-engine failures or exit codes',
    '  --failed-engine <eng[=msg]>  Record a scanner engine failure explicitly (repeatable)',
    '  --root <dir>                 Workspace root used to relativize paths',
    '  --git-root <dir>             Host git directory for --diff-base (defaults to --root)',
    '  --diff-base <git-ref>        Filter findings to files changed since <git-ref> (plus lockfiles/manifests when a lockfile changes)',
    '  --fail-on <level>            critical | high | medium | low | none (default: high)',
    '  --fail-on-partial-engine     Fail the gate (exit 1) when any requested engine failed or did not run',
    '  --attack-delta <file>        Optional Pre-Merge Attack-Path Delta JSON report',
    '  --fail-on-new-attack-paths   Fail when the attack-delta report adds new attack paths',
    '  --fail-on-toxic-combinations Fail when the attack-delta report adds new toxic combinations',
    '  --license-report <file>      License report the scanner image writes from OSV-Scanner output',
    '  --fail-on-license-violation  Fail on a license the policy denies, and when no whole license report was read',
    '  --include-fix-hints          Include deterministic zero-LLM suggested fix hints in Markdown summaries and PR comments (default: on)',
    '  --no-include-fix-hints       Omit suggested fix hints in Markdown summaries and PR comments',
    '  --format <fmt>               Stdout format: table | pr-markdown (default: table)',
    '  --summary-markdown <file>    Optional path to write strictly sanitized Markdown summary table',
    '  --pr-comment-out <file>      Optional path to write sticky PR comment Markdown report',
    '  --output <file>              Output SARIF 2.1.0 path (default: panoptes-results.sarif)',
    '  --summary-json <file>        Optional JSON gate summary output path',
    '  --github-step-summary        Append Markdown summary to $GITHUB_STEP_SUMMARY when set',
    '  --panoptes-url <origin>      Optional Panoptes desk origin for receipt upload (reads PANOPTES_TOKEN)',
    '  --repo <owner/repo>          Repository slug for receipt upload',
    '  --branch <name>              Git branch for receipt upload',
    '  --commit <sha>               Full 40-char commit SHA for receipt upload',
    '  --workspace <path>           Workspace path for receipt upload (default: .)',
    '  --channel <label>            Intake channel label (default: Panoptes Action)',
    '  --no-exit-on-fail            Write SARIF and exit 0 while recording gate failure in summary JSON',
    '  --help, -h                   Show this message',
  ].join('\n');
}

export function parseCliArgs(argv) {
  const options = {
    help: false,
    inputs: [],
    inputDir: '',
    engines: [],
    engineStatusFile: '',
    failedEngines: [],
    rootDir: process.cwd(),
    gitRoot: '',
    diffBase: '',
    failOn: 'high',
    failOnPartialEngine: false,
    attackDelta: '',
    failOnNewAttackPaths: false,
    failOnToxicCombinations: false,
    licenseReport: '',
    failOnLicenseViolation: false,
    includeFixHints: true,
    format: 'table',
    summaryMarkdown: '',
    prCommentOut: '',
    output: 'panoptes-results.sarif',
    summaryJson: '',
    githubStepSummary: false,
    panoptesUrl: '',
    repo: '',
    branch: '',
    commit: '',
    workspace: '.',
    channel: 'Panoptes Action',
    noExitOnFail: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--input': {
        const spec = next();
        const eq = spec.indexOf('=');
        if (eq <= 0 || eq === spec.length - 1) {
          throw new Error(`Invalid --input "${spec}". Expected <engine>=<path>.`);
        }
        options.inputs.push({ engine: spec.slice(0, eq), file: spec.slice(eq + 1) });
        break;
      }
      case '--input-dir':
        options.inputDir = next();
        break;
      case '--engines':
        options.engines = next()
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        break;
      case '--engine-status-file':
        options.engineStatusFile = next();
        break;
      case '--failed-engine': {
        const spec = next();
        const eq = spec.indexOf('=');
        const rawEngine = eq >= 0 ? spec.slice(0, eq) : spec;
        const reason = eq >= 0 ? spec.slice(eq + 1).trim() : '';
        const engine = normalizeEngineName(rawEngine);
        if (!engine) {
          throw new Error(`Unsupported engine in --failed-engine: ${rawEngine}`);
        }
        options.failedEngines.push({
          engine,
          ...(reason ? { error: sanitizePlainInline(reason, 200) } : {}),
        });
        break;
      }
      case '--root':
        options.rootDir = next();
        break;
      case '--git-root':
        options.gitRoot = next();
        break;
      case '--diff-base':
        options.diffBase = validateGitDiffRef(next(), '--diff-base');
        break;
      case '--include-fix-hints':
        options.includeFixHints = true;
        break;
      case '--no-include-fix-hints':
        options.includeFixHints = false;
        break;
      case '--format': {
        const rawFmt = next().trim().toLowerCase();
        if (rawFmt !== 'table' && rawFmt !== 'pr-markdown') {
          throw new Error(`Unsupported --format "${rawFmt}". Expected table or pr-markdown.`);
        }
        options.format = rawFmt;
        break;
      }
      case '--fail-on':
        options.failOn = next();
        break;
      case '--fail-on-partial-engine':
        options.failOnPartialEngine = true;
        break;
      case '--attack-delta':
        options.attackDelta = next();
        break;
      case '--fail-on-new-attack-paths':
        options.failOnNewAttackPaths = true;
        break;
      case '--fail-on-toxic-combinations':
        options.failOnToxicCombinations = true;
        break;
      case '--license-report':
        options.licenseReport = next();
        break;
      case '--fail-on-license-violation':
        options.failOnLicenseViolation = true;
        break;
      case '--summary-markdown':
        options.summaryMarkdown = next();
        break;
      case '--pr-comment-out':
        options.prCommentOut = next();
        break;
      case '--output':
        options.output = next();
        break;
      case '--summary-json':
        options.summaryJson = next();
        break;
      case '--github-step-summary':
        options.githubStepSummary = true;
        break;
      case '--panoptes-url':
        options.panoptesUrl = next();
        break;
      case '--repo':
        options.repo = next();
        break;
      case '--branch':
        options.branch = next();
        break;
      case '--commit':
        options.commit = next();
        break;
      case '--workspace':
        options.workspace = next();
        break;
      case '--channel':
        options.channel = next();
        break;
      case '--no-exit-on-fail':
        options.noExitOnFail = true;
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  return options;
}

/**
 * Execute the full normalization, redaction, SARIF emission, gating, and optional receipt upload.
 */
export async function runSarifGate(options, env = process.env) {
  if ((options.failOnNewAttackPaths || options.failOnToxicCombinations) && !options.attackDelta) {
    throw new Error(
      'Attack-path delta gate enabled (--fail-on-new-attack-paths / --fail-on-toxic-combinations) without --attack-delta report. Provide --attack-delta <file> (failing closed).'
    );
  }

  const inputSpecs = [...options.inputs];
  if (options.inputDir && existsSync(options.inputDir)) {
    const entries = readdirSync(options.inputDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
      const base = entry.name.slice(0, -'.json'.length);
      const engine = normalizeEngineName(base);
      if (engine) {
        if (engine === 'attack-delta' && options.attackDelta) continue;
        inputSpecs.push({ engine, file: resolve(options.inputDir, entry.name) });
      }
    }
  }

  const requested =
    options.engines.length > 0
      ? options.engines.map((name) => {
          const normalized = normalizeEngineName(name);
          if (!normalized) throw new Error(`Unsupported engine in --engines: ${name}`);
          return normalized;
        })
      : [...new Set(inputSpecs.map((spec) => normalizeEngineName(spec.engine)).filter(Boolean))];

  const executedSet = new Set();
  const failedEnginesMap = new Map();
  const perEngineCounts = new Map();
  const rawFindings = [];

  const statusFileCandidates = [];
  if (options.engineStatusFile) {
    if (!existsSync(options.engineStatusFile)) {
      throw new Error(`Engine status file not found: ${options.engineStatusFile}`);
    }
    statusFileCandidates.push(options.engineStatusFile);
  } else if (options.inputDir && existsSync(options.inputDir)) {
    for (const defaultName of ['engine-status.jsonl', 'engine-status.json']) {
      const candidate = resolve(options.inputDir, defaultName);
      if (existsSync(candidate)) statusFileCandidates.push(candidate);
    }
  }

  for (const statusFile of statusFileCandidates) {
    const records = parseEngineStatusRecords(readFileSync(statusFile, 'utf8'));
    for (const rec of records) {
      if (rec.status === 'failed') {
        failedEnginesMap.set(rec.engine, {
          ...(rec.exitCode !== undefined ? { exitCode: rec.exitCode } : {}),
          error: rec.error || 'Scanner engine exited with a non-zero status.',
        });
      }
    }
  }

  if (Array.isArray(options.failedEngines)) {
    for (const item of options.failedEngines) {
      const engine = normalizeEngineName(typeof item === 'string' ? item : item?.engine);
      if (!engine) continue;
      const errMsg =
        typeof item === 'object' && item && typeof item.error === 'string' && item.error.trim()
          ? sanitizePlainInline(item.error, 200)
          : 'Scanner engine failed during execution.';
      const exitCode =
        typeof item === 'object' && item && typeof item.exitCode === 'number'
          ? item.exitCode
          : undefined;
      failedEnginesMap.set(engine, {
        ...(exitCode !== undefined ? { exitCode } : {}),
        error: errMsg,
      });
    }
  }

  for (const spec of inputSpecs) {
    const engine = normalizeEngineName(spec.engine);
    if (!engine) throw new Error(`Unsupported scanner engine: ${spec.engine}`);
    if (!existsSync(spec.file)) continue;
    if (failedEnginesMap.has(engine)) continue;
    const text = readFileSync(spec.file, 'utf8').trim();
    if (!text || text === 'null') {
      executedSet.add(engine);
      perEngineCounts.set(engine, perEngineCounts.get(engine) ?? 0);
      continue;
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      failedEnginesMap.set(engine, {
        error: `Malformed JSON report from ${engine}.`,
      });
      continue;
    }
    executedSet.add(engine);
    const normalized = normalizeEngineFindings(engine, parsed, { rootDir: options.rootDir });
    rawFindings.push(...normalized);
    perEngineCounts.set(engine, (perEngineCounts.get(engine) ?? 0) + normalized.length);
  }

  const licenseReport =
    options.failOnLicenseViolation || options.licenseReport
      ? parseLicenseReport(
          options.licenseReport && existsSync(options.licenseReport)
            ? readFileSync(options.licenseReport, 'utf8')
            : undefined,
          options.rootDir
        )
      : null;
  if (licenseReport) {
    rawFindings.push(...licenseReport.findings);
    if (licenseReport.findings.length > 0) {
      perEngineCounts.set(
        'osv-scanner',
        (perEngineCounts.get('osv-scanner') ?? 0) + licenseReport.findings.length
      );
    }
  }

  let attackDeltaSummary = null;
  let attackDeltaFindings = [];
  if (options.attackDelta) {
    if (!existsSync(options.attackDelta)) {
      throw new Error(`Attack-path delta report not found: ${options.attackDelta}`);
    }
    const deltaRawText = readFileSync(options.attackDelta, 'utf8').trim();
    if (!deltaRawText) {
      throw new Error(`Attack-path delta report is empty: ${options.attackDelta}`);
    }
    const deltaDoc = JSON.parse(deltaRawText);
    const parsedDelta = parseAttackDeltaReport(deltaDoc, options.rootDir);
    attackDeltaSummary = parsedDelta.summary;
    attackDeltaFindings = parsedDelta.findings;
  }

  const attackDeltaGate = evaluateAttackDeltaGate(attackDeltaSummary, {
    failOnNewAttackPaths: Boolean(options.failOnNewAttackPaths),
    failOnToxicCombinations: Boolean(options.failOnToxicCombinations),
  });

  const attackDeltaState = attackDeltaSummary
    ? {
        ...attackDeltaSummary,
        passed: attackDeltaGate.passed,
        blockingCount: attackDeltaGate.blockingCount,
        blockingReasons: attackDeltaGate.blockingReasons,
      }
    : {
        status: 'not_run',
        verdict: 'not_run',
        passed: true,
        blockingCount: 0,
        blockingReasons: [],
        newPathCount: 0,
        shortenedPathCount: 0,
        blockingShortenedPathCount: 0,
        elevatedPathCount: 0,
        removedPathCount: 0,
        hardenedPathCount: 0,
        newToxicCombinationCount: 0,
        resolvedToxicCombinationCount: 0,
        newlyReachableCrownJewelCount: 0,
        netRiskDelta: 0,
        newChains: [],
        toxicCombinations: [],
      };

  let diffScope = null;
  let effectiveRawFindings = rawFindings;
  let effectiveAttackDeltaFindings = attackDeltaFindings;
  const effectivePerEngineCounts = new Map(perEngineCounts);

  if (options.diffBase) {
    const gitTargetDir = options.gitRoot || options.rootDir || process.cwd();
    const gitDiff = resolveGitChangedFiles(gitTargetDir, {
      mode: 'diff',
      ref: options.diffBase,
      flagLabel: '--diff-base',
    });
    const rawFiltered = filterFindingsByChangedFiles(rawFindings, gitDiff.changedFiles, {
      hasLockfileChange: gitDiff.hasLockfileChange,
    });
    const deltaFiltered = filterFindingsByChangedFiles(attackDeltaFindings, gitDiff.changedFiles, {
      hasLockfileChange: gitDiff.hasLockfileChange,
    });
    effectiveRawFindings = rawFiltered.findings;
    effectiveAttackDeltaFindings = deltaFiltered.findings;
    effectivePerEngineCounts.clear();
    for (const item of effectiveRawFindings) {
      effectivePerEngineCounts.set(
        item.engine,
        (effectivePerEngineCounts.get(item.engine) ?? 0) + 1
      );
    }
    diffScope = {
      mode: 'diff',
      ref: gitDiff.ref,
      baseCommit: gitDiff.baseCommit,
      changedFiles: gitDiff.changedFiles,
      changedFilesScanned: gitDiff.changedFilesScanned,
      hasLockfileChange: gitDiff.hasLockfileChange,
      totalUnfilteredFindings: rawFiltered.totalBeforeFilter + deltaFiltered.totalBeforeFilter,
      filteredOutFindings: rawFiltered.filteredOutCount + deltaFiltered.filteredOutCount,
      fastPathEmptyDiff: gitDiff.changedFilesScanned === 0,
    };
  }

  const allTrackedEngines = [
    ...new Set([...requested, ...executedSet, ...failedEnginesMap.keys()]),
  ].filter((engine) => !(attackDeltaSummary && engine === 'attack-delta'));
  const enginesFailed = allTrackedEngines.filter((engine) => failedEnginesMap.has(engine));
  const enginesExecuted = allTrackedEngines.filter(
    (engine) => executedSet.has(engine) && !failedEnginesMap.has(engine)
  );
  const enginesNotRun = allTrackedEngines.filter(
    (engine) => !executedSet.has(engine) && !failedEnginesMap.has(engine)
  );
  const engineStatuses = allTrackedEngines.map((engine) => {
    const failedInfo = failedEnginesMap.get(engine);
    if (failedInfo) {
      return {
        engine,
        status: 'failed',
        findings: 0,
        ...(failedInfo.exitCode !== undefined ? { exitCode: failedInfo.exitCode } : {}),
        ...(failedInfo.error ? { error: failedInfo.error } : {}),
      };
    }
    return {
      engine,
      status: executedSet.has(engine) ? 'executed' : 'not_run',
      findings: effectivePerEngineCounts.get(engine) ?? 0,
    };
  });
  if (attackDeltaSummary) {
    engineStatuses.push({
      engine: 'attack-delta',
      status: 'executed',
      findings: effectiveAttackDeltaFindings.length,
    });
  }

  const partialEngineReasons = [];
  for (const row of engineStatuses) {
    if (row.status === 'failed') {
      const codeSuffix = typeof row.exitCode === 'number' ? ` (exit ${row.exitCode})` : '';
      const errSuffix = row.error ? `: ${row.error}` : '';
      partialEngineReasons.push(`Engine ${row.engine} failed${codeSuffix}${errSuffix}`);
    } else if (row.status === 'not_run') {
      partialEngineReasons.push(`Engine ${row.engine} did not run (missing report)`);
    }
  }
  const partialEngineCount = enginesFailed.length + enginesNotRun.length;
  const partialEngine = partialEngineCount > 0;
  const failOnPartialEngine = Boolean(options.failOnPartialEngine);
  const partialEngineBlocked = failOnPartialEngine && partialEngine;

  const { findings: dedupedStatic, duplicatesRemoved: staticDupes } =
    deduplicateFindings(effectiveRawFindings);
  const { findings: deduped, duplicatesRemoved } = deduplicateFindings([
    ...effectiveRawFindings,
    ...effectiveAttackDeltaFindings,
  ]);
  const sarif = buildSarifDocument(deduped, {
    enginesRequested: attackDeltaSummary ? [...new Set([...requested, 'attack-delta'])] : requested,
    enginesExecuted: attackDeltaSummary
      ? [...new Set([...enginesExecuted, 'attack-delta'])]
      : enginesExecuted,
    enginesFailed,
    enginesNotRun,
  });
  const staticGate = evaluateGate(dedupedStatic, options.failOn);
  const severityGate = evaluateGate(deduped, options.failOn);
  const attackDeltaSeverityGate = evaluateGate(effectiveAttackDeltaFindings, options.failOn);
  const allCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of deduped) {
    allCounts[item.severity] = (allCounts[item.severity] ?? 0) + 1;
  }
  const deniedLicenses = dedupedStatic.filter((item) => item.licenseAction === 'deny');
  const licensesToReview = dedupedStatic.filter((item) => item.licenseAction === 'warn').length;
  const licenseGate = licenseReport
    ? {
        enabled: Boolean(options.failOnLicenseViolation),
        status: licenseReport.status,
        reason: licenseReport.reason,
        passed: licenseReport.status === 'evaluated' && deniedLicenses.length === 0,
        denyCount: deniedLicenses.length,
        warnCount:
          licenseReport.warningsCut && licensesToReview > 0
            ? licenseReport.warnCount
            : licensesToReview,
        warnListed: licensesToReview,
        ignoredCount: licenseReport.ignoredCount,
        packages: licenseReport.packages,
        withoutLicense: licenseReport.withoutLicense,
        ecosystemsWithoutLicenses: licenseReport.ecosystemsWithoutLicenses,
        policySource: licenseReport.policySource,
        distributionContext: licenseReport.distributionContext,
      }
    : { enabled: false, status: 'not_run', reason: null, passed: true, denyCount: 0, warnCount: 0 };
  const licenseBlocked = licenseGate.enabled && !licenseGate.passed;
  const severityBlocked = new Set(staticGate.blockingFindings);
  const licenseOnlyBlockers = licenseBlocked
    ? deniedLicenses.filter((item) => !severityBlocked.has(item))
    : [];
  const licenseGap = licenseBlocked && licenseGate.status !== 'evaluated' ? 1 : 0;
  const combinedPassed =
    severityGate.passed && attackDeltaGate.passed && !partialEngineBlocked && !licenseBlocked;
  const combinedBlockingCount =
    staticGate.blockingCount +
    licenseOnlyBlockers.length +
    licenseGap +
    Math.max(attackDeltaSeverityGate.blockingCount, attackDeltaGate.blockingCount) +
    (partialEngineBlocked ? partialEngineCount : 0);
  const gate = {
    passed: combinedPassed,
    exitCode: combinedPassed ? 0 : 1,
    failOn: severityGate.failOn,
    failOnPartialEngine,
    partialEngine,
    partialEngineCount,
    partialEngineBlocked,
    partialEngineReasons,
    totalCount: deduped.length,
    blockingCount: combinedBlockingCount,
    counts: allCounts,
    blockingFindings: [...severityGate.blockingFindings, ...licenseOnlyBlockers],
    licenseGate,
    duplicatesRemoved: Math.max(staticDupes, duplicatesRemoved),
    attackDeltaPassed: attackDeltaGate.passed,
    attackDeltaBlockingReasons: attackDeltaGate.blockingReasons,
  };
  const sarifText = `${JSON.stringify(sarif, null, 2)}\n`;

  if (options.output) {
    mkdirSync(dirname(resolve(options.output)), { recursive: true });
    writeFileSync(options.output, sarifText, 'utf8');
  }

  let receiptId = null;
  if (options.panoptesUrl) {
    const token = env.PANOPTES_TOKEN || '';
    if (!token) {
      throw new Error(
        'PANOPTES_TOKEN environment variable is required when --panoptes-url is set.'
      );
    }
    if (!options.repo || !options.branch || !options.commit) {
      throw new Error(
        '--repo, --branch, and --commit are required when uploading receipts to Panoptes.'
      );
    }
    receiptId = await uploadReceiptToPanoptes({
      panoptesUrl: options.panoptesUrl,
      token,
      sarifText,
      repository: options.repo,
      workspace: options.workspace,
      branch: options.branch,
      commitSha: options.commit,
      channel: options.channel,
    });
  }

  const summary = {
    passed: gate.passed,
    gateResult: gate.passed ? 'pass' : 'fail',
    exitCode: gate.exitCode,
    failOn: gate.failOn,
    failOnPartialEngine,
    partialEngine,
    partialEngineCount,
    partialEngineBlocked,
    partialEngineReasons,
    failedEngines: enginesFailed,
    notRunEngines: enginesNotRun,
    totalCount: gate.totalCount,
    blockingCount: gate.blockingCount,
    duplicatesRemoved,
    counts: gate.counts,
    sarifOutput: options.output,
    summaryMarkdownOutput: options.summaryMarkdown || null,
    ...(diffScope
      ? {
          diffBase: diffScope.ref,
          changedFilesScanned: diffScope.changedFilesScanned,
          changed_files_scanned: diffScope.changedFilesScanned,
          totalUnfilteredFindings: diffScope.totalUnfilteredFindings,
          filteredOutFindings: diffScope.filteredOutFindings,
        }
      : {
          changedFilesScanned: 0,
          changed_files_scanned: 0,
        }),
    engineStatuses,
    attackDelta: {
      status: attackDeltaState.status,
      verdict: attackDeltaState.verdict,
      passed: attackDeltaState.passed,
      newPathCount: attackDeltaState.newPathCount,
      shortenedPathCount: attackDeltaState.shortenedPathCount,
      elevatedPathCount: attackDeltaState.elevatedPathCount,
      removedPathCount: attackDeltaState.removedPathCount,
      hardenedPathCount: attackDeltaState.hardenedPathCount,
      newToxicCombinationCount: attackDeltaState.newToxicCombinationCount,
      resolvedToxicCombinationCount: attackDeltaState.resolvedToxicCombinationCount,
      newlyReachableCrownJewelCount: attackDeltaState.newlyReachableCrownJewelCount,
      netRiskDelta: attackDeltaState.netRiskDelta,
      blockingReasons: attackDeltaState.blockingReasons,
    },
    licenseGate,
    receiptId,
  };

  if (options.summaryJson) {
    mkdirSync(dirname(resolve(options.summaryJson)), { recursive: true });
    // Keep the on-disk summary strictly local/boolean so network responses are never written to disk.
    const diskSummary = {
      passed: summary.passed,
      gateResult: summary.gateResult,
      exitCode: summary.exitCode,
      failOn: summary.failOn,
      failOnPartialEngine: summary.failOnPartialEngine,
      partialEngine: summary.partialEngine,
      partialEngineCount: summary.partialEngineCount,
      partialEngineBlocked: summary.partialEngineBlocked,
      partialEngineReasons: summary.partialEngineReasons,
      failedEngines: summary.failedEngines,
      notRunEngines: summary.notRunEngines,
      totalCount: summary.totalCount,
      blockingCount: summary.blockingCount,
      duplicatesRemoved: summary.duplicatesRemoved,
      counts: summary.counts,
      sarifOutput: summary.sarifOutput,
      summaryMarkdownOutput: summary.summaryMarkdownOutput,
      changedFilesScanned: summary.changedFilesScanned,
      changed_files_scanned: summary.changed_files_scanned,
      ...(diffScope
        ? {
            diffBase: diffScope.ref,
            totalUnfilteredFindings: diffScope.totalUnfilteredFindings,
            filteredOutFindings: diffScope.filteredOutFindings,
          }
        : {}),
      engineStatuses: summary.engineStatuses,
      attackDelta: summary.attackDelta,
      licenseGate: summary.licenseGate,
      receiptUploaded: receiptId !== null,
    };
    writeFileSync(options.summaryJson, `${JSON.stringify(diskSummary, null, 2)}\n`, 'utf8');
  }

  const includeFixHints = options.includeFixHints !== false;
  const markdownSummary = formatMarkdownSummary(
    gate,
    engineStatuses,
    options.output,
    attackDeltaSummary ? attackDeltaState : null,
    deduped,
    { includeFixHints, diffScope }
  );
  const prCommentMarkdown = formatPrCommentMarkdown(
    gate,
    engineStatuses,
    options.output,
    attackDeltaSummary ? attackDeltaState : null,
    deduped,
    { includeFixHints, diffScope }
  );

  if (options.summaryMarkdown) {
    mkdirSync(dirname(resolve(options.summaryMarkdown)), { recursive: true });
    writeFileSync(options.summaryMarkdown, markdownSummary, 'utf8');
  }

  if (options.prCommentOut) {
    mkdirSync(dirname(resolve(options.prCommentOut)), { recursive: true });
    writeFileSync(options.prCommentOut, prCommentMarkdown, 'utf8');
  }

  if (options.githubStepSummary && env.GITHUB_STEP_SUMMARY) {
    appendFileSync(env.GITHUB_STEP_SUMMARY, markdownSummary, 'utf8');
  }

  return {
    sarif,
    gate,
    summary,
    markdownSummary,
    prCommentMarkdown,
    table: formatSummaryTable(
      gate,
      engineStatuses,
      attackDeltaSummary ? attackDeltaState : null,
      deduped
    ),
  };
}

if (isCommand(import.meta)) {
  try {
    const options = parseCliArgs(process.argv.slice(2));
    if (options.help) {
      console.log(usageText());
      process.exitCode = 0;
    } else {
      const result = await runSarifGate(options, process.env);
      if (options.format === 'pr-markdown') {
        process.stdout.write(result.prCommentMarkdown);
      } else {
        console.log(result.table);
        if (result.summary.receiptId) {
          console.log(`Panoptes receipt: ${result.summary.receiptId}`);
        }
      }
      if (!options.noExitOnFail) {
        process.exitCode = result.gate.exitCode;
      }
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unexpected gate failure.';
    console.error(`Panoptes SARIF gate error: ${redactSecretsInText(message)}`);
    process.exitCode = 2;
  }
}
