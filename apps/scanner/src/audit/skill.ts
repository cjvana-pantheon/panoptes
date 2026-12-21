// Loads, verifies and renders prompts from the vendored cloudflare/security-audit-skill
// directory. Both manifest.json itself and every listed file's SHA-256 digest and byte size are
// checked against pinned constants before any vendored script is loaded or any prompt is rendered,
// so tampered or drifted vendor files fail closed.
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, existsSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  type PlannedAuditFile,
  type RankedAuditUnit,
} from '@panoptes/core';
import { redactSourceForAudit } from '@panoptes/models';
import { z } from 'zod';

/** Pinned SHA-256 of vendor/cloudflare-security-audit-skill/manifest.json. */
export const DEEP_AUDIT_MANIFEST_SHA256 =
  'f8346c21fec3a0cb899213834f439ba36eef6db9f93fb47db5f56ea746c91207';

const REQUIRED_VENDOR_FILES = [
  'LICENSE',
  'skills/security-audit/ATTACK-CLASSES.md',
  'skills/security-audit/FRAMEWORK-DEFAULTS.md',
  'skills/security-audit/attack-classes.cjs',
  'skills/security-audit/framework-defaults.cjs',
  'skills/security-audit/diff-review/gate.cjs',
  'skills/security-audit/diff-review/instructions.md',
  'skills/security-audit/diff-review/verify.md',
  'skills/security-audit/prompt-parts.md',
  'skills/security-audit/unit-review/candidate-rules.md',
  'skills/security-audit/unit-review/instructions.md',
  'skills/security-audit/unit-review/verify.md',
] as const;

const DATA_MARKER = '=== REVIEW DATA ===';
const CHANGE_MARKER = '=== CHANGE DATA ===';
const CHECK_MARKER = '=== CHECK DATA ===';

const OPEN_FACT: Record<'unit' | 'change', string> = {
  unit: 'a candidate that one fact outside your reading decides is an `open` item',
  change: 'a step that you cannot read lowers the confidence, as your instructions say',
};

/** Hard byte cap for the source packet body so prepared requests stay under audit_review's $1 cap. */
export const MAX_SOURCE_PACKET_BYTES = 72_000;
/** Hard byte cap for candidate metadata inside a verification prompt (separate from excerpts). */
export const MAX_VERIFY_CANDIDATES_BYTES = 24_000;
/** Hard byte cap for source excerpts inside a verification prompt (guaranteed never starved by candidates). */
export const MAX_VERIFY_EXCERPTS_BYTES = 46_000;
/** Hard byte cap for system instructions + attack classes. */
export const MAX_SYSTEM_PROMPT_BYTES = 34_000;
export const MAX_INLINE_FILE_BYTES = 48_000;
export const MAX_DIFF_BYTES = 60_000;
export const MAX_DETERMINISTIC_CONTEXT_BYTES = 4_096;

export interface DeterministicFindingSummary {
  readonly engine: string;
  readonly rule_id: string;
  readonly severity: string;
  readonly path: string;
  readonly line?: number | undefined;
}

const manifestSchema = z.object({
  repository: z.literal('https://github.com/cloudflare/security-audit-skill'),
  commit: z.string().regex(/^[0-9a-f]{40}$/),
  shortCommit: z.string().regex(/^[0-9a-f]{7}$/),
  license: z.literal('MIT'),
  copyright: z.string().min(1),
  skillVersion: z.string().regex(/^[0-9a-f]{12}$/),
  files: z.record(
    z.string(),
    z.object({
      sha256: z.string().regex(/^[0-9a-f]{64}$/),
      bytes: z.int().positive(),
    })
  ),
});

interface CompanionPick {
  readonly file: string;
  readonly score?: number;
  readonly words?: readonly string[];
  readonly sections?: readonly string[];
  readonly more?: readonly string[];
}

interface CompanionPartEntry {
  readonly core: string;
  readonly rules: string;
  readonly sections: readonly { readonly name: string; readonly text: string }[];
  readonly more: readonly { readonly name: string; readonly text: string }[];
}

interface MoreCheckEntry {
  readonly name: string;
  readonly group: string;
  readonly text: string;
}

interface AttackClassesModule {
  readonly COMPANION_FILES: readonly string[];
  readonly MORE_FILE: string;
  withParts(text: string, vars: Record<string, string | number>, dir: string): string;
  candidateRules(dir: string): string;
  reviewerSection(dir: string): string;
  companionParts(dir: string): ReadonlyMap<string, CompanionPartEntry>;
  moreChecks(dir: string): readonly MoreCheckEntry[];
  companionSection(
    files: { path: string; text: string }[],
    dir: string,
    target: 'unit' | 'change'
  ): { text: string; chosen: readonly CompanionPick[] };
  skillVersion(dir: string): string;
}

interface FrameworkPick {
  readonly framework: string;
  readonly files: readonly string[];
  readonly defaults: number;
  readonly supplement?: boolean;
}

interface FrameworkPartsResult {
  readonly intro: string;
  readonly sections: readonly { readonly name: string; readonly defaults: readonly string[] }[];
}

interface FrameworkDefaultsModule {
  frameworkParts(dir: string): FrameworkPartsResult;
  frameworkSection(
    files: { path: string; text: string }[],
    dir: string,
    target?: 'unit' | 'change'
  ): { text: string; chosen: readonly FrameworkPick[] };
}

export interface LoadedAuditSkill {
  readonly vendorDir: string;
  readonly skillDir: string;
  readonly commit: string;
  readonly skillVersion: string;
  readonly unitInstructions: string;
  readonly unitVerifyInstructions: string;
  readonly diffInstructions: string;
  readonly diffVerifyInstructions: string;
  readonly candidateRules: string;
  readonly ordinaryClasses: string;
  readonly attackClasses: AttackClassesModule;
  readonly frameworkDefaults: FrameworkDefaultsModule;
}

function isControlOrBidiCode(code: number): boolean {
  return (
    (code >= 0x00 && code <= 0x08) ||
    code === 0x0b ||
    code === 0x0c ||
    (code >= 0x0e && code <= 0x1f) ||
    (code >= 0x7f && code <= 0x9f) ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2066 && code <= 0x2069)
  );
}

/** Escapes control characters, bare carriage returns and Unicode bidi overrides on a single line. */
export function sanitizeLine(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x0d) out += '\\r';
    else out += isControlOrBidiCode(code) ? `\\u${code.toString(16).padStart(4, '0')}` : text[i];
  }
  return out;
}

/** Sanitizes a single-line header, path or metadata value so newlines cannot spoof framing. */
export function sanitizeSingleLine(text: string): string {
  return sanitizeLine(text).replace(/\n/g, '\\n');
}

function sanitizeMultiline(text: string): string {
  return text.split(/\r?\n/).map(sanitizeLine).join('\n');
}

function makeNonceMarkers(label: 'REVIEW DATA' | 'CHANGE DATA' | 'CHECK DATA'): {
  start: string;
  end: string;
} {
  // 24 lowercase hex characters: 96 bits of entropy, below the 32-hex redactor threshold and
  // single-case so key-shape scrubbing never alters the delimiter.
  const nonce = randomBytes(12).toString('hex');
  return {
    start: `=== ${label} ${nonce} ===`,
    end: `=== END OF ${label} ${nonce} ===`,
  };
}

const MULTILINE_PEM =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g;

/**
 * Redacts raw source content while preserving exact line counts so numbered review packets and
 * verification excerpts scrub secrets (including truncated PEMs, PGP private key blocks and
 * multiline template/triple-quoted/YAML literals) before framing without shifting line numbers.
 */
export function redactRawPreservingLines(content: string): string {
  const withoutPem = content.replace(MULTILINE_PEM, (block) =>
    block
      .split('\n')
      .map(() => '[redacted]')
      .join('\n')
  );
  return redactSourceForAudit(withoutPem).text;
}

/**
 * Reconstructs companion attack-class guidance purely from vendored markdown blocks selected by
 * `companionSection(...).chosen`. Never passes `companionSection().text` or matched signal words
 * into `role: 'system'`, closing newline-based system-role prompt injection completely.
 */
function renderStaticCompanionSection(
  skill: LoadedAuditSkill,
  fileTexts: { path: string; text: string }[],
  target: 'unit' | 'change'
): string {
  const { chosen } = skill.attackClasses.companionSection(fileTexts, skill.skillDir, target);
  if (chosen.length === 0) return '';

  const parts = skill.attackClasses.companionParts(skill.skillDir);
  const moreByName = new Map(
    skill.attackClasses.moreChecks(skill.skillDir).map((entry) => [entry.name, entry])
  );

  const filePicks: {
    file: string;
    core: string;
    rules: string;
    sections: string[];
    more: string[];
  }[] = [];
  const checkTexts: string[] = [];

  for (const pick of chosen) {
    if (pick.file === skill.attackClasses.MORE_FILE) {
      for (const name of pick.more ?? []) {
        const check = moreByName.get(name);
        if (check) checkTexts.push(check.text);
      }
      continue;
    }
    const part = parts.get(pick.file);
    if (!part) continue;
    const sectionByName = new Map(part.sections.map((s) => [s.name, s.text]));
    const moreBlockByName = new Map(part.more.map((m) => [m.name, m.text]));
    const sections: string[] = [];
    for (const secName of pick.sections ?? []) {
      const text = sectionByName.get(secName);
      if (text !== undefined) sections.push(text);
    }
    if (sections.length === 0) continue;
    const more: string[] = [];
    for (const moreName of pick.more ?? []) {
      const text = moreBlockByName.get(moreName);
      if (text !== undefined) more.push(text);
    }
    filePicks.push({
      file: pick.file,
      core: part.core,
      rules: part.rules,
      sections,
      more,
    });
  }

  if (filePicks.length === 0 && checkTexts.length === 0) return '';

  const headerParts: string[] = [];
  if (filePicks.length > 0) {
    headerParts.push(
      `Companion attack classes selected for this ${target}: ${filePicks.map((p) => p.file).join(', ')}.`
    );
  }
  if (checkTexts.length > 0) {
    headerParts.push(
      `The \`More to check\` blocks of ${skill.attackClasses.MORE_FILE} are selected for this ${target}.`
    );
  }

  const out = [
    '## Companion attack classes',
    '',
    `${headerParts.join(' ')} Apply these sections too, to the code that they fit. They say what to look for; the rules and the output format above still decide what you report. Where a section says \`confirmed\` or \`needs_validation\`, use the output format above: ${OPEN_FACT[target]}.`,
    '',
  ];
  for (const pick of filePicks) {
    out.push(`### From ${pick.file}`, '');
    for (const block of [pick.core, ...pick.sections]) {
      out.push(block.replace(/^## (.*?)(?: \([^)]*\))?$/m, '#### $1'), '');
    }
    if (pick.more.length > 0) {
      out.push('#### More attack classes', '', ...pick.more.flatMap((text) => [text, '']));
    }
    out.push(pick.rules.replace(/^## (.*?)(?: \([^)]*\))?$/m, '#### $1'), '');
  }
  if (checkTexts.length > 0) {
    out.push(
      `### From ${skill.attackClasses.MORE_FILE}`,
      '',
      '#### More to check',
      '',
      ...checkTexts,
      ''
    );
  }
  return out.join('\n').trim();
}

/**
 * Builds static framework guidance purely from vendored `FRAMEWORK-DEFAULTS.md` sections chosen
 * by `frameworkSection`, keeping raw repository file paths out of `role: 'system'`. Matched
 * config paths are returned separately so they can be listed inside the untrusted data section.
 */
function renderStaticFrameworkSection(
  skill: LoadedAuditSkill,
  fileTexts: { path: string; text: string }[],
  target: 'unit' | 'change'
): { systemText: string; matchedConfigs: { framework: string; files: string[] }[] } {
  const { chosen } = skill.frameworkDefaults.frameworkSection(fileTexts, skill.skillDir, target);
  if (chosen.length === 0) return { systemText: '', matchedConfigs: [] };
  const parts = skill.frameworkDefaults.frameworkParts(skill.skillDir);
  const byName = new Map(parts.sections.map((section) => [section.name, section]));
  const out = ['## Framework security defaults', '', parts.intro, ''];
  const matchedConfigs: { framework: string; files: string[] }[] = [];
  for (const pick of chosen) {
    const section = byName.get(pick.framework);
    if (!section) continue;
    out.push(`### ${section.name}`, '', ...section.defaults.slice(0, pick.defaults), '');
    matchedConfigs.push({
      framework: section.name,
      files: pick.files.map((filePath) => sanitizeSingleLine(filePath)),
    });
  }
  return { systemText: out.join('\n').trim(), matchedConfigs };
}

function truncateUtf8(text: string, maxBytes: number, marker: string): string {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  const markerBytes = Buffer.byteLength(marker, 'utf8');
  const limit = Math.max(0, maxBytes - markerBytes);
  const slice = Buffer.from(text, 'utf8').subarray(0, limit).toString('utf8');
  // Drop any trailing replacement character caused by slicing mid-codepoint.
  return slice.replace(/\uFFFD$/, '') + marker;
}

/** Resolves the vendored Cloudflare skill directory in local dev, tests or the container image. */
export function resolveAuditSkillDir(override?: string): string {
  if (override !== undefined) return override;
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'vendor/cloudflare-security-audit-skill'),
    path.resolve(here, '../../../../vendor/cloudflare-security-audit-skill'),
    path.resolve(here, '../../vendor/cloudflare-security-audit-skill'),
    '/opt/desk/vendor/cloudflare-security-audit-skill',
  ];
  for (const candidate of candidates) {
    if (existsSync(path.join(candidate, 'manifest.json'))) return candidate;
  }
  return candidates[0] ?? '/opt/desk/vendor/cloudflare-security-audit-skill';
}

function readRegularVendorFileSync(
  filePath: string,
  missingMessage: string | null,
  nonFileMessage: string
): Buffer {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = openSync(filePath, flags);
    const info = fstatSync(fd);
    if (!info.isFile()) throw new Error(nonFileMessage);
    return readFileSync(fd);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | null)?.code;
    if (code === 'ENOENT' && missingMessage !== null) {
      throw new Error(missingMessage, { cause: error });
    }
    if (code === 'ELOOP') throw new Error(nonFileMessage, { cause: error });
    throw error;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Loads the vendored skill and verifies manifest.json against the pinned DEEP_AUDIT_MANIFEST_SHA256
 * plus every required file's SHA-256 digest and byte size before loading any `.cjs` script.
 */
export function loadVerifiedAuditSkill(vendorDir?: string): LoadedAuditSkill {
  const dir = resolveAuditSkillDir(vendorDir);
  const manifestPath = path.join(dir, 'manifest.json');
  const manifestRaw = readRegularVendorFileSync(
    manifestPath,
    `Vendored audit skill manifest not found at ${manifestPath}`,
    `Expected regular vendored manifest file at ${manifestPath}`
  );
  const manifestDigest = createHash('sha256').update(manifestRaw).digest('hex');
  if (manifestDigest !== DEEP_AUDIT_MANIFEST_SHA256)
    throw new Error('Vendored audit skill manifest SHA-256 does not match pinned digest');

  const manifest = manifestSchema.parse(JSON.parse(manifestRaw.toString('utf8')));
  if (manifest.commit !== DEEP_AUDIT_SKILL_COMMIT)
    throw new Error('Vendored audit skill commit does not match pinned revision');
  if (manifest.skillVersion !== DEEP_AUDIT_SKILL_VERSION)
    throw new Error('Vendored audit skill version does not match pinned revision');

  for (const required of REQUIRED_VENDOR_FILES) {
    if (!Object.hasOwn(manifest.files, required))
      throw new Error(`Required vendored file missing from manifest: ${required}`);
  }

  for (const [rel, expected] of Object.entries(manifest.files)) {
    if (rel.includes('..') || path.isAbsolute(rel))
      throw new Error(`Unsafe path in vendor manifest: ${rel}`);
    const full = path.join(dir, rel);
    const data = readRegularVendorFileSync(full, null, `Expected regular vendored file: ${rel}`);
    if (data.length !== expected.bytes) throw new Error(`Vendored file byte size mismatch: ${rel}`);
    const digest = createHash('sha256').update(data).digest('hex');
    if (digest !== expected.sha256) throw new Error(`Vendored file SHA-256 mismatch: ${rel}`);
  }

  const skillDir = path.join(dir, 'skills/security-audit');
  const req = createRequire(import.meta.url);
  const attackClasses = req(path.join(skillDir, 'attack-classes.cjs')) as AttackClassesModule;
  const frameworkDefaults = req(
    path.join(skillDir, 'framework-defaults.cjs')
  ) as FrameworkDefaultsModule;
  for (const companionFile of attackClasses.COMPANION_FILES) {
    const rel = `skills/security-audit/${companionFile}`;
    if (!Object.hasOwn(manifest.files, rel))
      throw new Error(`Companion file missing from vendor manifest: ${rel}`);
  }
  const computedVersion = attackClasses.skillVersion(skillDir);
  if (computedVersion !== manifest.skillVersion)
    throw new Error('Computed skillVersion does not match vendored manifest');

  const readSkillFile = (rel: string): string => readFileSync(path.join(skillDir, rel), 'utf8');
  return {
    vendorDir: dir,
    skillDir,
    commit: manifest.commit,
    skillVersion: manifest.skillVersion,
    unitInstructions: attackClasses.withParts(
      readSkillFile('unit-review/instructions.md').trim(),
      { MARKER: DATA_MARKER, BUDGET: 0 },
      skillDir
    ),
    unitVerifyInstructions: attackClasses.withParts(
      readSkillFile('unit-review/verify.md').trim(),
      { MARKER: CHECK_MARKER },
      skillDir
    ),
    diffInstructions: attackClasses.withParts(
      readSkillFile('diff-review/instructions.md').trim(),
      { MARKER: CHANGE_MARKER, BUDGET: 0 },
      skillDir
    ),
    diffVerifyInstructions: attackClasses.withParts(
      readSkillFile('diff-review/verify.md').trim(),
      { MARKER: CHECK_MARKER },
      skillDir
    ),
    candidateRules: attackClasses.candidateRules(skillDir),
    ordinaryClasses: attackClasses.reviewerSection(skillDir),
    attackClasses,
    frameworkDefaults,
  };
}

export interface RenderedPrompt {
  readonly systemPrompt: string;
  readonly userSourcePacket: string;
  readonly skillCommit: string;
  readonly skillVersion: string;
}

function formatNumberedFile(file: PlannedAuditFile, content: string, maxFileBytes: number): string {
  const safePath = sanitizeSingleLine(file.path);
  const redacted = redactRawPreservingLines(content);
  const trimmed = truncateUtf8(redacted, maxFileBytes, '\n[truncated for packet budget]');
  const lines = trimmed.split(/\r?\n/);
  const out = [`--- file: ${safePath} (${lines.length} lines) ---`];
  for (let i = 0; i < lines.length; i += 1) {
    out.push(`${i + 1}\t${sanitizeLine(lines[i] ?? '')}`);
  }
  out.push('--- end of file ---', '');
  return out.join('\n');
}

/**
 * Renders the system prompt (vendored instructions + attack classes + matched companions) and
 * framed untrusted user packet for one unit review call.
 */
export function renderUnitReviewPrompt(
  skill: LoadedAuditSkill,
  unit: RankedAuditUnit,
  contents: ReadonlyMap<string, string>,
  context: {
    repo: string;
    branch: string;
    commit: string;
    totalUnits: number;
  }
): RenderedPrompt {
  const markers = makeNonceMarkers('REVIEW DATA');
  const fileTexts = unit.files.map((file) => ({
    path: file.path,
    text: contents.get(file.path) ?? file.content ?? '',
  }));
  const companions = renderStaticCompanionSection(skill, fileTexts, 'unit');
  const defaults = renderStaticFrameworkSection(skill, fileTexts, 'unit');

  const systemParts = [
    skill.unitInstructions.replaceAll(DATA_MARKER, markers.start),
    '',
    'This review runs in single-pass packet mode with no external tools. Decide strictly from the files provided in this packet, and put any cross-file dependency that cannot be confirmed from the packet into `open` or `leads`. Reply with one valid JSON object only.',
    '',
    skill.candidateRules,
    '',
    skill.ordinaryClasses,
  ];
  if (companions) systemParts.push('', companions);
  if (defaults.systemText) systemParts.push('', defaults.systemText);

  const systemPrompt = truncateUtf8(
    systemParts.join('\n'),
    MAX_SYSTEM_PROMPT_BYTES,
    '\n[companion classes truncated for call budget]'
  );

  const safeReasons = unit.riskReasons.map(sanitizeSingleLine).join(', ') || 'baseline';
  const dataLines = [
    markers.start,
    '',
    '## Audit',
    '',
    `- Repository: ${sanitizeSingleLine(context.repo)} (branch ${sanitizeSingleLine(context.branch)}, commit ${sanitizeSingleLine(context.commit.slice(0, 12))})`,
    `- Unit ${sanitizeSingleLine(unit.unitId)} of ${context.totalUnits} (${unit.files.length} file${unit.files.length === 1 ? '' : 's'}, risk score ${unit.riskScore}: ${safeReasons})`,
    ...(defaults.matchedConfigs.length === 0
      ? []
      : [
          `- Matched framework configs: ${defaults.matchedConfigs.map((m) => `${m.framework}: ${m.files.join(', ')}`).join('; ')}`,
        ]),
    '',
    '## Files of this unit',
    '',
  ];
  for (const file of unit.files) {
    const text = contents.get(file.path) ?? file.content ?? '';
    dataLines.push(formatNumberedFile(file, text, MAX_INLINE_FILE_BYTES));
  }
  dataLines.push(markers.end);

  const userSourcePacket = truncateUtf8(
    dataLines.join('\n'),
    MAX_SOURCE_PACKET_BYTES,
    `\n[unit packet truncated for budget]\n${markers.end}`
  );

  return {
    systemPrompt,
    userSourcePacket,
    skillCommit: skill.commit,
    skillVersion: skill.skillVersion,
  };
}

/** Renders the system prompt and framed untrusted user packet for a PR diff review call. */
export function renderDiffReviewPrompt(
  skill: LoadedAuditSkill,
  input: {
    repo: string;
    branch: string;
    baseBranch: string;
    commit: string;
    baseCommit: string;
    prNumber?: number;
    changedFiles: readonly { path: string; text: string }[];
    unifiedDiff: string;
    riskScore: number;
    riskReasons: readonly string[];
    truncated?: boolean;
    totalReviewableFiles?: number;
    deterministicSummary?: readonly DeterministicFindingSummary[];
  }
): RenderedPrompt {
  const markers = makeNonceMarkers('CHANGE DATA');
  const changed = [...input.changedFiles];
  const companions = renderStaticCompanionSection(skill, changed, 'change');
  const defaults = renderStaticFrameworkSection(skill, changed, 'change');

  const systemParts = [
    skill.diffInstructions.replaceAll(CHANGE_MARKER, markers.start),
    '',
    'This diff review runs in single-pass packet mode with no external tools. Decide strictly from the diff and head excerpts provided. Reply with one valid JSON object only.',
    '',
    skill.ordinaryClasses,
  ];
  if (companions) systemParts.push('', companions);
  if (defaults.systemText) systemParts.push('', defaults.systemText);

  const systemPrompt = truncateUtf8(
    systemParts.join('\n'),
    MAX_SYSTEM_PROMPT_BYTES,
    '\n[companion classes truncated for call budget]'
  );

  const prLabel = input.prNumber === undefined ? '' : `, PR #${input.prNumber}`;
  const redactedDiff = sanitizeMultiline(redactSourceForAudit(input.unifiedDiff).text);
  const safeReasons = input.riskReasons.map(sanitizeSingleLine).join(', ') || 'baseline';
  const truncLine =
    input.truncated === true
      ? [
          `- Note: diff truncated to highest-risk reviewable files (${input.changedFiles.length} of ${input.totalReviewableFiles ?? input.changedFiles.length} reviewable files included).`,
        ]
      : [];
  const deterministicLines: string[] = [];
  if (input.deterministicSummary && input.deterministicSummary.length > 0) {
    const items = input.deterministicSummary.slice(0, 40).map((item) => {
      const safeEngine = sanitizeSingleLine(redactSourceForAudit(item.engine).text);
      const safeRule = sanitizeSingleLine(redactSourceForAudit(item.rule_id).text);
      const safeSeverity = sanitizeSingleLine(
        redactSourceForAudit(item.severity).text
      ).toUpperCase();
      const safePath = sanitizeSingleLine(redactSourceForAudit(item.path).text);
      const loc = item.line !== undefined ? `${safePath}:${item.line}` : safePath;
      return `- [${safeSeverity}] ${safeEngine} (${safeRule}) at ${loc}`;
    });
    const block = truncateUtf8(
      [
        '## Already flagged by deterministic static engines',
        '',
        'Already flagged by free static engines - focus your cloudflare/security-audit-skill review on business logic, auth/IDOR, tenant isolation, race conditions, and subtle flaws not covered above:',
        '',
        ...items,
      ].join('\n'),
      MAX_DETERMINISTIC_CONTEXT_BYTES,
      '\n[deterministic summary truncated for budget]'
    );
    deterministicLines.push('', block);
  }
  const dataLines = [
    markers.start,
    '',
    '## Change metadata',
    '',
    `- Repository: ${sanitizeSingleLine(input.repo)} (${sanitizeSingleLine(input.baseBranch)}..${sanitizeSingleLine(input.branch)}${prLabel})`,
    `- Base commit: ${sanitizeSingleLine(input.baseCommit.slice(0, 12))}, Head commit: ${sanitizeSingleLine(input.commit.slice(0, 12))}`,
    `- Risk score: ${input.riskScore} (${safeReasons})`,
    `- Changed files (${input.changedFiles.length}): ${input.changedFiles.map((f) => sanitizeSingleLine(f.path)).join(', ')}`,
    ...truncLine,
    ...(defaults.matchedConfigs.length === 0
      ? []
      : [
          `- Matched framework configs: ${defaults.matchedConfigs.map((m) => `${m.framework}: ${m.files.join(', ')}`).join('; ')}`,
        ]),
    ...deterministicLines,
    '',
    '## Unified diff',
    '',
    truncateUtf8(redactedDiff, MAX_DIFF_BYTES, '\n[diff truncated for budget]'),
    '',
    markers.end,
  ];

  const userSourcePacket = truncateUtf8(
    dataLines.join('\n'),
    MAX_SOURCE_PACKET_BYTES,
    `\n[change packet truncated for budget]\n${markers.end}`
  );

  return {
    systemPrompt,
    userSourcePacket,
    skillCommit: skill.commit,
    skillVersion: skill.skillVersion,
  };
}

export interface VerifyCandidatePromptItem {
  readonly id: string;
  readonly unitId: string;
  readonly title: string;
  readonly severity: string;
  readonly confidence: string;
  readonly category: string;
  readonly file: string;
  readonly line: number;
  readonly attacker: string;
  readonly path: string;
  readonly missing_control: string;
  readonly impact: string;
  readonly fix: string;
  readonly holds_if?: string;
  readonly change?: string;
}

/**
 * Renders the second-pass verification prompt (`verify.md` + candidate claims + code excerpts)
 * for up to 10 findings in one verification session. Enforces separate byte budgets for candidate
 * metadata vs source excerpts so verbose pass-1 claims can never crowd out code excerpts.
 */
export function renderVerifyPrompt(
  skill: LoadedAuditSkill,
  mode: 'unit' | 'diff',
  candidates: readonly VerifyCandidatePromptItem[],
  excerpts: ReadonlyMap<string, string>
): RenderedPrompt {
  const markers = makeNonceMarkers('CHECK DATA');
  const instructions = (
    mode === 'diff' ? skill.diffVerifyInstructions : skill.unitVerifyInstructions
  ).replaceAll(CHECK_MARKER, markers.start);
  const systemPrompt = truncateUtf8(
    [
      instructions,
      '',
      'This verification runs in single-pass mode with no external tools. Base your verdict strictly on the code excerpts provided below. Reply with one valid JSON object only.',
    ].join('\n'),
    MAX_SYSTEM_PROMPT_BYTES,
    '\n[instructions truncated]'
  );

  // Allocate candidate metadata strictly inside MAX_VERIFY_CANDIDATES_BYTES with fair-share caps.
  const candidateBlocks: string[] = [];
  let remainingCandBytes = MAX_VERIFY_CANDIDATES_BYTES;
  for (let i = 0; i < candidates.length; i += 1) {
    const item = candidates[i];
    if (!item) continue;
    const rawBlock = [
      `### ${sanitizeSingleLine(item.id)} (${sanitizeSingleLine(item.severity)}, confidence ${sanitizeSingleLine(item.confidence)}, unit ${sanitizeSingleLine(item.unitId)})`,
      `- Title: ${sanitizeSingleLine(item.title)}`,
      `- Location: ${sanitizeSingleLine(item.file)}:${item.line}`,
      `- Category: ${sanitizeSingleLine(item.category)}`,
      ...(item.change ? [`- Change: ${sanitizeSingleLine(item.change)}`] : []),
      `- Attacker: ${sanitizeSingleLine(item.attacker)}`,
      `- Path: ${sanitizeSingleLine(item.path)}`,
      `- Missing control: ${sanitizeSingleLine(item.missing_control)}`,
      `- Impact: ${sanitizeSingleLine(item.impact)}`,
      `- Proposed fix: ${sanitizeSingleLine(item.fix)}`,
      ...(item.holds_if ? [`- Holds if: ${sanitizeSingleLine(item.holds_if)}`] : []),
      '',
    ].join('\n');
    const fairCap = Math.max(
      256,
      Math.floor(remainingCandBytes / Math.max(1, candidates.length - i))
    );
    const bounded = truncateUtf8(rawBlock, fairCap, '\n[candidate metadata truncated]\n');
    candidateBlocks.push(bounded);
    remainingCandBytes = Math.max(0, remainingCandBytes - Buffer.byteLength(bounded, 'utf8') - 1);
  }
  const candidatesSection = truncateUtf8(
    candidateBlocks.join('\n'),
    MAX_VERIFY_CANDIDATES_BYTES,
    '\n[candidate metadata truncated for budget]'
  );

  // Allocate source excerpts inside their own dedicated MAX_VERIFY_EXCERPTS_BYTES budget.
  const excerptEntries = [...excerpts.entries()];
  const excerptBlocks: string[] = [];
  let remainingExcerptBytes = MAX_VERIFY_EXCERPTS_BYTES;
  for (let i = 0; i < excerptEntries.length; i += 1) {
    const entry = excerptEntries[i];
    if (!entry) continue;
    const [filePath, excerpt] = entry;
    const header = `--- file: ${sanitizeSingleLine(filePath)} ---\n`;
    const footer = '\n--- end of file ---\n';
    const fairCap = Math.max(
      512,
      Math.floor(remainingExcerptBytes / Math.max(1, excerptEntries.length - i))
    );
    const bodyBudget = Math.max(
      128,
      fairCap - Buffer.byteLength(header, 'utf8') - Buffer.byteLength(footer, 'utf8')
    );
    const safeBody = truncateUtf8(
      sanitizeMultiline(excerpt),
      bodyBudget,
      '\n[excerpt truncated for budget]'
    );
    const block = header + safeBody + footer;
    excerptBlocks.push(block);
    remainingExcerptBytes = Math.max(
      0,
      remainingExcerptBytes - Buffer.byteLength(block, 'utf8') - 1
    );
  }
  const excerptsSection = truncateUtf8(
    excerptBlocks.join('\n'),
    MAX_VERIFY_EXCERPTS_BYTES,
    '\n[source excerpts truncated for budget]'
  );

  const lines = [
    markers.start,
    '',
    '## Candidate findings to verify',
    '',
    candidatesSection,
    '',
    '## Source excerpts',
    '',
    excerptsSection,
    markers.end,
  ];

  const userSourcePacket = truncateUtf8(
    lines.join('\n'),
    MAX_SOURCE_PACKET_BYTES,
    `\n[verification packet truncated for budget]\n${markers.end}`
  );

  return {
    systemPrompt,
    userSourcePacket,
    skillCommit: skill.commit,
    skillVersion: skill.skillVersion,
  };
}
