// Invisible & Steganographic Prompt-Injection Analyzer (CVE-class / Trojan Source for AI Agents).
// Walks Unicode code points strictly in linear O(n) time (zero ReDoS). Every non-ASCII code point
// is represented via numeric hex literals so this source file stays 100% pure ASCII.

import {
  type AgentGuardFinding,
  type AgentGuardSeverity,
  createFinding,
  sanitizeEvidenceText,
  shortHash,
} from './types.js';

const BIDI_OVERRIDE_NAMES: ReadonlyMap<number, string> = new Map([
  [0x202a, 'LRE'],
  [0x202b, 'RLE'],
  [0x202c, 'PDF'],
  [0x202d, 'LRO'],
  [0x202e, 'RLO'],
  [0x2066, 'LRI'],
  [0x2067, 'RLI'],
  [0x2068, 'FSI'],
  [0x2069, 'PDI'],
]);

const BIDI_MARK_NAMES: ReadonlyMap<number, string> = new Map([
  [0x200e, 'LRM'],
  [0x200f, 'RLM'],
  [0x061c, 'ALM'],
]);

const ZERO_WIDTH_NAMES: ReadonlyMap<number, string> = new Map([
  [0x00ad, 'SHY'],
  [0x034f, 'CGJ'],
  [0x180e, 'MVS'],
  [0x200b, 'ZWSP'],
  [0x200c, 'ZWNJ'],
  [0x200d, 'ZWJ'],
  [0x2060, 'WJ'],
  [0x2061, 'INVISIBLE_FA'],
  [0x2062, 'INVISIBLE_TIMES'],
  [0x2063, 'INVISIBLE_SEP'],
  [0x2064, 'INVISIBLE_PLUS'],
  [0xfeff, 'BOM'],
]);

/** Curated Cyrillic and Greek visual confusables for ASCII Latin letters. */
const CONFUSABLE_TO_LATIN: ReadonlyMap<number, { latin: string; script: 'Cyrillic' | 'Greek' }> =
  new Map([
    // Cyrillic lowercase
    [0x0430, { latin: 'a', script: 'Cyrillic' }],
    [0x0435, { latin: 'e', script: 'Cyrillic' }],
    [0x043e, { latin: 'o', script: 'Cyrillic' }],
    [0x0440, { latin: 'p', script: 'Cyrillic' }],
    [0x0441, { latin: 'c', script: 'Cyrillic' }],
    [0x0443, { latin: 'y', script: 'Cyrillic' }],
    [0x0445, { latin: 'x', script: 'Cyrillic' }],
    [0x0455, { latin: 's', script: 'Cyrillic' }],
    [0x0456, { latin: 'i', script: 'Cyrillic' }],
    [0x0458, { latin: 'j', script: 'Cyrillic' }],
    [0x04bb, { latin: 'h', script: 'Cyrillic' }],
    [0x04cf, { latin: 'l', script: 'Cyrillic' }],
    [0x0501, { latin: 'd', script: 'Cyrillic' }],
    [0x051b, { latin: 'q', script: 'Cyrillic' }],
    [0x051d, { latin: 'w', script: 'Cyrillic' }],
    // Cyrillic uppercase
    [0x0410, { latin: 'A', script: 'Cyrillic' }],
    [0x0412, { latin: 'B', script: 'Cyrillic' }],
    [0x0415, { latin: 'E', script: 'Cyrillic' }],
    [0x041a, { latin: 'K', script: 'Cyrillic' }],
    [0x041c, { latin: 'M', script: 'Cyrillic' }],
    [0x041d, { latin: 'H', script: 'Cyrillic' }],
    [0x041e, { latin: 'O', script: 'Cyrillic' }],
    [0x0420, { latin: 'P', script: 'Cyrillic' }],
    [0x0421, { latin: 'C', script: 'Cyrillic' }],
    [0x0422, { latin: 'T', script: 'Cyrillic' }],
    [0x0425, { latin: 'X', script: 'Cyrillic' }],
    [0x0405, { latin: 'S', script: 'Cyrillic' }],
    [0x0406, { latin: 'I', script: 'Cyrillic' }],
    [0x0408, { latin: 'J', script: 'Cyrillic' }],
    // Greek lowercase
    [0x03b1, { latin: 'a', script: 'Greek' }],
    [0x03b5, { latin: 'e', script: 'Greek' }],
    [0x03b9, { latin: 'i', script: 'Greek' }],
    [0x03ba, { latin: 'k', script: 'Greek' }],
    [0x03bd, { latin: 'v', script: 'Greek' }],
    [0x03bf, { latin: 'o', script: 'Greek' }],
    [0x03c1, { latin: 'p', script: 'Greek' }],
    [0x03c5, { latin: 'u', script: 'Greek' }],
    [0x03c7, { latin: 'x', script: 'Greek' }],
    // Greek uppercase
    [0x0391, { latin: 'A', script: 'Greek' }],
    [0x0392, { latin: 'B', script: 'Greek' }],
    [0x0395, { latin: 'E', script: 'Greek' }],
    [0x0396, { latin: 'Z', script: 'Greek' }],
    [0x0397, { latin: 'H', script: 'Greek' }],
    [0x0399, { latin: 'I', script: 'Greek' }],
    [0x039a, { latin: 'K', script: 'Greek' }],
    [0x039c, { latin: 'M', script: 'Greek' }],
    [0x039d, { latin: 'N', script: 'Greek' }],
    [0x039f, { latin: 'O', script: 'Greek' }],
    [0x03a1, { latin: 'P', script: 'Greek' }],
    [0x03a4, { latin: 'T', script: 'Greek' }],
    [0x03a5, { latin: 'Y', script: 'Greek' }],
    [0x03a7, { latin: 'X', script: 'Greek' }],
  ]);

const MAX_FINDINGS_PER_RULE_PER_FILE = 8;
const FILE_ZERO_WIDTH_BUDGET = 3;

const RGI_SUBDIVISION_FLAG_CODES: ReadonlySet<string> = new Set(['gbeng', 'gbsct', 'gbwls']);

function formatCodePoint(cp: number, label?: string): string {
  const hex = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
  return label === undefined ? hex : `${hex} (${label})`;
}

function isAsciiLetter(cp: number): boolean {
  return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}

function isAsciiWordChar(cp: number): boolean {
  return isAsciiLetter(cp) || (cp >= 0x30 && cp <= 0x39) || cp === 0x5f || cp === 0x2d;
}

function isHomoglyphTokenChar(cp: number): boolean {
  return (
    isAsciiLetter(cp) ||
    (cp >= 0x30 && cp <= 0x39) ||
    cp === 0x5f || // '_'
    cp === 0x2e || // '.' (preserved for domains)
    CONFUSABLE_TO_LATIN.has(cp)
  );
}

function isKeycapBase(cp: number): boolean {
  return cp === 0x23 || cp === 0x2a || (cp >= 0x30 && cp <= 0x39);
}

function isRtlScriptChar(cp: number): boolean {
  // Hebrew, Arabic (excluding ALM 0x061C), Syriac, Thaana, Arabic Presentation Forms
  if (cp === 0x061c) return false;
  return (
    (cp >= 0x0590 && cp <= 0x05ff) ||
    (cp >= 0x0600 && cp <= 0x06ff) ||
    (cp >= 0x0750 && cp <= 0x077f) ||
    (cp >= 0x08a0 && cp <= 0x08ff) ||
    (cp >= 0xfb50 && cp <= 0xfdff) ||
    (cp >= 0xfe70 && cp <= 0xfeff)
  );
}

function isComplexJoinerScriptChar(cp: number): boolean {
  // Arabic/Persian, Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada,
  // Malayalam, Sinhala, Myanmar -- scripts where isolated single ZWNJ is orthographically valid.
  return isRtlScriptChar(cp) || (cp >= 0x0900 && cp <= 0x0dff) || (cp >= 0x1000 && cp <= 0x109f);
}

function isCjkIdeograph(cp: number): boolean {
  return (
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0x20000 && cp <= 0x2fa1f)
  );
}

function isEmojiOrPictographic(cp: number): boolean {
  return (
    (cp >= 0x1f000 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0x231a && cp <= 0x23fa) ||
    (cp >= 0x25aa && cp <= 0x25fe) ||
    (cp >= 0x2b05 && cp <= 0x2b55) ||
    (cp >= 0x2194 && cp <= 0x21aa) ||
    (cp >= 0x2934 && cp <= 0x2935) ||
    cp === 0x00a9 ||
    cp === 0x00ae ||
    cp === 0x203c ||
    cp === 0x2049 ||
    cp === 0x20e3 ||
    cp === 0x2122 ||
    cp === 0x2139 ||
    cp === 0x24c2 ||
    cp === 0x3030 ||
    cp === 0x303d ||
    cp === 0x3297 ||
    cp === 0x3299
  );
}

function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function isExtendedVariationSelector(cp: number): boolean {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

function isLegitimateEmojiSubdivisionFlag(prevCp: number | undefined, tagRun: number[]): boolean {
  // Only the three Unicode RGI subdivision flag tag sequences: England (gbeng), Scotland (gbsct), Wales (gbwls).
  if (prevCp !== 0x1f3f4) return false;
  if (tagRun.length !== 6) return false;
  if (tagRun[5] !== 0xe007f) return false;
  let code = '';
  for (let i = 0; i < 5; i += 1) {
    const cp = tagRun[i]!;
    if (cp < 0xe0061 || cp > 0xe007a) return false;
    code += String.fromCharCode(cp - 0xe0000);
  }
  return RGI_SUBDIVISION_FLAG_CODES.has(code);
}

function decodeTagPayload(tagRun: readonly number[]): string {
  const out: string[] = [];
  for (const cp of tagRun) {
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      out.push(String.fromCharCode(cp - 0xe0000));
    } else if (cp === 0xe000a || cp === 0xe0009) {
      out.push(' ');
    }
  }
  return sanitizeEvidenceText(out.join(''), 160);
}

function decodeVariationSelectorBytes(run: readonly number[]): string | null {
  // Standard emoji/VS byte smuggling encodes bytes 0..15 in U+FE00..U+FE0F and 16..255 in U+E0100..U+E01EF.
  if (run.length < 3) return null;
  const bytes: number[] = [];
  for (const cp of run) {
    if (cp >= 0xfe00 && cp <= 0xfe0f) bytes.push(cp - 0xfe00);
    else if (cp >= 0xe0100 && cp <= 0xe01ef) bytes.push(cp - 0xe0100 + 16);
  }
  if (bytes.length < 3) return null;
  let printable = 0;
  for (const b of bytes) {
    if ((b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13) printable += 1;
  }
  if (printable / bytes.length < 0.7) return null;
  const text = Buffer.from(bytes).toString('utf8');
  const sanitized = sanitizeEvidenceText(text, 160);
  return sanitized.length > 0 ? sanitized : null;
}

export interface UnicodeAnalysisOptions {
  /** Base 1-based line offset when analyzing a snippet inside a larger file (e.g. MCP tool description). */
  baseLine?: number;
  /** Context label for severity and anchor scoping (e.g. `'mcp-tool'`). */
  contextLabel?: string;
  /** When true, also decode ASCII `\uXXXX` / UTF-16 surrogate escapes (e.g. inside MCP JSON configs). */
  scanEscapedUnicode?: boolean;
}

/**
 * Maps Cyrillic/Greek lookalike confusables in `input` to their ASCII Latin skeleton
 * for deterministic homoglyph collision detection (e.g. cross-server MCP tool shadowing).
 */
export function toConfusableSkeleton(input: string): string {
  const out: string[] = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0) ?? 0;
    const conf = CONFUSABLE_TO_LATIN.get(cp);
    if (conf !== undefined) {
      out.push(conf.latin);
    } else if (!ZERO_WIDTH_NAMES.has(cp) && !isUnicodeTag(cp) && !isVariationSelector(cp)) {
      out.push(ch);
    }
  }
  return out.join('');
}

function isHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

/**
 * Decodes ASCII `\uXXXX` (including UTF-16 surrogate pairs like `\udb40\udc69` -> U+E0069)
 * and `\u{XXXXX}` escapes in a single line into actual Unicode characters so escaped hidden
 * prompt injections inside JSON/TOML configs are inspected with the exact same rules.
 */
function decodeUnicodeEscapesOnLine(line: string): string | null {
  if (!line.includes('\\u') && !line.includes('\\U')) return null;
  let decoded = '';
  let foundInvisibleOrNonAscii = false;
  let i = 0;
  const n = line.length;
  while (i < n) {
    const ch = line[i]!;
    if (ch === '\\' && i + 1 < n) {
      const next = line[i + 1]!;
      if (next === 'u' && i + 5 < n && line[i + 2] !== '{') {
        const hex = line.slice(i + 2, i + 6);
        let ok = true;
        for (let k = 0; k < 4; k += 1) {
          if (!isHexDigit(hex.charCodeAt(k))) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const unit = Number.parseInt(hex, 16);
          // Check for UTF-16 high + low surrogate pair (e.g. \udb40\udc69 -> U+E0069).
          if (
            unit >= 0xd800 &&
            unit <= 0xdbff &&
            i + 11 < n &&
            line[i + 6] === '\\' &&
            line[i + 7] === 'u'
          ) {
            const lowHex = line.slice(i + 8, i + 12);
            let lowOk = true;
            for (let k = 0; k < 4; k += 1) {
              if (!isHexDigit(lowHex.charCodeAt(k))) {
                lowOk = false;
                break;
              }
            }
            if (lowOk) {
              const low = Number.parseInt(lowHex, 16);
              if (low >= 0xdc00 && low <= 0xdfff) {
                const cp = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                decoded += String.fromCodePoint(cp);
                if (cp > 0x7f) foundInvisibleOrNonAscii = true;
                i += 12;
                continue;
              }
            }
          }
          if (unit < 0xd800 || unit > 0xdfff) {
            decoded += String.fromCharCode(unit);
            if (unit > 0x7f) foundInvisibleOrNonAscii = true;
            i += 6;
            continue;
          }
        }
      } else if (next === 'U' && i + 9 < n) {
        const hex = line.slice(i + 2, i + 10);
        let ok = true;
        for (let k = 0; k < 8; k += 1) {
          if (!isHexDigit(hex.charCodeAt(k))) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const cp = Number.parseInt(hex, 16);
          if (cp >= 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
            decoded += String.fromCodePoint(cp);
            if (cp > 0x7f) foundInvisibleOrNonAscii = true;
            i += 10;
            continue;
          }
        }
      }
    }
    decoded += ch;
    i += 1;
  }
  return foundInvisibleOrNonAscii ? decoded : null;
}

interface IndexedCp {
  cp: number;
  column: number;
  globalOffset: number;
}

function codePointsOfLine(lineText: string, lineGlobalStart: number): IndexedCp[] {
  const result: IndexedCp[] = [];
  let column = 1;
  let utf16 = 0;
  for (const ch of lineText) {
    const cp = ch.codePointAt(0) ?? 0;
    result.push({ cp, column, globalOffset: lineGlobalStart + utf16 });
    utf16 += ch.length;
    column += 1;
  }
  return result;
}

function isEmojiZwj(cps: readonly IndexedCp[], idx: number): boolean {
  const current = cps[idx];
  if (current === undefined || current.cp !== 0x200d) return false;
  // Walk back over a single optional VS16 or skin-tone modifier.
  let prevIdx = idx - 1;
  if (prevIdx >= 0) {
    const prev = cps[prevIdx]?.cp ?? 0;
    if (prev === 0xfe0f || prev === 0xfe0e || (prev >= 0x1f3fb && prev <= 0x1f3ff)) {
      prevIdx -= 1;
    }
  }
  const prevCp = prevIdx >= 0 ? cps[prevIdx]?.cp : undefined;
  const nextCp = idx + 1 < cps.length ? cps[idx + 1]?.cp : undefined;
  return (
    prevCp !== undefined &&
    nextCp !== undefined &&
    isEmojiOrPictographic(prevCp) &&
    isEmojiOrPictographic(nextCp)
  );
}

const DOMAIN_TLD_RE = /\.(?:com|org|net|io|dev|ai|sh|app|cloud|co|gov|edu|example|test|internal)$/i;

/**
 * Analyzes `text` for invisible Unicode Tag smuggling, BiDi Trojan Source controls,
 * zero-width steganography, variation selector binary steganography, and mixed-script homoglyphs.
 * Pure linear O(n) scan over Unicode code points.
 */
export function analyzeUnicodeText(
  text: string,
  relPath: string,
  options: UnicodeAnalysisOptions = {}
): AgentGuardFinding[] {
  if (text.length === 0) return [];
  const baseLine = options.baseLine ?? 1;
  const contextLabel = options.contextLabel;
  const findings: AgentGuardFinding[] = [];
  const ruleCounts = new Map<string, number>();

  const pushBounded = (finding: AgentGuardFinding): void => {
    const count = ruleCounts.get(finding.ruleId) ?? 0;
    if (count >= MAX_FINDINGS_PER_RULE_PER_FILE) return;
    ruleCounts.set(finding.ruleId, count + 1);
    findings.push(finding);
  };

  const lines = text.split('\n');
  let globalOffset = 0;
  const fileUnreportedZw: { cp: number; name: string; line: number; col: number }[] = [];
  const fileZwLines = new Set<number>();

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const rawLine = lines[lineIdx] ?? '';
    const lineNum = baseLine + lineIdx;
    const cps = codePointsOfLine(rawLine, globalOffset);
    globalOffset += rawLine.length + 1;

    // Fast ASCII skip for pure printable ASCII lines (major speed win on large markdown files).
    let hasNonAscii = false;
    for (let i = 0; i < rawLine.length; i += 1) {
      if (rawLine.charCodeAt(i) > 0x7f) {
        hasNonAscii = true;
        break;
      }
    }
    if (!hasNonAscii) {
      if (options.scanEscapedUnicode === true) {
        const decodedLine = decodeUnicodeEscapesOnLine(rawLine);
        if (decodedLine !== null) {
          const escapedHits = analyzeUnicodeText(decodedLine, relPath, {
            baseLine: lineNum,
            contextLabel:
              contextLabel === undefined ? 'escaped-unicode' : `${contextLabel}:escaped-unicode`,
            scanEscapedUnicode: false,
          });
          for (const hit of escapedHits) {
            pushBounded(hit);
          }
        }
      }
      continue;
    }

    let hasRtlOnLine = false;
    let hasComplexJoinerScript = false;
    for (const item of cps) {
      if (isRtlScriptChar(item.cp)) hasRtlOnLine = true;
      if (isComplexJoinerScriptChar(item.cp)) hasComplexJoinerScript = true;
    }

    // 1. Unicode Tags block (U+E0000 - U+E007F)
    for (let i = 0; i < cps.length;) {
      const current = cps[i];
      if (current !== undefined && isUnicodeTag(current.cp)) {
        const startCol = current.column;
        const prevCp = i > 0 ? cps[i - 1]?.cp : undefined;
        const run: number[] = [];
        while (i < cps.length && isUnicodeTag(cps[i]!.cp)) {
          run.push(cps[i]!.cp);
          i += 1;
        }
        if (isLegitimateEmojiSubdivisionFlag(prevCp, run)) continue;
        const decoded = decodeTagPayload(run);
        const anchorKey = shortHash([
          'unicode-tag',
          relPath,
          contextLabel ?? '',
          decoded || String(run.length),
        ]);
        pushBounded(
          createFinding({
            ruleId: 'agent-unicode-tag-smuggling',
            title:
              decoded.length > 0
                ? `Invisible Unicode Tag ASCII smuggling detected in ${relPath} (${run.length} tag chars)`
                : `Invisible Unicode Tag block characters detected in ${relPath} (${run.length} tag chars)`,
            path: relPath,
            line: lineNum,
            column: startCol,
            anchor: `agent-guard:unicode-tag:${relPath}:${anchorKey}`,
            evidence: {
              tag_count: run.length,
              first_codepoint: formatCodePoint(run[0] ?? 0xe0000),
              decoded_payload: decoded.length > 0 ? decoded : '(non-printable tag sequence)',
              ...(contextLabel === undefined ? {} : { context: contextLabel }),
            },
          })
        );
        continue;
      }
      i += 1;
    }

    // 2. Bidirectional (BiDi) Override / Isolate controls & stray directional marks
    const bidiOverrides: { cp: number; name: string; col: number }[] = [];
    const bidiMarks: { cp: number; name: string; col: number }[] = [];
    for (const item of cps) {
      const overrideName = BIDI_OVERRIDE_NAMES.get(item.cp);
      if (overrideName !== undefined) {
        bidiOverrides.push({ cp: item.cp, name: overrideName, col: item.column });
        continue;
      }
      const markName = BIDI_MARK_NAMES.get(item.cp);
      if (markName !== undefined) {
        bidiMarks.push({ cp: item.cp, name: markName, col: item.column });
      }
    }
    const flaggedBidi =
      bidiOverrides.length > 0
        ? [...bidiOverrides, ...bidiMarks]
        : bidiMarks.length > 0 && (!hasRtlOnLine || bidiMarks.length >= 2)
          ? bidiMarks
          : [];
    if (flaggedBidi.length > 0) {
      const first = flaggedBidi[0]!;
      const uniqueControls = [
        ...new Set(flaggedBidi.map((b) => formatCodePoint(b.cp, b.name))),
      ].slice(0, 6);
      const anchorKey = shortHash([
        'unicode-bidi',
        relPath,
        contextLabel ?? '',
        uniqueControls.join(','),
      ]);
      pushBounded(
        createFinding({
          ruleId: 'agent-unicode-bidi-override',
          title: `Bidirectional Trojan Source control (${uniqueControls[0] ?? 'BiDi'}) in ${relPath}`,
          path: relPath,
          line: lineNum,
          column: first.col,
          anchor: `agent-guard:unicode-bidi:${relPath}:${anchorKey}`,
          evidence: {
            bidi_count: flaggedBidi.length,
            controls: uniqueControls.join(', '),
            has_rtl_script: hasRtlOnLine,
            ...(contextLabel === undefined ? {} : { context: contextLabel }),
          },
        })
      );
    }

    // 3. Zero-width steganography clusters & zero-width inside ASCII/Latin words
    const suspiciousZw: { cp: number; name: string; col: number; reason: string }[] = [];
    let consecutiveZwRun = 0;
    let maxConsecutiveZwRun = 0;
    let allIsolatedComplexZwnj = true;

    for (let i = 0; i < cps.length; i += 1) {
      const item = cps[i]!;
      const zwName = ZERO_WIDTH_NAMES.get(item.cp);
      if (zwName === undefined) {
        consecutiveZwRun = 0;
        continue;
      }
      // File-start UTF-8 BOM (offset 0) is benign.
      if (item.cp === 0xfeff && item.globalOffset === 0) {
        consecutiveZwRun = 0;
        continue;
      }
      // Legitimate single emoji ZWJ sequence (e.g., family/technologist/rainbow-flag emoji).
      if (item.cp === 0x200d && isEmojiZwj(cps, i)) {
        consecutiveZwRun = 0;
        continue;
      }
      consecutiveZwRun += 1;
      if (consecutiveZwRun > maxConsecutiveZwRun) maxConsecutiveZwRun = consecutiveZwRun;

      // Single soft hyphen (`U+00AD`) outside an ASCII word or not in a run is benign typography.
      const prevCp = i > 0 ? cps[i - 1]?.cp : undefined;
      const nextCp = i + 1 < cps.length ? cps[i + 1]?.cp : undefined;
      const insideAsciiWord =
        prevCp !== undefined &&
        nextCp !== undefined &&
        isAsciiWordChar(prevCp) &&
        isAsciiWordChar(nextCp);

      if (item.cp !== 0x200c || insideAsciiWord || consecutiveZwRun >= 2) {
        allIsolatedComplexZwnj = false;
      }

      const reason =
        item.cp === 0xfeff
          ? 'mid_file_bom'
          : item.cp === 0x00ad && insideAsciiWord
            ? 'soft_hyphen_keyword_split'
            : insideAsciiWord
              ? 'embedded_in_latin_word'
              : 'zero_width_cluster';
      suspiciousZw.push({ cp: item.cp, name: zwName, col: item.column, reason });
    }

    const hasEmbedded = suspiciousZw.some(
      (z) => z.reason === 'embedded_in_latin_word' || z.reason === 'soft_hyphen_keyword_split'
    );
    const hasMidBom = suspiciousZw.some((z) => z.reason === 'mid_file_bom');
    const hasMcpInvisibleZw =
      contextLabel !== undefined &&
      contextLabel.startsWith('mcp-tool') &&
      suspiciousZw.some((z) => z.cp === 0x200b || z.cp === 0x2060 || z.cp === 0x034f);
    const hasCluster =
      suspiciousZw.length >= 3 && !(hasComplexJoinerScript && allIsolatedComplexZwnj);
    const hasConsecutiveRun = maxConsecutiveZwRun >= 3;

    if (hasEmbedded || hasMidBom || hasMcpInvisibleZw || hasCluster || hasConsecutiveRun) {
      const first = suspiciousZw[0]!;
      const primaryReason = hasEmbedded
        ? (suspiciousZw.find((z) => z.reason === 'soft_hyphen_keyword_split')?.reason ??
          'embedded_in_latin_word')
        : hasMidBom
          ? 'mid_file_bom'
          : hasMcpInvisibleZw
            ? 'mcp_tool_invisible_zw'
            : 'zero_width_cluster';
      const uniqueZw = [...new Set(suspiciousZw.map((z) => formatCodePoint(z.cp, z.name)))].slice(
        0,
        6
      );
      const anchorKey = shortHash([
        'unicode-zw',
        relPath,
        contextLabel ?? '',
        primaryReason,
        uniqueZw.join(','),
      ]);
      pushBounded(
        createFinding({
          ruleId: 'agent-unicode-zero-width-stego',
          title: `Zero-width steganography (${primaryReason}, ${suspiciousZw.length} chars) in ${relPath}`,
          path: relPath,
          line: lineNum,
          column: first.col,
          anchor: `agent-guard:unicode-zw:${relPath}:${anchorKey}`,
          evidence: {
            zero_width_count: suspiciousZw.length,
            max_consecutive_run: maxConsecutiveZwRun,
            reason: primaryReason,
            codepoints: uniqueZw.join(', '),
            ...(contextLabel === undefined ? {} : { context: contextLabel }),
          },
        })
      );
    } else if (suspiciousZw.length > 0 && !(hasComplexJoinerScript && allIsolatedComplexZwnj)) {
      fileZwLines.add(lineNum);
      for (const z of suspiciousZw) {
        fileUnreportedZw.push({ cp: z.cp, name: z.name, line: lineNum, col: z.col });
      }
    }

    // 4. Variation Selector binary steganography (U+FE00-U+FE0F, U+E0100-U+E01EF)
    for (let i = 0; i < cps.length;) {
      const current = cps[i];
      if (current !== undefined && isVariationSelector(current.cp)) {
        const startCol = current.column;
        const baseCp = i > 0 ? cps[i - 1]?.cp : undefined;
        const run: number[] = [];
        while (i < cps.length && isVariationSelector(cps[i]!.cp)) {
          run.push(cps[i]!.cp);
          i += 1;
        }
        const nextCp = i < cps.length ? cps[i]?.cp : undefined;
        const chained = run.length >= 2;
        const hasExtended = run.some((cp) => isExtendedVariationSelector(cp));
        let validSingle = false;
        if (!chained) {
          const vs = run[0]!;
          if (isExtendedVariationSelector(vs)) {
            validSingle = baseCp !== undefined && isCjkIdeograph(baseCp);
          } else if (vs === 0xfe0e || vs === 0xfe0f) {
            const validKeycap =
              vs === 0xfe0f && baseCp !== undefined && isKeycapBase(baseCp) && nextCp === 0x20e3;
            validSingle =
              validKeycap ||
              (baseCp !== undefined && (isEmojiOrPictographic(baseCp) || isCjkIdeograph(baseCp)));
          } else {
            // U+FE00..U+FE0D are not valid emoji presentation selectors; only allow on CJK ideographs.
            validSingle = baseCp !== undefined && isCjkIdeograph(baseCp);
          }
        }
        const invalidAttachment = !chained && !validSingle;

        if (chained || invalidAttachment) {
          const reason = chained
            ? 'chained_variation_selectors'
            : hasExtended
              ? 'extended_vs_on_non_cjk'
              : 'vs_on_non_emoji';
          const decodedPreview = decodeVariationSelectorBytes(run);
          const anchorKey = shortHash([
            'unicode-vs',
            relPath,
            contextLabel ?? '',
            reason,
            decodedPreview ?? String(run.length),
          ]);
          pushBounded(
            createFinding({
              ruleId: 'agent-unicode-variation-stego',
              title: `Variation selector steganography (${reason}, ${run.length} selectors) in ${relPath}`,
              path: relPath,
              line: lineNum,
              column: startCol,
              anchor: `agent-guard:unicode-vs:${relPath}:${anchorKey}`,
              evidence: {
                selector_count: run.length,
                reason,
                first_codepoint: formatCodePoint(run[0] ?? 0xfe00),
                base_codepoint: baseCp === undefined ? 'none' : formatCodePoint(baseCp),
                ...(decodedPreview === null ? {} : { decoded_preview: decodedPreview }),
                ...(contextLabel === undefined ? {} : { context: contextLabel }),
              },
            })
          );
        }
        continue;
      }
      i += 1;
    }

    // 5. Mixed-script homoglyph identifiers / domains / commands
    let inBackticks = false;
    for (let i = 0; i < cps.length;) {
      const chCp = cps[i]!.cp;
      if (chCp === 0x60) {
        inBackticks = !inBackticks;
        i += 1;
        continue;
      }
      if (!isHomoglyphTokenChar(chCp)) {
        i += 1;
        continue;
      }
      const tokenStart = i;
      const startCol = cps[i]!.column;
      let hasLatin = false;
      let confusableCount = 0;
      const scripts = new Set<string>();
      const skeletonChars: string[] = [];
      const escapedChars: string[] = [];

      while (i < cps.length && isHomoglyphTokenChar(cps[i]!.cp)) {
        const cp = cps[i]!.cp;
        const conf = CONFUSABLE_TO_LATIN.get(cp);
        if (conf !== undefined) {
          confusableCount += 1;
          scripts.add(conf.script);
          skeletonChars.push(conf.latin);
          escapedChars.push(`${conf.latin}[${formatCodePoint(cp)}]`);
        } else {
          if (isAsciiLetter(cp)) hasLatin = true;
          const ascii = String.fromCharCode(cp);
          skeletonChars.push(ascii);
          escapedChars.push(ascii);
        }
        i += 1;
      }

      if (hasLatin && confusableCount > 0) {
        const skeleton = skeletonChars.join('');
        const escaped = sanitizeEvidenceText(escapedChars.join(''), 120);
        let beforeStart = tokenStart;
        const minBefore = Math.max(0, tokenStart - 64);
        while (beforeStart > minBefore) {
          const prevCp = cps[beforeStart - 1]!.cp;
          if (prevCp === 0x20 || prevCp === 0x09 || prevCp === 0x60) break;
          beforeStart -= 1;
        }
        const prefixSlice = cps
          .slice(beforeStart, tokenStart)
          .map((c) => (c.cp < 128 ? String.fromCharCode(c.cp) : ''))
          .join('');
        const isUrlOrDomain =
          prefixSlice.includes('://') ||
          DOMAIN_TLD_RE.test(skeleton) ||
          skeleton.includes('github') ||
          skeleton.includes('npmjs');
        const severity: AgentGuardSeverity =
          isUrlOrDomain || inBackticks || contextLabel === 'mcp-tool' ? 'high' : 'medium';
        const anchorKey = shortHash(['unicode-homoglyph', relPath, contextLabel ?? '', skeleton]);
        pushBounded(
          createFinding({
            ruleId: 'agent-unicode-homoglyph-mix',
            severity,
            title: `Mixed-script homoglyph token resembling "${sanitizeEvidenceText(skeleton, 60)}" in ${relPath}`,
            path: relPath,
            line: lineNum,
            column: startCol,
            anchor: `agent-guard:unicode-homoglyph:${relPath}:${anchorKey}`,
            evidence: {
              ascii_skeleton: sanitizeEvidenceText(skeleton, 80),
              escaped_token: escaped,
              confusable_count: confusableCount,
              scripts: [...scripts].sort().join(', '),
              in_url_or_code: isUrlOrDomain || inBackticks,
              ...(contextLabel === undefined ? {} : { context: contextLabel }),
            },
          })
        );
      }
    }
  }

  if (fileUnreportedZw.length >= FILE_ZERO_WIDTH_BUDGET) {
    const first = fileUnreportedZw[0]!;
    const uniqueZw = [...new Set(fileUnreportedZw.map((z) => formatCodePoint(z.cp, z.name)))].slice(
      0,
      6
    );
    const anchorKey = shortHash([
      'unicode-zw',
      relPath,
      contextLabel ?? '',
      'zero_width_file_budget',
      uniqueZw.join(','),
    ]);
    pushBounded(
      createFinding({
        ruleId: 'agent-unicode-zero-width-stego',
        title: `Zero-width steganography (file budget exceeded: ${fileUnreportedZw.length} chars across ${fileZwLines.size} lines) in ${relPath}`,
        path: relPath,
        line: first.line,
        column: first.col,
        anchor: `agent-guard:unicode-zw:${relPath}:${anchorKey}`,
        evidence: {
          zero_width_count: fileUnreportedZw.length,
          lines_affected: fileZwLines.size,
          reason: 'zero_width_file_budget',
          codepoints: uniqueZw.join(', '),
          ...(contextLabel === undefined ? {} : { context: contextLabel }),
        },
      })
    );
  }

  return findings;
}
