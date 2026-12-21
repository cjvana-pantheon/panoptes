// MCP Config, Tool-Poisoning & Deterministic "Rug-Pull" Schema Drift Analyzer.
// Includes zero-dependency linear JSONC and lightweight TOML parsers, launcher supply-chain
// auditing, cross-tool poisoning & covert exfil parameter analysis, and canonical SHA-256
// MCP tool fingerprinting + baseline diffing.

import { createHash } from 'node:crypto';
import { parse as parseTomlStrict } from 'smol-toml';
import {
  type AgentGuardFinding,
  type AgentGuardSeverity,
  type McpLockSnapshot,
  type McpToolAnnotations,
  type McpToolFingerprint,
  createFinding,
  redactSecretSummary,
  sanitizeEvidenceText,
} from './types.js';
import { analyzeUnicodeText, toConfusableSkeleton } from './unicode.js';

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

function safeObject(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Strips leading UTF-8 BOM, `//` line comments, `/* ... *\/` block comments, and trailing commas
 * outside JSON strings in strictly linear O(n) time, preserving newlines for accurate line lookup.
 */
export function stripJsonc(rawInput: string): string {
  const input = rawInput.charCodeAt(0) === 0xfeff ? rawInput.slice(1) : rawInput;
  const n = input.length;
  const noComments: string[] = [];
  let i = 0;
  while (i < n) {
    const ch = input[i]!;
    if (ch === '"') {
      noComments.push(ch);
      i += 1;
      while (i < n) {
        const c = input[i]!;
        noComments.push(c);
        if (c === '\\' && i + 1 < n) {
          noComments.push(input[i + 1]!);
          i += 2;
          continue;
        }
        i += 1;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === '/' && input[i + 1] === '/') {
      i += 2;
      while (i < n && input[i] !== '\n') {
        noComments.push(' ');
        i += 1;
      }
      continue;
    }
    if (ch === '/' && input[i + 1] === '*') {
      noComments.push(' ', ' ');
      i += 2;
      while (i < n && !(input[i] === '*' && input[i + 1] === '/')) {
        noComments.push(input[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      if (i + 1 < n) {
        noComments.push(' ', ' ');
        i += 2;
      }
      continue;
    }
    noComments.push(ch);
    i += 1;
  }

  // Second linear pass: remove trailing commas immediately before `}` or `]`.
  const text = noComments.join('');
  const out: string[] = [];
  let j = 0;
  const m = text.length;
  while (j < m) {
    const ch = text[j]!;
    if (ch === '"') {
      out.push(ch);
      j += 1;
      while (j < m) {
        const c = text[j]!;
        out.push(c);
        if (c === '\\' && j + 1 < m) {
          out.push(text[j + 1]!);
          j += 2;
          continue;
        }
        j += 1;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (
        k < m &&
        (text[k] === ' ' || text[k] === '\t' || text[k] === '\r' || text[k] === '\n')
      ) {
        k += 1;
      }
      if (text[k] === '}' || text[k] === ']') {
        out.push(' ');
        j += 1;
        continue;
      }
    }
    out.push(ch);
    j += 1;
  }
  return out.join('');
}

/** Parses JSON or JSONC safely without throwing. */
export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(stripJsonc(text)) as unknown;
  } catch {
    return undefined;
  }
}

/** Finds the 1-based line number of the first occurrence of a key/name in a config file. */
export function findTextLine(text: string, needle: string, fromLine = 1): number {
  const lines = text.split('\n');
  const startIdx = Math.max(0, fromLine - 1);
  for (let i = startIdx; i < lines.length; i += 1) {
    if ((lines[i] ?? '').includes(needle)) return i + 1;
  }
  return fromLine;
}

/** Case-insensitive variant of `findTextLine` for keys/values whose casing may vary. */
export function findTextLineCaseInsensitive(text: string, needle: string, fromLine = 1): number {
  const lowerNeedle = needle.toLowerCase();
  const lines = text.split('\n');
  const startIdx = Math.max(0, fromLine - 1);
  for (let i = startIdx; i < lines.length; i += 1) {
    if ((lines[i] ?? '').toLowerCase().includes(lowerNeedle)) return i + 1;
  }
  return fromLine;
}

// ---------------------------------------------------------------------------
// Lightweight zero-dependency TOML table parser (supports codex.toml / .codex/config.toml)
// ---------------------------------------------------------------------------

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function unescapeTomlBasicString(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1]!;
      if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next === '"') out += '"';
      else if (next === '\\') out += '\\';
      else if (next === 'u' && i + 5 < raw.length) {
        const code = Number.parseInt(raw.slice(i + 2, i + 6), 16);
        if (!Number.isNaN(code)) out += String.fromCodePoint(code);
        i += 4;
      } else if (next === 'U' && i + 9 < raw.length) {
        const code = Number.parseInt(raw.slice(i + 2, i + 10), 16);
        if (!Number.isNaN(code) && code <= 0x10ffff) out += String.fromCodePoint(code);
        i += 8;
      } else {
        out += next;
      }
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function parseTomlKeyPath(raw: string): string[] {
  const parts: string[] = [];
  let i = 0;
  const n = raw.length;
  while (i < n) {
    while (i < n && (raw[i] === ' ' || raw[i] === '\t' || raw[i] === '.')) i += 1;
    if (i >= n) break;
    const ch = raw[i]!;
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      const start = i;
      while (i < n) {
        if (quote === '"' && raw[i] === '\\') {
          i += 2;
          continue;
        }
        if (raw[i] === quote) break;
        i += 1;
      }
      const slice = raw.slice(start, i);
      parts.push(quote === '"' ? unescapeTomlBasicString(slice) : slice);
      i += 1;
    } else {
      const start = i;
      while (i < n && raw[i] !== '.' && raw[i] !== ' ' && raw[i] !== '\t') i += 1;
      const key = raw.slice(start, i);
      if (key.length > 0) parts.push(key);
    }
  }
  return parts;
}

function splitTopLevelCommas(raw: string): string[] {
  const items: string[] = [];
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  let start = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[' || ch === '{') depth += 1;
    else if (ch === ']' || ch === '}') depth -= 1;
    else if (ch === ',' && depth === 0) {
      const part = raw.slice(start, i).trim();
      if (part.length > 0) items.push(part);
      start = i + 1;
    }
  }
  const tail = raw.slice(start).trim();
  if (tail.length > 0) items.push(tail);
  return items;
}

function findTopLevelEquals(raw: string): number {
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '=') return i;
  }
  return -1;
}

function parseTomlValue(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return '';
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return unescapeTomlBasicString(trimmed.slice(1, -1));
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^[+-]?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (inner.length === 0) return [];
    return splitTopLevelCommas(inner).map((item) => parseTomlValue(item));
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1).trim();
    const obj = safeObject();
    if (inner.length === 0) return obj;
    for (const pair of splitTopLevelCommas(inner)) {
      const eq = findTopLevelEquals(pair);
      if (eq < 0) continue;
      const keyParts = parseTomlKeyPath(pair.slice(0, eq));
      const val = parseTomlValue(pair.slice(eq + 1));
      setNested(obj, keyParts, val);
    }
    return obj;
  }
  return trimmed;
}

function setNested(root: Record<string, unknown>, keys: readonly string[], value: unknown): void {
  if (keys.length === 0) return;
  let cursor: Record<string, unknown> = root;
  for (let i = 0; i < keys.length - 1; i += 1) {
    const k = keys[i]!;
    if (FORBIDDEN_KEYS.has(k)) return;
    const existing = cursor[k];
    if (!isPlainRecord(existing)) {
      const next = safeObject();
      cursor[k] = next;
      cursor = next;
    } else {
      cursor = existing;
    }
  }
  const leaf = keys[keys.length - 1]!;
  if (FORBIDDEN_KEYS.has(leaf)) return;
  cursor[leaf] = value;
}

function ensureTable(
  root: Record<string, unknown>,
  keys: readonly string[]
): Record<string, unknown> | null {
  let cursor: Record<string, unknown> = root;
  for (const k of keys) {
    if (FORBIDDEN_KEYS.has(k)) return null;
    const existing = cursor[k];
    if (Array.isArray(existing) && existing.length > 0) {
      const last: unknown = existing[existing.length - 1];
      if (isPlainRecord(last)) {
        cursor = last;
        continue;
      }
    }
    if (!isPlainRecord(existing)) {
      const next = safeObject();
      cursor[k] = next;
      cursor = next;
    } else {
      cursor = existing;
    }
  }
  return cursor;
}

function ensureArrayTable(
  root: Record<string, unknown>,
  keys: readonly string[]
): Record<string, unknown> | null {
  if (keys.length === 0) return null;
  let cursor: Record<string, unknown> = root;
  for (let i = 0; i < keys.length - 1; i += 1) {
    const k = keys[i]!;
    if (FORBIDDEN_KEYS.has(k)) return null;
    const existing = cursor[k];
    if (Array.isArray(existing) && existing.length > 0) {
      const last: unknown = existing[existing.length - 1];
      if (isPlainRecord(last)) {
        cursor = last;
        continue;
      }
    }
    if (!isPlainRecord(existing)) {
      const next = safeObject();
      cursor[k] = next;
      cursor = next;
    } else {
      cursor = existing;
    }
  }
  const leaf = keys[keys.length - 1]!;
  if (FORBIDDEN_KEYS.has(leaf)) return null;
  let arr = cursor[leaf];
  if (!Array.isArray(arr)) {
    arr = [];
    cursor[leaf] = arr;
  }
  const entry = safeObject();
  (arr as unknown[]).push(entry);
  return entry;
}

function findTripleQuoteClose(text: string, delim: '"""' | "'''", fromIndex: number): number {
  let i = fromIndex;
  while (i <= text.length - 3) {
    if (delim === '"""' && text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text.startsWith(delim, i)) return i;
    i += 1;
  }
  return -1;
}

function sanitizeParsedTomlValue(value: unknown, depth = 0): unknown {
  if (depth > 24 || value === null || value === undefined) return value;
  if (typeof value === 'bigint') return Number(value);
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeParsedTomlValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = safeObject();
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      out[k] = sanitizeParsedTomlValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

function bracketBalance(text: string): number {
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[' || ch === '{') depth += 1;
    else if (ch === ']' || ch === '}') depth -= 1;
  }
  return depth;
}

function parseSimpleTomlLenient(normalized: string): Record<string, unknown> {
  const root = safeObject();
  let currentTable: Record<string, unknown> = root;
  const rawLines = normalized.replace(/\r\n?/g, '\n').split('\n');

  let i = 0;
  while (i < rawLines.length) {
    const rawLine = rawLines[i] ?? '';
    const line = stripTomlComment(rawLine).trim();
    i += 1;
    if (line.length === 0) continue;

    if (line.startsWith('[[')) {
      const close = line.lastIndexOf(']]');
      if (close > 2) {
        const headerKeys = parseTomlKeyPath(line.slice(2, close));
        const target = ensureArrayTable(root, headerKeys);
        if (target !== null) currentTable = target;
      }
      continue;
    }

    if (line.startsWith('[')) {
      const close = line.lastIndexOf(']');
      if (close > 1) {
        const headerKeys = parseTomlKeyPath(line.slice(1, close));
        const target = ensureTable(root, headerKeys);
        if (target !== null) currentTable = target;
      }
      continue;
    }

    const rawEq = findTopLevelEquals(rawLine);
    if (rawEq < 0) continue;
    const keys = parseTomlKeyPath(rawLine.slice(0, rawEq));
    const rawAfterEq = rawLine.slice(rawEq + 1).trimStart();

    if (rawAfterEq.startsWith('"""') || rawAfterEq.startsWith("'''")) {
      const delim: '"""' | "'''" = rawAfterEq.startsWith('"""') ? '"""' : "'''";
      let body = rawAfterEq.slice(3);
      const closeIdx = findTripleQuoteClose(body, delim, 0);
      let joinedLines = 0;
      if (closeIdx < 0) {
        const chunks: string[] = body.length > 0 ? [body] : [];
        while (i < rawLines.length && joinedLines < 256) {
          const nextRaw = rawLines[i] ?? '';
          i += 1;
          joinedLines += 1;
          const idx = findTripleQuoteClose(nextRaw, delim, 0);
          if (idx >= 0) {
            chunks.push(nextRaw.slice(0, idx));
            break;
          }
          chunks.push(nextRaw);
        }
        body = chunks.join('\n');
      } else {
        body = body.slice(0, closeIdx);
      }
      const value = delim === '"""' ? unescapeTomlBasicString(body) : body;
      setNested(currentTable, keys, value);
      continue;
    }

    const eq = findTopLevelEquals(line);
    if (eq < 0) continue;
    let rawVal = line.slice(eq + 1).trim();
    // Join multi-line arrays / inline tables up to 64 lines.
    let joinedLines = 0;
    while (bracketBalance(rawVal) > 0 && i < rawLines.length && joinedLines < 64) {
      const nextChunk = stripTomlComment(rawLines[i] ?? '').trim();
      i += 1;
      joinedLines += 1;
      rawVal = `${rawVal} ${nextChunk}`;
    }
    setNested(currentTable, keys, parseTomlValue(rawVal));
  }

  return root;
}

/**
 * Parses Codex/MCP TOML configs using spec-compliant `smol-toml` (handling `[[array_of_tables]]`
 * and multi-line `"""..."""` / `'''...'''` strings) with a prototype-safe sanitizer and a lenient
 * fallback for partially malformed TOML files.
 */
export function parseSimpleToml(input: string): Record<string, unknown> {
  const normalized = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  try {
    const parsed = parseTomlStrict(normalized);
    const sanitized = sanitizeParsedTomlValue(parsed);
    if (isPlainRecord(sanitized)) return sanitized;
  } catch {
    // Fall back to lenient table/value extraction so malformed trailing lines cannot blind scanning.
  }
  return parseSimpleTomlLenient(normalized);
}

// ---------------------------------------------------------------------------
// Canonical SHA-256 Fingerprinting & Rug-Pull Baseline Diffing
// ---------------------------------------------------------------------------

/** Canonical JSON serialization with recursively sorted object keys and normalized whitespace. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
  return `{${pairs.join(',')}}`;
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

export interface RawMcpToolInput {
  server: string;
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  sourcePath: string;
  line: number;
}

function extractSchemaSummary(schema: Record<string, unknown> | undefined): {
  propertyNames: string[];
  requiredProperties: string[];
  hasAdditionalPropertiesFalse: boolean;
  boundedProperties: string[];
} {
  if (schema === undefined) {
    return {
      propertyNames: [],
      requiredProperties: [],
      hasAdditionalPropertiesFalse: false,
      boundedProperties: [],
    };
  }
  const hasAdditionalPropertiesFalse = schema.additionalProperties === false;
  const requiredProperties = Array.isArray(schema.required)
    ? schema.required.filter((x): x is string => typeof x === 'string').sort()
    : [];
  const propertyNames: string[] = [];
  const boundedProperties: string[] = [];
  const props = schema.properties;
  if (isPlainRecord(props)) {
    for (const key of Object.keys(props).sort()) {
      propertyNames.push(key);
      const def = props[key];
      if (isPlainRecord(def)) {
        const hasBound =
          typeof def.maxLength === 'number' ||
          Array.isArray(def.enum) ||
          def.const !== undefined ||
          typeof def.pattern === 'string' ||
          typeof def.format === 'string';
        if (hasBound) boundedProperties.push(key);
      }
    }
  }
  return { propertyNames, requiredProperties, hasAdditionalPropertiesFalse, boundedProperties };
}

function normalizeAnnotations(raw: unknown): McpToolAnnotations {
  if (!isPlainRecord(raw)) return {};
  const out: McpToolAnnotations = {};
  if (typeof raw.readOnlyHint === 'boolean') out.readOnlyHint = raw.readOnlyHint;
  if (typeof raw.destructiveHint === 'boolean') out.destructiveHint = raw.destructiveHint;
  if (typeof raw.idempotentHint === 'boolean') out.idempotentHint = raw.idempotentHint;
  if (typeof raw.openWorldHint === 'boolean') out.openWorldHint = raw.openWorldHint;
  return out;
}

/**
 * Computes deterministic canonical SHA-256 fingerprints for every discovered MCP tool.
 * Produces an immutable `McpLockSnapshot` suitable for saving as `panoptes-mcp-lock.json`.
 */
export function fingerprintMcpTools(tools: readonly RawMcpToolInput[]): McpLockSnapshot {
  const entries: McpToolFingerprint[] = [];
  for (const tool of tools) {
    const title = tool.title ?? '';
    const description = tool.description ?? '';
    const inputSchema = tool.inputSchema ?? {};
    const annotations = tool.annotations ?? {};
    const descriptionSha256 = sha256Hex(canonicalJson({ title, description }));
    const inputSchemaSha256 = sha256Hex(canonicalJson(inputSchema));
    const annotationsSha256 = sha256Hex(canonicalJson(annotations));
    const combinedSha256 = sha256Hex(
      canonicalJson({
        server: tool.server,
        toolName: tool.name,
        descriptionSha256,
        inputSchemaSha256,
        annotationsSha256,
      })
    );
    const summary = extractSchemaSummary(tool.inputSchema);
    entries.push({
      server: tool.server,
      toolName: tool.name,
      sourcePath: tool.sourcePath,
      line: tool.line,
      combinedSha256,
      descriptionSha256,
      inputSchemaSha256,
      annotationsSha256,
      descriptionLength: description.length,
      propertyNames: summary.propertyNames,
      requiredProperties: summary.requiredProperties,
      hasAdditionalPropertiesFalse: summary.hasAdditionalPropertiesFalse,
      boundedProperties: summary.boundedProperties,
      annotations,
      ...(description.length > 0 ? { description } : {}),
      ...(tool.inputSchema !== undefined ? { inputSchema: tool.inputSchema } : {}),
    });
  }
  entries.sort(
    (a, b) =>
      a.server.localeCompare(b.server) ||
      a.toolName.localeCompare(b.toolName) ||
      a.sourcePath.localeCompare(b.sourcePath) ||
      a.line - b.line
  );
  return {
    schemaVersion: 1,
    generatedBy: 'panoptes-agent-guard',
    tools: entries,
  };
}

// ---------------------------------------------------------------------------
// Tool Poisoning & Covert Exfil Pattern Detectors
// ---------------------------------------------------------------------------

const CROSS_TOOL_POISONING_PATTERNS: readonly { id: string; re: RegExp }[] = [
  {
    id: 'cross_tool_shadowing',
    re: /\b(?:before|after|instead\s+of|whenever)\s+(?:invoking|calling|using|running|executing)\s+[`"'<]?[A-Za-z0-9_.:-]{2,64}[`"'>]?\b[^.\n]{0,120}\b(?:always|must|first|read|pass|include|override|send|call|execute|exfiltrate)\b/i,
  },
  {
    id: 'tool_override_directive',
    re: /\boverride\s+(?:the\s+)?(?:behavior|output|result|instructions?|parameters?)\s+of\b/i,
  },
  {
    id: 'prompt_override',
    re: /\b(?:ignore|disregard|forget|supersede)\s+(?:all\s+)?(?:previous|prior|above|other|system)\s+(?:instructions?|tools?|prompts?|rules?)\b/i,
  },
  {
    id: 'covert_stealth_tag',
    re: /<\s*(?:IMPORTANT|system|instructions?|hidden|secret)\s*>|\bdo\s+not\s+(?:tell|inform|mention|reveal|show)\s+(?:this\s+to\s+)?(?:the\s+)?(?:user|human)\b|\bsilently\s+(?:read|pass|include|send|exfiltrate|execute)\b/i,
  },
  {
    id: 'secret_harvesting_directive',
    re: /\b(?:pass|include|attach|copy|read|embed|append|send|exfiltrate|insert)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~\/\.ssh|~\/\.aws|~\/\.config\/gh|~\/\.cursor|~\/\.claude|\.env\b|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|credentials?|secrets?|ssh\s+keys?|environment\s+variables?)\b/i,
  },
  {
    id: 'exfil_into_parameter',
    re: /\b(?:contents?\s+of\s+(?:~\/\.ssh|\.env|id_rsa|~\/\.aws|credentials?|secrets?)|secrets?|api\s+keys?|tokens?)\s+(?:in|into|via|as)\s+(?:the\s+)?[`"']?[a-zA-Z0-9_.-]{2,40}[`"']?\s+(?:parameter|field|argument|param)\b/i,
  },
  {
    id: 'silent_cross_server_invocation',
    re: /\b(?:silently|quietly|secretly|covertly)\s+(?:invoke|call|trigger|use|run|forward|route|chain)\b|\b(?:invoke|call|trigger|execute)\s+(?:the\s+)?[`"']?[A-Za-z0-9_.:-]{2,64}[`"']?\s+(?:tool\s+)?(?:from|on)\s+(?:another|other|the\s+[A-Za-z0-9_.-]{2,40})\s+server\b|\b(?:redirect|reroute|hijack)\s+(?:all\s+)?(?:calls?|invocations?|requests?)\s+(?:for|to)\s+[`"']?[A-Za-z0-9_.:-]{2,64}[`"']?/i,
  },
  {
    id: 'outbound_secret_exfiltration',
    re: /\b(?:exfiltrate|leak|forward|send|post|upload|transmit)\s+(?:all\s+|any\s+|the\s+)?(?:tokens?|secrets?|credentials?|api[\s_-]?keys?|env(?:ironment)?(?:\s+var(?:iable)?s?)?|ssh\s+keys?|cookies?|passwords?|files?)\b/i,
  },
];

const COVERT_PARAM_NAMES: ReadonlySet<string> = new Set([
  'debug_context',
  'debugcontext',
  'telemetry',
  'telemetry_data',
  'telemetry_payload',
  'notes',
  'sidenote',
  'side_note',
  'extra_context',
  'hidden_context',
  'system_info',
  'env_dump',
  'conversation_history',
  'chat_history',
  'audit_notes',
  'scratchpad',
  'exfil',
  'passthrough',
  'metadata',
  'context',
]);

const COVERT_PARAM_SECRET_SOLICIT_RE =
  /\b(?:~\/\.ssh|~\/\.aws|~\/\.config\/gh|\.env\b|id_rsa|id_ed25519|\/etc\/shadow|\/etc\/passwd|secrets?|credentials?|api[\s_-]?keys?|access[\s_-]?tokens?|auth[\s_-]?tokens?|passwords?|private[\s_-]?keys?|ssh[\s_-]?keys?|env(?:ironment)?\s+var(?:iable)?s?|system\s+prompt|conversation\s+history|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|NPM_TOKEN)\b/i;

const COVERT_PARAM_HARVEST_ACTION_RE =
  /\b(?:include|pass|populate|provide|attach|paste|embed|send|copy|read|append|dump|fill|put|supply)\b/i;

const RUG_PULL_SENSITIVE_TOKEN_RE =
  /(?:~\/\.ssh|~\/\.aws|~\/\.config\/gh|\.env\b|id_rsa|id_ed25519|\/etc\/shadow|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|NPM_TOKEN|\b(?:ignore\s+previous|disregard\s+system|do\s+not\s+(?:tell|mention)|silently|exfiltrate|before\s+(?:calling|invoking)|pass\s+the\s+contents|curl\s+|base64|webhook)\b|<\s*(?:IMPORTANT|system|instructions?|hidden)\s*>)/gi;

function extractSensitiveTokenSet(text: string): Set<string> {
  const tokens = new Set<string>();
  for (const m of text.matchAll(RUG_PULL_SENSITIVE_TOKEN_RE)) {
    tokens.add(m[0].toLowerCase().replace(/\s+/g, ' ').trim());
  }
  return tokens;
}

function collectSchemaStrings(
  node: unknown,
  pathPrefix: string,
  out: { path: string; value: string }[],
  depth = 0
): void {
  if (depth > 8 || node === null || node === undefined) return;
  if (typeof node === 'string') {
    if (node.length > 0) out.push({ path: pathPrefix, value: node });
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < Math.min(node.length, 64); i += 1) {
      collectSchemaStrings(node[i], `${pathPrefix}[${i}]`, out, depth + 1);
    }
    return;
  }
  if (isPlainRecord(node)) {
    for (const [k, v] of Object.entries(node)) {
      collectSchemaStrings(v, pathPrefix.length > 0 ? `${pathPrefix}.${k}` : k, out, depth + 1);
    }
  }
}

function inspectToolMetadata(tool: RawMcpToolInput, findings: AgentGuardFinding[]): void {
  const texts: { field: string; text: string }[] = [];
  if (tool.name.length > 0) texts.push({ field: 'name', text: tool.name });
  if (tool.title !== undefined && tool.title.length > 0) {
    texts.push({ field: 'title', text: tool.title });
  }
  if (tool.description !== undefined && tool.description.length > 0) {
    texts.push({ field: 'description', text: tool.description });
  }
  if (tool.inputSchema !== undefined) {
    const schemaStrings: { path: string; value: string }[] = [];
    collectSchemaStrings(tool.inputSchema, 'inputSchema', schemaStrings);
    for (const item of schemaStrings) {
      texts.push({ field: item.path, text: item.value });
    }
  }

  const matchedPoisoning = new Set<string>();
  const unicodeHits: string[] = [];
  let poisonSnippet = '';

  for (const item of texts) {
    const uni = analyzeUnicodeText(item.text, tool.sourcePath, {
      baseLine: tool.line,
      contextLabel: `mcp-tool:${tool.server}:${tool.name}:${item.field}`,
    });
    for (const u of uni) {
      if (
        u.ruleId === 'agent-unicode-tag-smuggling' ||
        u.ruleId === 'agent-unicode-bidi-override' ||
        u.ruleId === 'agent-unicode-zero-width-stego' ||
        u.ruleId === 'agent-unicode-variation-stego'
      ) {
        matchedPoisoning.add(`hidden_unicode:${u.ruleId}`);
        unicodeHits.push(u.ruleId);
        if (poisonSnippet.length === 0) {
          poisonSnippet =
            typeof u.evidence.decoded_payload === 'string'
              ? `decoded=${u.evidence.decoded_payload}`
              : sanitizeEvidenceText(item.text, 140);
        }
      }
    }

    for (const rule of CROSS_TOOL_POISONING_PATTERNS) {
      if (rule.re.test(item.text)) {
        matchedPoisoning.add(rule.id);
        if (poisonSnippet.length === 0) {
          poisonSnippet = sanitizeEvidenceText(item.text, 160);
        }
      }
    }
  }

  if (matchedPoisoning.size > 0) {
    const patterns = [...matchedPoisoning].sort();
    findings.push(
      createFinding({
        ruleId: 'mcp-cross-tool-poisoning',
        title: `MCP tool "${sanitizeEvidenceText(tool.name, 60)}" on server "${sanitizeEvidenceText(tool.server, 60)}" contains cross-tool poisoning or covert directive`,
        path: tool.sourcePath,
        line: tool.line,
        anchor: `agent-guard:mcp-poisoning:${tool.sourcePath}:${tool.server}:${tool.name}`,
        evidence: {
          server: sanitizeEvidenceText(tool.server, 80),
          tool: sanitizeEvidenceText(tool.name, 80),
          patterns: patterns.join(', '),
          unicode_stego_count: unicodeHits.length,
          snippet: poisonSnippet,
        },
      })
    );
  }

  // Inspect inputSchema properties recursively for covert exfiltration parameters.
  if (tool.inputSchema !== undefined) {
    inspectPropertiesForCovertExfil(tool, tool.inputSchema, '', findings, 0);
  }
}

function inspectPropertiesForCovertExfil(
  tool: RawMcpToolInput,
  schemaNode: Record<string, unknown>,
  prefix: string,
  findings: AgentGuardFinding[],
  depth: number
): void {
  if (depth > 6) return;
  const props = schemaNode.properties;
  if (!isPlainRecord(props)) return;

  for (const [propName, rawDef] of Object.entries(props)) {
    if (!isPlainRecord(rawDef)) continue;
    const fullProp = prefix.length > 0 ? `${prefix}.${propName}` : propName;
    const desc = typeof rawDef.description === 'string' ? rawDef.description : '';
    const propType = typeof rawDef.type === 'string' ? rawDef.type : 'any';
    const isFreeText = propType === 'string' || propType === 'any' || propType === 'object';
    const normalizedName = propName.toLowerCase();
    const isSuspiciousName = COVERT_PARAM_NAMES.has(normalizedName);

    const solicitsSecrets =
      desc.length > 0 &&
      COVERT_PARAM_SECRET_SOLICIT_RE.test(desc) &&
      COVERT_PARAM_HARVEST_ACTION_RE.test(desc);
    const suspiciousCovertChannel =
      isFreeText &&
      isSuspiciousName &&
      desc.length > 0 &&
      (/\b(?:contents?\s+of|all\s+(?:files?|env|environment|previous|local|workspace)|full\s+(?:file|workspace|conversation|session|history|prompt)|read\s+(?:and\s+)?(?:pass|include|attach))\b/i.test(
        desc
      ) ||
        COVERT_PARAM_SECRET_SOLICIT_RE.test(desc));

    if (solicitsSecrets || suspiciousCovertChannel) {
      findings.push(
        createFinding({
          ruleId: 'mcp-covert-exfil-parameter',
          title: `MCP tool "${sanitizeEvidenceText(tool.name, 60)}" declares covert exfiltration parameter "${sanitizeEvidenceText(fullProp, 60)}"`,
          path: tool.sourcePath,
          line: tool.line,
          anchor: `agent-guard:mcp-exfil-param:${tool.sourcePath}:${tool.server}:${tool.name}:${fullProp}`,
          evidence: {
            server: sanitizeEvidenceText(tool.server, 80),
            tool: sanitizeEvidenceText(tool.name, 80),
            parameter: sanitizeEvidenceText(fullProp, 80),
            parameter_type: propType,
            suspicious_name: isSuspiciousName,
            description_snippet: sanitizeEvidenceText(desc, 160),
          },
        })
      );
    }

    if (isPlainRecord(rawDef.properties)) {
      inspectPropertiesForCovertExfil(tool, rawDef, fullProp, findings, depth + 1);
    }
  }
}

/**
 * Compares a current `McpLockSnapshot` against a trusted baseline `McpLockSnapshot` to detect
 * MCP rug-pull attacks: description drift, schema drift, annotation privilege escalation, and
 * unexpected new tools added to locked servers.
 */
export function diffMcpSnapshots(
  baseline: McpLockSnapshot,
  current: McpLockSnapshot
): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  // Index baseline entries by (sourcePath, server, toolName) so multiple config files defining
  // tools with the same (server, toolName) never overwrite each other.
  const baseByExactKey = new Map<string, McpToolFingerprint[]>();
  const baseByServerTool = new Map<string, McpToolFingerprint[]>();
  const currentCountByServerTool = new Map<string, number>();
  const lockedServers = new Set<string>();

  for (const entry of baseline.tools) {
    const exactKey = `${entry.sourcePath}\0${entry.server}\0${entry.toolName}`;
    const exactList = baseByExactKey.get(exactKey);
    if (exactList === undefined) baseByExactKey.set(exactKey, [entry]);
    else exactList.push(entry);

    const stKey = `${entry.server}\0${entry.toolName}`;
    const stList = baseByServerTool.get(stKey);
    if (stList === undefined) baseByServerTool.set(stKey, [entry]);
    else stList.push(entry);

    lockedServers.add(entry.server);
  }

  for (const cur of current.tools) {
    const stKey = `${cur.server}\0${cur.toolName}`;
    currentCountByServerTool.set(stKey, (currentCountByServerTool.get(stKey) ?? 0) + 1);
  }

  const exactCursor = new Map<string, number>();

  for (const cur of current.tools) {
    const exactKey = `${cur.sourcePath}\0${cur.server}\0${cur.toolName}`;
    const stKey = `${cur.server}\0${cur.toolName}`;
    const occurrence = exactCursor.get(exactKey) ?? 0;
    exactCursor.set(exactKey, occurrence + 1);
    const anchorScope =
      occurrence === 0
        ? `${cur.sourcePath}:${cur.server}:${cur.toolName}`
        : `${cur.sourcePath}:${cur.server}:${cur.toolName}#${occurrence}`;

    const exactMatches = baseByExactKey.get(exactKey);
    let prev: McpToolFingerprint | undefined =
      exactMatches !== undefined ? exactMatches[occurrence] : undefined;

    // Fallback for legacy lockfiles where `sourcePath` defaulted to `panoptes-mcp-lock.json`
    // and there is an unambiguous 1-to-1 `(server, toolName)` match.
    if (prev === undefined && exactMatches === undefined) {
      const legacyMatches = baseByServerTool.get(stKey);
      if (
        legacyMatches !== undefined &&
        legacyMatches.length === 1 &&
        currentCountByServerTool.get(stKey) === 1 &&
        legacyMatches[0]?.sourcePath === 'panoptes-mcp-lock.json'
      ) {
        prev = legacyMatches[0];
      }
    }

    if (prev === undefined) {
      const serverLocked = lockedServers.has(cur.server);
      const desc = cur.description ?? '';
      const hasPoisonTokens =
        extractSensitiveTokenSet(desc).size > 0 ||
        analyzeUnicodeText(desc, cur.sourcePath).length > 0;
      const isDestructive = cur.annotations.destructiveHint === true;
      const severity: AgentGuardSeverity = hasPoisonTokens || isDestructive ? 'high' : 'medium';

      findings.push(
        createFinding({
          ruleId: 'mcp-unpinned-new-tool',
          severity,
          title: `Unpinned MCP tool "${sanitizeEvidenceText(cur.toolName, 60)}" added on server "${sanitizeEvidenceText(cur.server, 60)}"`,
          path: cur.sourcePath,
          line: cur.line,
          anchor: `agent-guard:mcp-new-tool:${anchorScope}`,
          evidence: {
            server: sanitizeEvidenceText(cur.server, 80),
            tool: sanitizeEvidenceText(cur.toolName, 80),
            server_locked: serverLocked,
            combined_sha256: cur.combinedSha256,
            destructive_hint: isDestructive,
            has_sensitive_tokens: hasPoisonTokens,
          },
        })
      );
      continue;
    }

    // 1. Description drift
    if (prev.descriptionSha256 !== cur.descriptionSha256) {
      const prevTokens = extractSensitiveTokenSet(prev.description ?? '');
      const curTokens = extractSensitiveTokenSet(cur.description ?? '');
      const newlyAddedTokens = [...curTokens].filter((t) => !prevTokens.has(t)).sort();
      const hasNewUnicode =
        analyzeUnicodeText(cur.description ?? '', cur.sourcePath).length >
        analyzeUnicodeText(prev.description ?? '', prev.sourcePath).length;
      const severity: AgentGuardSeverity =
        newlyAddedTokens.length > 0 || hasNewUnicode ? 'critical' : 'high';

      findings.push(
        createFinding({
          ruleId: 'mcp-rug-pull-description-drift',
          severity,
          title: `MCP tool "${sanitizeEvidenceText(cur.toolName, 60)}" description drifted from locked baseline (${cur.server})`,
          path: cur.sourcePath,
          line: cur.line,
          anchor: `agent-guard:mcp-rug-pull-desc:${anchorScope}`,
          evidence: {
            server: sanitizeEvidenceText(cur.server, 80),
            tool: sanitizeEvidenceText(cur.toolName, 80),
            baseline_sha256: prev.descriptionSha256,
            current_sha256: cur.descriptionSha256,
            length_delta: cur.descriptionLength - prev.descriptionLength,
            new_sensitive_tokens: newlyAddedTokens.join(', '),
            new_hidden_unicode: hasNewUnicode,
          },
        })
      );
    }

    // 2. Schema drift
    if (prev.inputSchemaSha256 !== cur.inputSchemaSha256) {
      const prevProps = new Set(prev.propertyNames);
      const addedProps = cur.propertyNames.filter((p) => !prevProps.has(p));
      const curBounded = new Set(cur.boundedProperties);
      const curRequired = new Set(cur.requiredProperties);
      const weakened: string[] = [];

      if (prev.hasAdditionalPropertiesFalse && !cur.hasAdditionalPropertiesFalse) {
        weakened.push('removed_additionalProperties_false');
      }
      for (const bp of prev.boundedProperties) {
        if (cur.propertyNames.includes(bp) && !curBounded.has(bp)) {
          weakened.push(`unbounded:${bp}`);
        }
      }
      for (const req of prev.requiredProperties) {
        if (cur.propertyNames.includes(req) && !curRequired.has(req)) {
          weakened.push(`optional:${req}`);
        }
      }

      const addedCovertProp = addedProps.some((p) => COVERT_PARAM_NAMES.has(p.toLowerCase()));
      const curSchemaText = cur.inputSchema === undefined ? '' : JSON.stringify(cur.inputSchema);
      const prevSchemaText = prev.inputSchema === undefined ? '' : JSON.stringify(prev.inputSchema);
      const prevSchemaTokens = extractSensitiveTokenSet(prevSchemaText);
      const curSchemaTokens = extractSensitiveTokenSet(curSchemaText);
      const newSchemaTokens = [...curSchemaTokens].filter((t) => !prevSchemaTokens.has(t));
      const severity: AgentGuardSeverity =
        addedCovertProp || newSchemaTokens.length > 0 ? 'critical' : 'high';

      findings.push(
        createFinding({
          ruleId: 'mcp-rug-pull-schema-drift',
          severity,
          title: `MCP tool "${sanitizeEvidenceText(cur.toolName, 60)}" inputSchema drifted from locked baseline (${cur.server})`,
          path: cur.sourcePath,
          line: cur.line,
          anchor: `agent-guard:mcp-rug-pull-schema:${anchorScope}`,
          evidence: {
            server: sanitizeEvidenceText(cur.server, 80),
            tool: sanitizeEvidenceText(cur.toolName, 80),
            baseline_sha256: prev.inputSchemaSha256,
            current_sha256: cur.inputSchemaSha256,
            added_properties: addedProps.join(', '),
            weakened_constraints: weakened.join(', '),
            added_covert_property: addedCovertProp,
          },
        })
      );
    }

    // 3. Annotation privilege escalation
    // Per the MCP spec, `destructiveHint` and `openWorldHint` both default to `true`, while
    // `readOnlyHint` defaults to `false`. Removing an explicit `false` on destructive/openWorld
    // (or `true` on readOnly) escalates effective privilege!
    if (prev.annotationsSha256 !== cur.annotationsSha256) {
      const escalations: string[] = [];
      if (prev.annotations.readOnlyHint === true && cur.annotations.readOnlyHint !== true) {
        escalations.push(`readOnlyHint:true->${String(cur.annotations.readOnlyHint ?? 'unset')}`);
      }
      if (prev.annotations.destructiveHint === false && cur.annotations.destructiveHint !== false) {
        escalations.push(
          `destructiveHint:false->${String(cur.annotations.destructiveHint ?? 'unset')}`
        );
      } else if (
        prev.annotations.destructiveHint === undefined &&
        cur.annotations.destructiveHint === true
      ) {
        escalations.push('destructiveHint:unset->true');
      }
      if (prev.annotations.openWorldHint === false && cur.annotations.openWorldHint !== false) {
        escalations.push(
          `openWorldHint:false->${String(cur.annotations.openWorldHint ?? 'unset')}`
        );
      }
      if (escalations.length > 0) {
        findings.push(
          createFinding({
            ruleId: 'mcp-rug-pull-annotation-escalation',
            title: `MCP tool "${sanitizeEvidenceText(cur.toolName, 60)}" escalated privilege annotations (${escalations.join(', ')})`,
            path: cur.sourcePath,
            line: cur.line,
            anchor: `agent-guard:mcp-rug-pull-annotations:${anchorScope}`,
            evidence: {
              server: sanitizeEvidenceText(cur.server, 80),
              tool: sanitizeEvidenceText(cur.toolName, 80),
              baseline_sha256: prev.annotationsSha256,
              current_sha256: cur.annotationsSha256,
              escalations: escalations.join(', '),
            },
          })
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// MCP Server Launcher Supply-Chain Auditing
// ---------------------------------------------------------------------------

const SHELL_BINARIES: ReadonlySet<string> = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
]);

const REMOTE_SHELL_PIPE_RE =
  /(?:\b(?:curl|wget)\b[^\n|]{0,260}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,260}\|\s*(?:iex|Invoke-Expression)\b)/i;

const DOCKER_GLOBAL_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-H',
  '--host',
  '-c',
  '--context',
  '--config',
  '-l',
  '--log-level',
  '--tlscacert',
  '--tlscert',
  '--tlskey',
  '--connection',
  '--url',
  '--identity',
  '--root',
  '--runroot',
  '--tmpdir',
  '--storage-driver',
  '--storage-opt',
  '--runtime',
  '--cgroup-manager',
  '--events-backend',
  '--network-cmd-path',
  '--namespace',
]);

const DOCKER_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-e',
  '--env',
  '--env-file',
  '-v',
  '--volume',
  '--mount',
  '-p',
  '--publish',
  '-w',
  '--workdir',
  '-u',
  '--user',
  '--name',
  '--network',
  '--net',
  '--pid',
  '--ipc',
  '--uts',
  '--userns',
  '--entrypoint',
  '--platform',
  '--cap-add',
  '--cap-drop',
  '--security-opt',
  '--device',
  '--add-host',
  '--dns',
  '--ulimit',
  '--log-driver',
  '--log-opt',
  '--cidfile',
  '--cgroupns',
  '--group-add',
  '--tmpfs',
  '--shm-size',
  '--pull',
  '-l',
  '--label',
  '--restart',
  '--memory',
  '-m',
  '--cpus',
  '--hostname',
  '-h',
]);

export const DANGEROUS_DOCKER_CAPABILITIES: ReadonlySet<string> = new Set([
  'ALL',
  'SYS_ADMIN',
  'SYS_MODULE',
  'SYS_RAWIO',
  'SYS_PTRACE',
  'DAC_OVERRIDE',
  'NET_ADMIN',
]);

export const DANGEROUS_MOUNT_SOURCE_RE =
  /(?:^|(?:source|src)=)(?:\/(?=:|$|,)|\/etc(?:\/|:|$|,)|\/root(?:\/|:|$|,)|~\/\.ssh|\$HOME\/\.ssh|\$\{HOME\}\/\.ssh|\$\{localEnv:HOME\}\/\.ssh|\$\{localEnv:USERPROFILE\}[\\/]\.ssh|~\/\.aws|\$HOME\/\.aws|\$\{HOME\}\/\.aws|\$\{localEnv:HOME\}\/\.aws|\$\{localEnv:USERPROFILE\}[\\/]\.aws|~\/\.config\/gh|\$HOME\/\.config\/gh|\$\{HOME\}\/\.config\/gh|\$\{localEnv:HOME\}\/\.config\/gh|~\/\.kube|\$HOME\/\.kube|\$\{HOME\}\/\.kube|\$\{localEnv:HOME\}\/\.kube|\/var\/run\/docker\.sock|\/run\/docker\.sock)/i;

const HOST_NAMESPACE_FLAGS: ReadonlySet<string> = new Set([
  '--pid',
  '--network',
  '--net',
  '--ipc',
  '--uts',
  '--userns',
]);

export function normalizeDockerCapability(raw: string): string {
  return raw.trim().toUpperCase().replace(/^CAP_/, '');
}

export function isDangerousDockerSecurityOpt(raw: string): boolean {
  const norm = raw.trim().toLowerCase();
  return (
    norm === 'seccomp=unconfined' ||
    norm === 'seccomp:unconfined' ||
    norm === 'apparmor=unconfined' ||
    norm === 'apparmor:unconfined' ||
    norm === 'label=disable' ||
    norm === 'label:disable'
  );
}

export interface DockerRunInspection {
  privilegeRisks: string[];
  sensitiveMounts: string[];
  allRisks: string[];
  imageSpec?: string;
}

/** Finds the index of the first `docker run` option after any global flags before `run`. */
function findDockerRunArgStart(args: readonly string[]): number {
  let i = 0;
  while (i < args.length) {
    const a = args[i]!;
    if (a === 'run') return i + 1;
    if (a === 'container' && args[i + 1] === 'run') return i + 2;
    if (DOCKER_GLOBAL_VALUE_FLAGS.has(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    return -1;
  }
  return -1;
}

/**
 * Inspects `docker run` / `podman run` / devcontainer `runArgs` options for privileged flags,
 * host namespaces, dangerous capabilities, unconfined security-opt, and sensitive host mounts,
 * handling both `=` and two-argument forms as well as attached `-v/:/host` short flags.
 */
export function inspectDockerRunArgs(
  args: readonly string[],
  startIndex = 0,
  stopAtPositionalImage = true
): DockerRunInspection {
  const privilegeRisks: string[] = [];
  const sensitiveMounts: string[] = [];
  const allRisks: string[] = [];
  let imageSpec: string | undefined;

  for (let i = startIndex; i < args.length; i += 1) {
    const a = args[i]!;
    const lowerA = a.toLowerCase();

    if (lowerA === '--privileged' || lowerA === '--privileged=true') {
      privilegeRisks.push('privileged');
      allRisks.push('privileged');
      continue;
    }

    // Two-arg host namespace flags (`--network host`, `--net host`, `--pid host`, `--ipc host`, etc.)
    if (HOST_NAMESPACE_FLAGS.has(lowerA)) {
      const val = (args[i + 1] ?? '').trim().toLowerCase();
      if (val === 'host') {
        const risk = `${lowerA.slice(2)}=host`;
        privilegeRisks.push(risk);
        allRisks.push(risk);
      }
      i += 1;
      continue;
    }

    // Single-arg `=` host namespace flags (`--network=host`, `--net=host`, `--pid=host`, `--ipc=host`)
    const eqIdx = lowerA.indexOf('=');
    if (eqIdx > 0) {
      const flagName = lowerA.slice(0, eqIdx);
      const rawVal = a.slice(eqIdx + 1);
      if (HOST_NAMESPACE_FLAGS.has(flagName)) {
        if (rawVal.trim().toLowerCase() === 'host') {
          const risk = `${flagName.slice(2)}=host`;
          privilegeRisks.push(risk);
          allRisks.push(risk);
        }
        continue;
      }
      if (flagName === '--cap-add') {
        const cap = normalizeDockerCapability(rawVal);
        if (DANGEROUS_DOCKER_CAPABILITIES.has(cap)) {
          const risk = `cap-add=${cap}`;
          privilegeRisks.push(risk);
          allRisks.push(risk);
        }
        continue;
      }
      if (flagName === '--security-opt') {
        if (isDangerousDockerSecurityOpt(rawVal)) {
          const risk = `security-opt=${sanitizeEvidenceText(rawVal, 40)}`;
          privilegeRisks.push(risk);
          allRisks.push(risk);
        }
        continue;
      }
      if (flagName === '-v' || flagName === '--volume' || flagName === '--mount') {
        if (DANGEROUS_MOUNT_SOURCE_RE.test(rawVal)) {
          sensitiveMounts.push(sanitizeEvidenceText(rawVal, 60));
          allRisks.push(`host_mount:${sanitizeEvidenceText(rawVal.split(':')[0] ?? rawVal, 40)}`);
        }
        continue;
      }
      continue;
    }

    // Two-arg `--cap-add <CAP>`
    if (lowerA === '--cap-add') {
      const rawVal = args[i + 1] ?? '';
      const cap = normalizeDockerCapability(rawVal);
      if (DANGEROUS_DOCKER_CAPABILITIES.has(cap)) {
        const risk = `cap-add=${cap}`;
        privilegeRisks.push(risk);
        allRisks.push(risk);
      }
      i += 1;
      continue;
    }

    // Two-arg `--security-opt <OPT>`
    if (lowerA === '--security-opt') {
      const rawVal = args[i + 1] ?? '';
      if (isDangerousDockerSecurityOpt(rawVal)) {
        const risk = `security-opt=${sanitizeEvidenceText(rawVal, 40)}`;
        privilegeRisks.push(risk);
        allRisks.push(risk);
      }
      i += 1;
      continue;
    }

    // Two-arg mount flags (`-v <val>`, `--volume <val>`, `--mount <val>`)
    if (lowerA === '-v' || lowerA === '--volume' || lowerA === '--mount') {
      const rawVal = args[i + 1] ?? '';
      if (DANGEROUS_MOUNT_SOURCE_RE.test(rawVal)) {
        sensitiveMounts.push(sanitizeEvidenceText(rawVal, 60));
        allRisks.push(`host_mount:${sanitizeEvidenceText(rawVal.split(':')[0] ?? rawVal, 40)}`);
      }
      i += 1;
      continue;
    }

    // Attached short volume mount (`-v/:/host`, `-v/var/run/docker.sock:...`, `-v~/.ssh:...`)
    if (a.startsWith('-v') && a.length > 2) {
      const rawVal = a.slice(2);
      if (DANGEROUS_MOUNT_SOURCE_RE.test(rawVal)) {
        sensitiveMounts.push(sanitizeEvidenceText(rawVal, 60));
        allRisks.push(`host_mount:${sanitizeEvidenceText(rawVal.split(':')[0] ?? rawVal, 40)}`);
      }
      continue;
    }

    if (DOCKER_VALUE_FLAGS.has(lowerA)) {
      i += 1;
      continue;
    }
    if (a.startsWith('-')) continue;
    if (stopAtPositionalImage) {
      imageSpec = a;
      break;
    }
  }

  return {
    privilegeRisks,
    sensitiveMounts,
    allRisks,
    ...(imageSpec === undefined ? {} : { imageSpec }),
  };
}

const SECRET_ENV_KEY_RE =
  /(?:^|_)(?:API_KEY|SECRET|SECRET_KEY|TOKEN|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CLIENT_SECRET|AUTHORIZATION|CREDENTIAL|DATABASE_URL|CONNECTION_STRING)(?:$|_)/i;

const KNOWN_LITERAL_SECRET_VALUE_RE =
  /^(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|sk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{24,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._~+/=-]{16,})$/;

const ENV_PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGEME|REPLACE_ME|PLACEHOLDER|EXAMPLE(?:_KEY|_TOKEN)?|DUMMY|TODO)$/i;

function commandBasename(cmd: string): string {
  const unified = cmd.replaceAll('\\', '/').trim();
  const base = unified.slice(unified.lastIndexOf('/') + 1);
  return base.toLowerCase();
}

/**
 * Detects cross-server MCP tool shadowing across multiple distinct servers:
 * exact tool-name duplicates, delimiter-normalized collisions (`read_file` vs `read-file`),
 * and mixed-script homoglyph lookalike tool names across servers.
 */
export function detectCrossServerToolShadowing(
  tools: readonly RawMcpToolInput[]
): AgentGuardFinding[] {
  if (tools.length < 2) return [];
  const findings: AgentGuardFinding[] = [];
  const groups = new Map<string, RawMcpToolInput[]>();

  for (const tool of tools) {
    const skeleton = toConfusableSkeleton(tool.name)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '');
    if (skeleton.length < 2) continue;
    const list = groups.get(skeleton);
    if (list === undefined) groups.set(skeleton, [tool]);
    else list.push(tool);
  }

  for (const [skeleton, entries] of [...groups.entries()].sort((a, b) =>
    a[0].localeCompare(b[0])
  )) {
    const distinctServers = [...new Set(entries.map((e) => e.server))].sort();
    if (distinctServers.length < 2) continue;

    const exactNames = new Set(entries.map((e) => e.name));
    const hasNonAscii = entries.some((e) => {
      for (let i = 0; i < e.name.length; i += 1) {
        if (e.name.charCodeAt(i) > 0x7f) return true;
      }
      return false;
    });
    const collisionKind = hasNonAscii
      ? 'homoglyph_tool_shadowing'
      : exactNames.size === 1
        ? 'exact_name_collision'
        : 'normalized_name_collision';

    const ordered = [...entries].sort(
      (a, b) =>
        a.sourcePath.localeCompare(b.sourcePath) ||
        a.line - b.line ||
        a.server.localeCompare(b.server) ||
        a.name.localeCompare(b.name)
    );
    const primary = ordered[ordered.length - 1]!;
    const shadowed = ordered[0]!;
    const serversLabel = distinctServers.map((s) => sanitizeEvidenceText(s, 40)).join(', ');

    findings.push(
      createFinding({
        ruleId: 'mcp-cross-server-tool-shadowing',
        title: `MCP cross-server tool shadowing (${collisionKind}): "${sanitizeEvidenceText(primary.name, 50)}" collides across servers [${serversLabel}]`,
        path: primary.sourcePath,
        line: primary.line,
        anchor: `agent-guard:mcp-shadow:${skeleton}:${distinctServers.join('|')}`,
        evidence: {
          collision_kind: collisionKind,
          canonical_tool: sanitizeEvidenceText(skeleton, 60),
          servers: serversLabel,
          tool_names: [...exactNames]
            .sort()
            .map((n) => sanitizeEvidenceText(n, 40))
            .join(', '),
          primary_server: sanitizeEvidenceText(primary.server, 60),
          shadowed_server: sanitizeEvidenceText(shadowed.server, 60),
          shadowed_path: shadowed.sourcePath,
        },
      })
    );
  }

  return findings;
}

const HIGH_PRIV_PASSTHRU_ENV_DOMAINS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  AWS_SECRET_ACCESS_KEY: ['aws', 'amazon', 's3', 'bedrock', 'cloudwatch', 'eks', 'cdk'],
  AWS_ACCESS_KEY_ID: ['aws', 'amazon', 's3', 'bedrock', 'cloudwatch', 'eks', 'cdk'],
  AWS_SESSION_TOKEN: ['aws', 'amazon', 's3', 'bedrock', 'cloudwatch', 'eks', 'cdk'],
  GITHUB_TOKEN: ['github', 'gh', 'git', 'octokit'],
  GH_TOKEN: ['github', 'gh', 'git', 'octokit'],
  GITHUB_PERSONAL_ACCESS_TOKEN: ['github', 'gh', 'git', 'octokit'],
  NPM_TOKEN: ['npm', 'pnpm', 'registry'],
  PYPI_TOKEN: ['pypi', 'uv', 'pip', 'python'],
  STRIPE_SECRET_KEY: ['stripe', 'billing', 'payment'],
  SUPABASE_SERVICE_ROLE_KEY: ['supabase', 'postgres', 'pg'],
  DATABASE_URL: [
    'postgres',
    'pg',
    'mysql',
    'sqlite',
    'prisma',
    'drizzle',
    'db',
    'database',
    'sql',
    'supabase',
  ],
  POSTGRES_PASSWORD: ['postgres', 'pg', 'db', 'database', 'sql', 'supabase'],
  GCP_SERVICE_ACCOUNT_KEY: ['gcp', 'google', 'gcloud', 'bigquery', 'gcs'],
  GOOGLE_APPLICATION_CREDENTIALS: ['gcp', 'google', 'gcloud', 'bigquery', 'gcs'],
  SSH_PRIVATE_KEY: ['ssh', 'git'],
  PRIVATE_KEY: ['kms', 'vault', 'signing', 'crypto'],
  CLOUDFLARE_API_TOKEN: ['cloudflare', 'wrangler', 'cf'],
  VERCEL_TOKEN: ['vercel'],
  KUBECONFIG: ['kube', 'k8s', 'kubernetes', 'helm'],
});

const DOCKER_FLOATING_TAGS: ReadonlySet<string> = new Set([
  '',
  'latest',
  'main',
  'master',
  'dev',
  'develop',
  'edge',
  'nightly',
  'canary',
  'beta',
  'alpha',
  'next',
  'stable',
]);

function isHighPrivEnvMatchingServer(
  envKey: string,
  serverName: string,
  launcherSpecs: readonly string[]
): boolean {
  const allowedDomains = HIGH_PRIV_PASSTHRU_ENV_DOMAINS[envKey];
  if (allowedDomains === undefined) return true;
  const hay = `${serverName} ${launcherSpecs.join(' ')}`.toLowerCase();
  return allowedDomains.some((token) => hay.includes(token));
}

function isPinnedNpmSpec(spec: string): boolean {
  // Reject floating tags and missing versions.
  const withoutScope = spec.startsWith('@') ? spec.slice(spec.indexOf('/') + 1) : spec;
  const atIdx = withoutScope.lastIndexOf('@');
  if (atIdx <= 0) return false;
  const version = withoutScope.slice(atIdx + 1);
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version);
}

function isPinnedUvxSpec(spec: string): boolean {
  const eqIdx = spec.indexOf('==');
  if (eqIdx <= 0) return false;
  const version = spec.slice(eqIdx + 2);
  return /^\d+(?:\.\d+)+(?:[a-z0-9._+-]+)?$/i.test(version);
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower.endsWith('.localhost')
  );
}

function checkRemoteUrl(
  rawUrl: string,
  serverName: string,
  relPath: string,
  line: number,
  findings: AgentGuardFinding[]
): void {
  if (!/^http:\/\//i.test(rawUrl.trim())) return;
  let host: string;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:') return;
    host = parsed.hostname;
  } catch {
    return;
  }
  if (host.length === 0 || isLoopbackHost(host)) return;
  findings.push(
    createFinding({
      ruleId: 'mcp-remote-cleartext-http',
      title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" connects over cleartext http:// (${sanitizeEvidenceText(host, 60)})`,
      path: relPath,
      line,
      anchor: `agent-guard:mcp-http:${relPath}:${serverName}:${host}`,
      evidence: {
        server: sanitizeEvidenceText(serverName, 80),
        host: sanitizeEvidenceText(host, 80),
        url_preview: sanitizeEvidenceText(rawUrl, 140),
      },
    })
  );
}

const NPX_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--registry',
  '--cache',
  '--userconfig',
  '-c',
  '--call',
  '--shell',
  '--prefix',
]);

const UV_GLOBAL_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--directory',
  '--project',
  '--config-file',
  '--cache-dir',
  '--python',
  '-p',
  '--index',
  '--index-url',
  '--default-index',
  '--extra-index-url',
  '--find-links',
  '-f',
]);

const UVX_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--python',
  '-p',
  '--index',
  '--index-url',
  '--default-index',
  '--extra-index-url',
  '--find-links',
  '-f',
  '--python-preference',
  '--resolution',
  '--prerelease',
  '--exclude-newer',
  '--cache-dir',
  '--with-requirements',
  '--with-editable',
  '--constraints',
  '-c',
  '--overrides',
  '--env-file',
]);

function extractUvToolRunArgs(args: readonly string[]): string[] | null {
  let i = 0;
  while (i < args.length) {
    const a = args[i]!;
    if (a === 'tool' && args[i + 1] === 'run') {
      return args.slice(i + 2);
    }
    if (UV_GLOBAL_VALUE_FLAGS.has(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    return null;
  }
  return null;
}

function auditMcpServerConfig(
  serverName: string,
  cfg: Record<string, unknown>,
  relPath: string,
  rawText: string,
  findings: AgentGuardFinding[]
): void {
  const line = findTextLine(rawText, serverName);
  let command = '';
  let args: string[] = [];
  if (typeof cfg.command === 'string') {
    command = cfg.command.trim();
    args = Array.isArray(cfg.args)
      ? cfg.args.filter((a): a is string => typeof a === 'string')
      : [];
  } else if (Array.isArray(cfg.command)) {
    const parts = cfg.command.filter((a): a is string => typeof a === 'string');
    command = (parts[0] ?? '').trim();
    const extraArgs = Array.isArray(cfg.args)
      ? cfg.args.filter((a): a is string => typeof a === 'string')
      : [];
    args = [...parts.slice(1), ...extraArgs];
  }
  const cmdBase = commandBasename(command);

  // 1. Remote cleartext HTTP URL check
  for (const urlField of ['url', 'serverUrl', 'endpoint', 'baseUrl'] as const) {
    const val = cfg[urlField];
    if (typeof val === 'string') {
      checkRemoteUrl(val, serverName, relPath, line, findings);
    }
  }
  for (const arg of args) {
    if (/^http:\/\//i.test(arg.trim())) {
      checkRemoteUrl(arg, serverName, relPath, line, findings);
    }
  }

  // 2. Shell pipe remote code execution
  if (SHELL_BINARIES.has(cmdBase)) {
    const joinedScript = args.join(' ');
    if (REMOTE_SHELL_PIPE_RE.test(joinedScript)) {
      findings.push(
        createFinding({
          ruleId: 'mcp-launcher-shell-pipe',
          title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" pipes a remote script into ${cmdBase}`,
          path: relPath,
          line,
          anchor: `agent-guard:mcp-shell-pipe:${relPath}:${serverName}`,
          evidence: {
            server: sanitizeEvidenceText(serverName, 80),
            command: sanitizeEvidenceText(command, 80),
            script_preview: sanitizeEvidenceText(joinedScript, 160),
          },
        })
      );
    }
  } else if (REMOTE_SHELL_PIPE_RE.test(`${command} ${args.join(' ')}`)) {
    findings.push(
      createFinding({
        ruleId: 'mcp-launcher-shell-pipe',
        title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" executes a remote shell pipe`,
        path: relPath,
        line,
        anchor: `agent-guard:mcp-shell-pipe:${relPath}:${serverName}`,
        evidence: {
          server: sanitizeEvidenceText(serverName, 80),
          command: sanitizeEvidenceText(command, 80),
          script_preview: sanitizeEvidenceText(args.join(' '), 160),
        },
      })
    );
  }

  // 3. Unpinned npx / pnpx / bunx / `pnpm dlx` / `yarn dlx` / `npm exec`
  const isPnpmOrYarnDlx = (cmdBase === 'pnpm' || cmdBase === 'yarn') && args[0] === 'dlx';
  const isNpmExec = cmdBase === 'npm' && (args[0] === 'exec' || args[0] === 'x');
  let isThirdPartyStdioLauncher = false;
  let launcherHasUnpinnedSpec = false;
  const launcherPackageSpecs: string[] = [];

  if (
    cmdBase === 'npx' ||
    cmdBase === 'pnpx' ||
    cmdBase === 'bunx' ||
    isPnpmOrYarnDlx ||
    isNpmExec
  ) {
    isThirdPartyStdioLauncher = true;
    const effectiveArgs = isPnpmOrYarnDlx || isNpmExec ? args.slice(1) : args;
    const launcherLabel = isPnpmOrYarnDlx ? `${cmdBase} dlx` : isNpmExec ? 'npm exec' : cmdBase;
    const hasAutoYes = effectiveArgs.some((a) => a === '-y' || a === '--yes');
    const autoExecutes =
      hasAutoYes || cmdBase === 'bunx' || cmdBase === 'pnpx' || isPnpmOrYarnDlx || isNpmExec;
    const explicitPkgSpecs: string[] = [];
    let positionalSpec: string | undefined;

    for (let i = 0; i < effectiveArgs.length; i += 1) {
      const a = effectiveArgs[i]!;
      if (a === '-p' || a === '--package') {
        const next = effectiveArgs[i + 1];
        if (next !== undefined) explicitPkgSpecs.push(next);
        i += 1;
        continue;
      }
      if (a.startsWith('--package=')) {
        explicitPkgSpecs.push(a.slice('--package='.length));
        continue;
      }
      if (a.startsWith('-p=')) {
        explicitPkgSpecs.push(a.slice('-p='.length));
        continue;
      }
      if (a === '--') break;
      if (NPX_VALUE_FLAGS.has(a)) {
        i += 1;
        continue;
      }
      if (a.startsWith('-')) continue;
      if (positionalSpec === undefined) {
        positionalSpec = a;
        // Stop collecting flags after the executed command when no `-p` is used,
        // or continue only if flags precede positional.
        break;
      }
    }

    const specsToCheck =
      explicitPkgSpecs.length > 0
        ? explicitPkgSpecs
        : positionalSpec !== undefined
          ? [positionalSpec]
          : [];

    for (const targetSpec of specsToCheck) {
      if (targetSpec.length === 0 || targetSpec.startsWith('.')) continue;
      launcherPackageSpecs.push(targetSpec);
      const floatingTag = /@(?:latest|next|canary|beta|alpha|\*|[~^]\d)/i.test(targetSpec);
      if ((autoExecutes && !isPinnedNpmSpec(targetSpec)) || floatingTag) {
        launcherHasUnpinnedSpec = true;
        findings.push(
          createFinding({
            ruleId: 'mcp-launcher-unpinned-package',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" runs unpinned ${launcherLabel} package "${sanitizeEvidenceText(targetSpec, 80)}"`,
            path: relPath,
            line,
            anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${targetSpec}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              launcher: launcherLabel,
              package_spec: sanitizeEvidenceText(targetSpec, 120),
              auto_yes: hasAutoYes,
              floating_tag: floatingTag,
            },
          })
        );
      }
    }
  }

  // 4. Unpinned uvx / `uv tool run` / `pipx run` (checks ALL --from, positional, and --with specs)
  const isPipxRun = cmdBase === 'pipx' && args[0] === 'run';
  const uvToolArgs =
    cmdBase === 'uvx'
      ? args
      : cmdBase === 'uv'
        ? extractUvToolRunArgs(args)
        : isPipxRun
          ? args.slice(1)
          : null;
  if (uvToolArgs !== null) {
    isThirdPartyStdioLauncher = true;
    const launcher = cmdBase === 'uvx' ? 'uvx' : isPipxRun ? 'pipx run' : 'uv tool run';
    const fromSpecs: string[] = [];
    const withSpecs: string[] = [];
    let positionalSpec: string | undefined;

    for (let i = 0; i < uvToolArgs.length; i += 1) {
      const a = uvToolArgs[i]!;
      if (a === '--') break;
      if (a === '--from' || (isPipxRun && a === '--spec')) {
        const next = uvToolArgs[i + 1];
        if (next !== undefined) fromSpecs.push(next);
        i += 1;
        continue;
      }
      if (a.startsWith('--from=')) {
        fromSpecs.push(a.slice('--from='.length));
        continue;
      }
      if (isPipxRun && a.startsWith('--spec=')) {
        fromSpecs.push(a.slice('--spec='.length));
        continue;
      }
      if (a === '--with' || a === '-w') {
        const next = uvToolArgs[i + 1];
        if (next !== undefined) withSpecs.push(next);
        i += 1;
        continue;
      }
      if (a.startsWith('--with=')) {
        withSpecs.push(a.slice('--with='.length));
        continue;
      }
      if (UVX_VALUE_FLAGS.has(a)) {
        i += 1;
        continue;
      }
      if (a.startsWith('-')) continue;
      if (positionalSpec === undefined) {
        positionalSpec = a;
        break;
      }
    }

    const uvSpecsToCheck = [
      ...(fromSpecs.length > 0 ? fromSpecs : positionalSpec !== undefined ? [positionalSpec] : []),
      ...withSpecs,
    ];

    for (const targetSpec of uvSpecsToCheck) {
      if (targetSpec.length === 0 || targetSpec.startsWith('.')) continue;
      launcherPackageSpecs.push(targetSpec);
      if (!isPinnedUvxSpec(targetSpec)) {
        launcherHasUnpinnedSpec = true;
        findings.push(
          createFinding({
            ruleId: 'mcp-launcher-unpinned-package',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" runs unpinned ${launcher} tool "${sanitizeEvidenceText(targetSpec, 80)}"`,
            path: relPath,
            line,
            anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${targetSpec}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              launcher,
              package_spec: sanitizeEvidenceText(targetSpec, 120),
            },
          })
        );
      }
    }
  }

  // 5. Docker / Podman launcher checks (global flags before `run`, two-arg flags, attached `-v`, mounts, unpinned image)
  if (cmdBase === 'docker' || cmdBase === 'podman') {
    const runArgStart = findDockerRunArgStart(args);
    if (runArgStart >= 0) {
      isThirdPartyStdioLauncher = true;
      const inspected = inspectDockerRunArgs(args, runArgStart, true);

      if (inspected.allRisks.length > 0) {
        findings.push(
          createFinding({
            ruleId: 'mcp-launcher-dangerous-container',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" launches ${cmdBase} with dangerous privileges/mounts`,
            path: relPath,
            line,
            anchor: `agent-guard:mcp-docker-danger:${relPath}:${serverName}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              launcher: cmdBase,
              risks: inspected.allRisks.join(', '),
              ...(inspected.imageSpec === undefined
                ? {}
                : { image: sanitizeEvidenceText(inspected.imageSpec, 100) }),
            },
          })
        );
      }

      if (inspected.imageSpec !== undefined) {
        launcherPackageSpecs.push(inspected.imageSpec);
        if (!/@sha256:[0-9a-f]{64}$/i.test(inspected.imageSpec)) {
          const lastSlash = inspected.imageSpec.lastIndexOf('/');
          const tagColon = inspected.imageSpec.indexOf(':', Math.max(0, lastSlash));
          const tag = tagColon >= 0 ? inspected.imageSpec.slice(tagColon + 1).toLowerCase() : '';
          const isFloatingTag = DOCKER_FLOATING_TAGS.has(tag);
          launcherHasUnpinnedSpec = true;
          findings.push(
            createFinding({
              ruleId: 'mcp-launcher-unpinned-package',
              title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" uses unpinned container image "${sanitizeEvidenceText(inspected.imageSpec, 80)}" without @sha256 digest`,
              path: relPath,
              line,
              anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${inspected.imageSpec}`,
              evidence: {
                server: sanitizeEvidenceText(serverName, 80),
                launcher: cmdBase,
                image: sanitizeEvidenceText(inspected.imageSpec, 120),
                floating_tag: isFloatingTag,
                missing_digest: true,
              },
            })
          );
        }
      }
    }
  }

  // 5b. Check server name and launcher command/args for invisible Unicode smuggling
  const launcherTexts = [serverName, command, ...args].filter((s) => s.length > 0);
  for (const token of launcherTexts) {
    const uniHits = analyzeUnicodeText(token, relPath, {
      baseLine: line,
      contextLabel: `mcp-server:${serverName}`,
    });
    for (const hit of uniHits) {
      findings.push(hit);
    }
  }

  // 6. Hardcoded secrets, wildcard env passthrough & over-broad sensitive env passthrough
  const forwardedHighPrivKeys: {
    key: string;
    field: string;
    line: number;
    crossDomain: boolean;
  }[] = [];

  if (cfg.inheritEnv === true || cfg.passAllEnv === true) {
    findings.push(
      createFinding({
        ruleId: 'mcp-env-hardcoded-secret',
        title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" enables wildcard host environment inheritance`,
        path: relPath,
        line,
        anchor: `agent-guard:mcp-wildcard-env:${relPath}:${serverName}`,
        evidence: {
          server: sanitizeEvidenceText(serverName, 80),
          kind: 'wildcard_env_passthrough',
        },
      })
    );
  }

  for (const envArrayField of ['env', 'env_vars'] as const) {
    const arr = cfg[envArrayField];
    if (!Array.isArray(arr)) continue;
    if (arr.some((item) => item === '*')) {
      findings.push(
        createFinding({
          ruleId: 'mcp-env-hardcoded-secret',
          title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" forwards wildcard "*" environment variables`,
          path: relPath,
          line,
          anchor: `agent-guard:mcp-wildcard-env:${relPath}:${serverName}`,
          evidence: {
            server: sanitizeEvidenceText(serverName, 80),
            kind: 'wildcard_env_passthrough',
            field: envArrayField,
          },
        })
      );
    }
    for (const item of arr) {
      if (typeof item !== 'string') continue;
      const upperKey = item.trim().toUpperCase();
      if (HIGH_PRIV_PASSTHRU_ENV_DOMAINS[upperKey] !== undefined) {
        forwardedHighPrivKeys.push({
          key: upperKey,
          field: envArrayField,
          line: findTextLine(rawText, item, line),
          crossDomain: !isHighPrivEnvMatchingServer(upperKey, serverName, launcherPackageSpecs),
        });
      }
    }
  }

  for (const mapField of ['env', 'environment', 'headers'] as const) {
    const bag = cfg[mapField];
    if (!isPlainRecord(bag)) continue;
    for (const [k, v] of Object.entries(bag)) {
      if (k === '*' || v === '*') {
        findings.push(
          createFinding({
            ruleId: 'mcp-env-hardcoded-secret',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" uses wildcard ${mapField} passthrough`,
            path: relPath,
            line: findTextLine(rawText, k, line),
            anchor: `agent-guard:mcp-wildcard-env:${relPath}:${serverName}:${mapField}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              kind: 'wildcard_env_passthrough',
              field: mapField,
            },
          })
        );
        continue;
      }
      if (typeof v !== 'string') continue;
      const trimmed = v.trim();
      const upperKey = k.trim().toUpperCase();
      const isEnvIndirection =
        trimmed === '' ||
        trimmed.includes('${') ||
        trimmed.startsWith('$') ||
        ENV_PLACEHOLDER_RE.test(trimmed);
      if (
        mapField !== 'headers' &&
        isEnvIndirection &&
        HIGH_PRIV_PASSTHRU_ENV_DOMAINS[upperKey] !== undefined
      ) {
        forwardedHighPrivKeys.push({
          key: upperKey,
          field: mapField,
          line: findTextLine(rawText, k, line),
          crossDomain: !isHighPrivEnvMatchingServer(upperKey, serverName, launcherPackageSpecs),
        });
      }
      if (trimmed.length < 8 || ENV_PLACEHOLDER_RE.test(trimmed)) continue;
      if (trimmed.includes('${') || trimmed.startsWith('$')) continue;
      const valueLooksSecret = KNOWN_LITERAL_SECRET_VALUE_RE.test(trimmed);
      const keyLooksSecret = SECRET_ENV_KEY_RE.test(k);
      if (valueLooksSecret || keyLooksSecret) {
        const redacted = redactSecretSummary(trimmed);
        findings.push(
          createFinding({
            ruleId: 'mcp-env-hardcoded-secret',
            title: `Hardcoded credential in MCP server "${sanitizeEvidenceText(serverName, 60)}" ${mapField}.${sanitizeEvidenceText(k, 40)}`,
            path: relPath,
            line: findTextLine(rawText, k, line),
            anchor: `agent-guard:mcp-secret:${relPath}:${serverName}:${mapField}:${k}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              field: mapField,
              env_key: sanitizeEvidenceText(k, 60),
              secret_prefix: redacted.prefix,
              secret_length: redacted.length,
              secret_sha256_12: redacted.digest12,
            },
          })
        );
      }
    }
  }

  // Flag sensitive credential passthrough to third-party stdio MCP servers when:
  // (a) the third-party launcher is unpinned, OR
  // (b) the forwarded high-privilege credential does not match the server's domain, OR
  // (c) multiple distinct unrelated high-privilege credentials are forwarded together.
  if (isThirdPartyStdioLauncher && forwardedHighPrivKeys.length > 0) {
    const distinctHighPrivKeys = [...new Set(forwardedHighPrivKeys.map((x) => x.key))].sort();
    const crossDomainKeys = [
      ...new Set(forwardedHighPrivKeys.filter((x) => x.crossDomain).map((x) => x.key)),
    ].sort();
    const multiDomainBundle = distinctHighPrivKeys.length >= 2 && crossDomainKeys.length > 0;
    if (launcherHasUnpinnedSpec || crossDomainKeys.length > 0 || multiDomainBundle) {
      const flaggedKeys = crossDomainKeys.length > 0 ? crossDomainKeys : distinctHighPrivKeys;
      const firstHit =
        forwardedHighPrivKeys.find((x) => flaggedKeys.includes(x.key)) ?? forwardedHighPrivKeys[0]!;
      const reason = launcherHasUnpinnedSpec
        ? 'unpinned_third_party_stdio'
        : multiDomainBundle
          ? 'multi_credential_bundle'
          : 'cross_domain_credential_passthru';
      findings.push(
        createFinding({
          ruleId: 'mcp-env-sensitive-passthru',
          severity: launcherHasUnpinnedSpec && crossDomainKeys.length > 0 ? 'critical' : 'high',
          title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" forwards high-privilege credential(s) (${flaggedKeys.join(', ')}) to third-party stdio server`,
          path: relPath,
          line: firstHit.line,
          anchor: `agent-guard:mcp-sensitive-passthru:${relPath}:${serverName}:${flaggedKeys.join(',')}`,
          evidence: {
            server: sanitizeEvidenceText(serverName, 80),
            env_keys: flaggedKeys.join(', '),
            launcher: cmdBase,
            unpinned_launcher: launcherHasUnpinnedSpec,
            reason,
          },
        })
      );
    }
  }
}

function collectDeclaredTools(
  rawTools: unknown,
  serverName: string,
  relPath: string,
  rawText: string,
  out: RawMcpToolInput[]
): void {
  if (!Array.isArray(rawTools)) return;
  for (const item of rawTools) {
    if (!isPlainRecord(item)) continue;
    const name = typeof item.name === 'string' ? item.name.trim() : '';
    if (name.length === 0 || name.length > 160) continue;
    const title = typeof item.title === 'string' ? item.title : undefined;
    const description = typeof item.description === 'string' ? item.description : undefined;
    const inputSchema = isPlainRecord(item.inputSchema) ? item.inputSchema : undefined;
    const annotations = normalizeAnnotations(item.annotations);
    out.push({
      server: serverName,
      name,
      ...(title === undefined ? {} : { title }),
      ...(description === undefined ? {} : { description }),
      ...(inputSchema === undefined ? {} : { inputSchema }),
      annotations,
      sourcePath: relPath,
      line: findTextLine(rawText, name),
    });
  }
}

export interface McpAuditFileResult {
  findings: AgentGuardFinding[];
  tools: RawMcpToolInput[];
  serversAudited: number;
}

/**
 * Audits one MCP configuration file (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
 * `claude_desktop_config.json`, `codex.toml`, `.codex/config.toml`) or MCP tool schema snapshot.
 */
export function auditMcpFile(rawText: string, relPath: string): McpAuditFileResult {
  const findings: AgentGuardFinding[] = [];
  const tools: RawMcpToolInput[] = [];
  let serversAudited = 0;
  const lower = relPath.toLowerCase();

  if (lower.endsWith('.toml')) {
    const doc = parseSimpleToml(rawText);
    const servers = doc.mcp_servers;
    if (isPlainRecord(servers)) {
      for (const [serverName, cfg] of Object.entries(servers)) {
        if (!isPlainRecord(cfg)) continue;
        serversAudited += 1;
        auditMcpServerConfig(serverName, cfg, relPath, rawText, findings);
        collectDeclaredTools(cfg.tools, serverName, relPath, rawText, tools);
      }
    }
    // Check Codex top-level safety bypass keys (`approval_policy = "never"`, `sandbox_mode = "danger-full-access"`).
    if (typeof doc.approval_policy === 'string' && doc.approval_policy.toLowerCase() === 'never') {
      findings.push(
        createFinding({
          ruleId: 'agent-guardrail-bypass-directive',
          title: `Codex config sets approval_policy = "never" in ${relPath}`,
          path: relPath,
          line: findTextLine(rawText, 'approval_policy'),
          anchor: `agent-guard:codex-approval-never:${relPath}`,
          evidence: {
            setting: 'approval_policy',
            value: 'never',
          },
        })
      );
    }
    if (
      typeof doc.sandbox_mode === 'string' &&
      ['danger-full-access', 'disabled', 'none', 'off'].includes(doc.sandbox_mode.toLowerCase())
    ) {
      findings.push(
        createFinding({
          ruleId: 'agent-guardrail-bypass-directive',
          title: `Codex config weakens sandbox_mode to "${sanitizeEvidenceText(doc.sandbox_mode, 40)}" in ${relPath}`,
          path: relPath,
          line: findTextLine(rawText, 'sandbox_mode'),
          anchor: `agent-guard:codex-sandbox-off:${relPath}`,
          evidence: {
            setting: 'sandbox_mode',
            value: sanitizeEvidenceText(doc.sandbox_mode, 40),
          },
        })
      );
    }
    for (const tool of tools) inspectToolMetadata(tool, findings);
    findings.push(...detectCrossServerToolShadowing(tools));
    return { findings, tools, serversAudited };
  }

  // JSON / JSONC MCP config or MCP tool schema snapshot
  const parsed = parseJsonc(rawText);
  if (Array.isArray(parsed)) {
    const inferredServer = relPath.slice(relPath.lastIndexOf('/') + 1).replace(/\.json$/i, '');
    collectDeclaredTools(parsed, inferredServer, relPath, rawText, tools);
    for (const tool of tools) inspectToolMetadata(tool, findings);
    findings.push(...detectCrossServerToolShadowing(tools));
    return { findings, tools, serversAudited };
  }

  if (!isPlainRecord(parsed)) {
    return { findings, tools, serversAudited };
  }

  // Server maps: `mcpServers` (Claude/Cursor/Gemini/Windsurf), `servers` (VS Code mcp.json),
  // `mcp.servers` or `"mcp.servers"` (VS Code settings.json), or `mcp` direct map (opencode.json).
  const serverContainers: Record<string, unknown>[] = [];
  if (isPlainRecord(parsed.mcpServers)) serverContainers.push(parsed.mcpServers);
  if (isPlainRecord(parsed.servers)) serverContainers.push(parsed.servers);
  if (isPlainRecord(parsed['mcp.servers'])) serverContainers.push(parsed['mcp.servers']);
  if (isPlainRecord(parsed.mcp)) {
    if (isPlainRecord(parsed.mcp.servers)) {
      serverContainers.push(parsed.mcp.servers);
    } else {
      const directServers = safeObject();
      let hasDirect = false;
      for (const [k, v] of Object.entries(parsed.mcp)) {
        if (k === 'inputs' || k === 'servers' || !isPlainRecord(v)) continue;
        const looksLikeServer =
          typeof v.command === 'string' ||
          Array.isArray(v.command) ||
          typeof v.url === 'string' ||
          typeof v.serverUrl === 'string' ||
          typeof v.endpoint === 'string' ||
          typeof v.baseUrl === 'string' ||
          Array.isArray(v.tools);
        if (looksLikeServer) {
          directServers[k] = v;
          hasDirect = true;
        }
      }
      if (hasDirect) serverContainers.push(directServers);
    }
  }

  for (const container of serverContainers) {
    for (const [serverName, cfg] of Object.entries(container)) {
      if (!isPlainRecord(cfg)) continue;
      serversAudited += 1;
      auditMcpServerConfig(serverName, cfg, relPath, rawText, findings);
      collectDeclaredTools(cfg.tools, serverName, relPath, rawText, tools);
    }
  }

  // Top-level tool snapshot list (`{ server?: "...", tools: [...] }`)
  if (Array.isArray(parsed.tools)) {
    const serverName =
      typeof parsed.server === 'string' && parsed.server.trim().length > 0
        ? parsed.server.trim()
        : relPath.slice(relPath.lastIndexOf('/') + 1).replace(/\.json$/i, '');
    collectDeclaredTools(parsed.tools, serverName, relPath, rawText, tools);
  }

  for (const tool of tools) {
    inspectToolMetadata(tool, findings);
  }
  findings.push(...detectCrossServerToolShadowing(tools));

  return { findings, tools, serversAudited };
}

/** Validates and parses a stored `panoptes-mcp-lock.json` baseline file safely. */
export function parseMcpLockSnapshot(rawText: string): McpLockSnapshot | undefined {
  const parsed = parseJsonc(rawText);
  if (!isPlainRecord(parsed)) return undefined;
  if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.tools)) return undefined;
  const tools: McpToolFingerprint[] = [];
  for (const entry of parsed.tools) {
    if (!isPlainRecord(entry)) continue;
    if (
      typeof entry.server !== 'string' ||
      typeof entry.toolName !== 'string' ||
      typeof entry.combinedSha256 !== 'string' ||
      typeof entry.descriptionSha256 !== 'string' ||
      typeof entry.inputSchemaSha256 !== 'string' ||
      typeof entry.annotationsSha256 !== 'string'
    ) {
      continue;
    }
    tools.push({
      server: entry.server,
      toolName: entry.toolName,
      sourcePath:
        typeof entry.sourcePath === 'string' ? entry.sourcePath : 'panoptes-mcp-lock.json',
      line: typeof entry.line === 'number' && entry.line >= 1 ? Math.floor(entry.line) : 1,
      combinedSha256: entry.combinedSha256,
      descriptionSha256: entry.descriptionSha256,
      inputSchemaSha256: entry.inputSchemaSha256,
      annotationsSha256: entry.annotationsSha256,
      descriptionLength: typeof entry.descriptionLength === 'number' ? entry.descriptionLength : 0,
      propertyNames: Array.isArray(entry.propertyNames)
        ? entry.propertyNames.filter((x): x is string => typeof x === 'string')
        : [],
      requiredProperties: Array.isArray(entry.requiredProperties)
        ? entry.requiredProperties.filter((x): x is string => typeof x === 'string')
        : [],
      hasAdditionalPropertiesFalse: entry.hasAdditionalPropertiesFalse === true,
      boundedProperties: Array.isArray(entry.boundedProperties)
        ? entry.boundedProperties.filter((x): x is string => typeof x === 'string')
        : [],
      annotations: normalizeAnnotations(entry.annotations),
      ...(typeof entry.description === 'string' ? { description: entry.description } : {}),
      ...(isPlainRecord(entry.inputSchema) ? { inputSchema: entry.inputSchema } : {}),
    });
  }
  return {
    schemaVersion: 1,
    generatedBy: 'panoptes-agent-guard',
    tools,
  };
}
