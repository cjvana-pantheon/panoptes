// MCP Config, Tool-Poisoning & Deterministic "Rug-Pull" Schema Drift Analyzer.
// Includes zero-dependency linear JSONC and lightweight TOML parsers, launcher supply-chain
// auditing, cross-tool poisoning & covert exfil parameter analysis, and canonical SHA-256
// MCP tool fingerprinting + baseline diffing.

import { createHash } from 'node:crypto';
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
import { analyzeUnicodeText } from './unicode.js';

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

function safeObject(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Strips `//` line comments, `/* ... *\/` block comments, and trailing commas outside JSON
 * strings in strictly linear O(n) time, preserving newlines for accurate line lookup.
 */
export function stripJsonc(input: string): string {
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

/** Lightweight zero-dependency TOML table parser for Codex/MCP TOML configs. */
export function parseSimpleToml(input: string): Record<string, unknown> {
  const root = safeObject();
  let currentTable: Record<string, unknown> = root;
  const rawLines = input.replace(/\r\n?/g, '\n').split('\n');

  let i = 0;
  while (i < rawLines.length) {
    const line = stripTomlComment(rawLines[i] ?? '').trim();
    i += 1;
    if (line.length === 0) continue;

    if (line.startsWith('[') && !line.startsWith('[[')) {
      const close = line.lastIndexOf(']');
      if (close > 1) {
        const headerKeys = parseTomlKeyPath(line.slice(1, close));
        const target = ensureTable(root, headerKeys);
        if (target !== null) currentTable = target;
      }
      continue;
    }

    const eq = findTopLevelEquals(line);
    if (eq < 0) continue;
    const keys = parseTomlKeyPath(line.slice(0, eq));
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
      a.sourcePath.localeCompare(b.sourcePath)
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
  const baseByKey = new Map<string, McpToolFingerprint>();
  const lockedServers = new Set<string>();
  for (const entry of baseline.tools) {
    baseByKey.set(`${entry.server}\0${entry.toolName}`, entry);
    lockedServers.add(entry.server);
  }

  for (const cur of current.tools) {
    const key = `${cur.server}\0${cur.toolName}`;
    const prev = baseByKey.get(key);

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
          anchor: `agent-guard:mcp-new-tool:${cur.server}:${cur.toolName}`,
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
          anchor: `agent-guard:mcp-rug-pull-desc:${cur.server}:${cur.toolName}`,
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
          anchor: `agent-guard:mcp-rug-pull-schema:${cur.server}:${cur.toolName}`,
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
    if (prev.annotationsSha256 !== cur.annotationsSha256) {
      const escalations: string[] = [];
      if (prev.annotations.readOnlyHint === true && cur.annotations.readOnlyHint !== true) {
        escalations.push(`readOnlyHint:true->${String(cur.annotations.readOnlyHint ?? 'unset')}`);
      }
      if (prev.annotations.destructiveHint !== true && cur.annotations.destructiveHint === true) {
        escalations.push(
          `destructiveHint:${String(prev.annotations.destructiveHint ?? 'unset')}->true`
        );
      }
      if (prev.annotations.openWorldHint === false && cur.annotations.openWorldHint === true) {
        escalations.push('openWorldHint:false->true');
      }
      if (escalations.length > 0) {
        findings.push(
          createFinding({
            ruleId: 'mcp-rug-pull-annotation-escalation',
            title: `MCP tool "${sanitizeEvidenceText(cur.toolName, 60)}" escalated privilege annotations (${escalations.join(', ')})`,
            path: cur.sourcePath,
            line: cur.line,
            anchor: `agent-guard:mcp-rug-pull-annotations:${cur.server}:${cur.toolName}`,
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
  '--entrypoint',
  '--platform',
  '--cap-add',
  '--cap-drop',
  '-l',
  '--label',
  '--restart',
  '--memory',
  '-m',
  '--cpus',
  '--hostname',
  '-h',
]);

const DANGEROUS_MOUNT_SOURCE_RE =
  /(?:^|source=)(?:\/(?=:|$|,)|\/etc(?:\/|:|$|,)|\/root(?:\/|:|$|,)|~\/\.ssh|\$HOME\/\.ssh|\$\{HOME\}\/\.ssh|\$\{localEnv:HOME\}\/\.ssh|~\/\.aws|\$HOME\/\.aws|\$\{HOME\}\/\.aws|~\/\.config\/gh|\$HOME\/\.config\/gh|~\/\.kube|\/var\/run\/docker\.sock|\/run\/docker\.sock)/i;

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

function auditMcpServerConfig(
  serverName: string,
  cfg: Record<string, unknown>,
  relPath: string,
  rawText: string,
  findings: AgentGuardFinding[]
): void {
  const line = findTextLine(rawText, serverName);
  const command = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg.args)
    ? cfg.args.filter((a): a is string => typeof a === 'string')
    : [];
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

  // 3. Unpinned npx / pnpx / bunx
  if (cmdBase === 'npx' || cmdBase === 'pnpx' || cmdBase === 'bunx') {
    const hasAutoYes = args.some((a) => a === '-y' || a === '--yes');
    const pkgSpecs: string[] = [];
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      if (a === '-p' || a === '--package') {
        const next = args[i + 1];
        if (next !== undefined) pkgSpecs.push(next);
        i += 1;
        continue;
      }
      if (a.startsWith('--package=')) {
        pkgSpecs.push(a.slice('--package='.length));
        continue;
      }
      if (a === '--') break;
      if (a.startsWith('-')) continue;
      pkgSpecs.push(a);
      break;
    }
    const targetSpec = pkgSpecs[0];
    if (targetSpec !== undefined && targetSpec.length > 0 && !targetSpec.startsWith('.')) {
      const floatingTag = /@(?:latest|next|canary|beta|alpha|\*)$/i.test(targetSpec);
      if ((hasAutoYes && !isPinnedNpmSpec(targetSpec)) || floatingTag) {
        findings.push(
          createFinding({
            ruleId: 'mcp-launcher-unpinned-package',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" runs unpinned ${cmdBase} package "${sanitizeEvidenceText(targetSpec, 80)}"`,
            path: relPath,
            line,
            anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${targetSpec}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              launcher: cmdBase,
              package_spec: sanitizeEvidenceText(targetSpec, 120),
              auto_yes: hasAutoYes,
              floating_tag: floatingTag,
            },
          })
        );
      }
    }
  }

  // 4. Unpinned uvx
  if (cmdBase === 'uvx') {
    let targetSpec: string | undefined;
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      if (a === '--from') {
        targetSpec = args[i + 1];
        break;
      }
      if (a.startsWith('--from=')) {
        targetSpec = a.slice('--from='.length);
        break;
      }
      if (a === '--with' || a === '--python' || a === '-p') {
        i += 1;
        continue;
      }
      if (a.startsWith('-')) continue;
      targetSpec = a;
      break;
    }
    if (targetSpec !== undefined && targetSpec.length > 0 && !isPinnedUvxSpec(targetSpec)) {
      findings.push(
        createFinding({
          ruleId: 'mcp-launcher-unpinned-package',
          title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" runs unpinned uvx tool "${sanitizeEvidenceText(targetSpec, 80)}"`,
          path: relPath,
          line,
          anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${targetSpec}`,
          evidence: {
            server: sanitizeEvidenceText(serverName, 80),
            launcher: 'uvx',
            package_spec: sanitizeEvidenceText(targetSpec, 120),
          },
        })
      );
    }
  }

  // 5. Docker launcher checks (unpinned image, --privileged, dangerous host mounts)
  if ((cmdBase === 'docker' || cmdBase === 'podman') && args[0] === 'run') {
    const dangerReasons: string[] = [];
    let imageSpec: string | undefined;
    for (let i = 1; i < args.length; i += 1) {
      const a = args[i]!;
      if (a === '--privileged') {
        dangerReasons.push('privileged');
        continue;
      }
      if (
        a === '--pid=host' ||
        a === '--network=host' ||
        a === '--net=host' ||
        a === '--ipc=host'
      ) {
        dangerReasons.push(a.replace(/^--/, ''));
        continue;
      }
      if (a === '-v' || a === '--volume' || a === '--mount') {
        const val = args[i + 1] ?? '';
        if (DANGEROUS_MOUNT_SOURCE_RE.test(val)) {
          dangerReasons.push(`host_mount:${sanitizeEvidenceText(val.split(':')[0] ?? val, 40)}`);
        }
        i += 1;
        continue;
      }
      if (a.startsWith('-v=') || a.startsWith('--volume=') || a.startsWith('--mount=')) {
        const val = a.slice(a.indexOf('=') + 1);
        if (DANGEROUS_MOUNT_SOURCE_RE.test(val)) {
          dangerReasons.push(`host_mount:${sanitizeEvidenceText(val.split(':')[0] ?? val, 40)}`);
        }
        continue;
      }
      if (DOCKER_VALUE_FLAGS.has(a)) {
        i += 1;
        continue;
      }
      if (a.startsWith('-')) continue;
      imageSpec = a;
      break;
    }

    if (dangerReasons.length > 0) {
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
            risks: dangerReasons.join(', '),
            ...(imageSpec === undefined ? {} : { image: sanitizeEvidenceText(imageSpec, 100) }),
          },
        })
      );
    }

    if (imageSpec !== undefined && !/@sha256:[0-9a-f]{64}$/i.test(imageSpec)) {
      const lastSlash = imageSpec.lastIndexOf('/');
      const tagColon = imageSpec.indexOf(':', Math.max(0, lastSlash));
      const tag = tagColon >= 0 ? imageSpec.slice(tagColon + 1).toLowerCase() : '';
      if (tag === '' || tag === 'latest') {
        findings.push(
          createFinding({
            ruleId: 'mcp-launcher-unpinned-package',
            title: `MCP server "${sanitizeEvidenceText(serverName, 60)}" uses unpinned container image "${sanitizeEvidenceText(imageSpec, 80)}"`,
            path: relPath,
            line,
            anchor: `agent-guard:mcp-unpinned:${relPath}:${serverName}:${imageSpec}`,
            evidence: {
              server: sanitizeEvidenceText(serverName, 80),
              launcher: cmdBase,
              image: sanitizeEvidenceText(imageSpec, 120),
            },
          })
        );
      }
    }
  }

  // 6. Hardcoded secrets & wildcard env passthrough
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
    if (Array.isArray(arr) && arr.some((item) => item === '*')) {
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
  }

  for (const mapField of ['env', 'headers'] as const) {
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
    return { findings, tools, serversAudited };
  }

  // JSON / JSONC MCP config or MCP tool schema snapshot
  const parsed = parseJsonc(rawText);
  if (Array.isArray(parsed)) {
    const inferredServer = relPath.slice(relPath.lastIndexOf('/') + 1).replace(/\.json$/i, '');
    collectDeclaredTools(parsed, inferredServer, relPath, rawText, tools);
    for (const tool of tools) inspectToolMetadata(tool, findings);
    return { findings, tools, serversAudited };
  }

  if (!isPlainRecord(parsed)) {
    return { findings, tools, serversAudited };
  }

  // Server maps: `mcpServers` (Claude/Cursor), `servers` (VS Code), or `mcp.servers`
  const serverContainers: Record<string, unknown>[] = [];
  if (isPlainRecord(parsed.mcpServers)) serverContainers.push(parsed.mcpServers);
  if (isPlainRecord(parsed.servers)) serverContainers.push(parsed.servers);
  if (isPlainRecord(parsed.mcp) && isPlainRecord(parsed.mcp.servers)) {
    serverContainers.push(parsed.mcp.servers);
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
