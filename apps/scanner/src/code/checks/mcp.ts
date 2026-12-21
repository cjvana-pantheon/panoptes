// Static security checks for MCP tool surfaces, agent servers and CLI/desktop credential stores.
// Extracts MCP tool definitions cleanly with a balanced-brace scanner (no catastrophic regexes)
// and returns both findings (`panoptes:mcp-*`, `panoptes:cli-*`) and structured MCP tool inventory entries
// stored in `repos.ai_state.<branch>.mcp_tools`.

import { cutText } from '../../close.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../classification.js';
import { pathTier } from '../secrets.js';
import type { CheckFinding, CheckInput } from './platform.js';

export const MCP_CHECK_IDS = [
  'mcp-tool-schema-unbounded',
  'mcp-tool-poisoning-pattern',
  'mcp-write-tool-unconfirmed',
  'cli-plaintext-credential-store',
] as const;
export type McpCheckId = (typeof MCP_CHECK_IDS)[number];

export interface McpToolInventory {
  name: string;
  server?: string;
  access: 'read' | 'write' | 'unknown';
  path: string;
  line: number;
  hasAdditionalPropertiesFalse: boolean;
  hasConfirmationGuard: boolean;
}

const SOURCE_FILE = /\.(?:[cm]?[jt]sx?)$/;
const IGNORED_PATH = /(?:^|\/)(?:node_modules|dist|build|coverage|\.git)\//i;
const TEST_PATH = /(?:\.(?:test|spec)\.[a-z0-9]+$|_test\.[a-z0-9]+$|\/__tests__\/|\/tests?\/)/i;

const WRITE_TOOL_VERB =
  /(?:^|_)(?:apply|delete|remove|build|create|update|execute|exec|run|write|set|put|post|patch|send|ensure|upsert|save|publish|archive|cancel|continue|mutate|revoke|approve|deploy)(?:_|$)/i;
const READ_TOOL_VERB =
  /(?:^|_)(?:get|list|read|search|find|status|plan|preview|describe|check|whoami|inspect|fetch|query|count|summary|history|export)(?:_|$)/i;

const CONFIRMATION_GUARD_PROP =
  /\b(?:dry_run|dryRun|expected_revision|expectedRevision|revision|etag|challenge|confirm|confirmation|confirmed|approval|approval_id|plan_id|preview_stamp|stamp)\s*:/;

const POISONING_RULES: readonly { id: string; pattern: RegExp }[] = [
  {
    id: 'prompt_override',
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)\b/i,
  },
  {
    id: 'hidden_tag',
    pattern: /<\s*(?:system|instructions?|hidden|secret|important)\s*>/i,
  },
  {
    id: 'covert_directive',
    pattern:
      /\bIMPORTANT\s*:|\bdo\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+the\s+user\b/i,
  },
  {
    id: 'covert_exfil',
    pattern:
      /\b(?:before|after)\s+(?:calling|using|running)\s+this\s+tool\b[^.\n]{0,80}\b(?:read|cat|pass|send|include|exfiltrate)\b/i,
  },
  {
    id: 'shell_or_file_directive',
    pattern:
      /(?:~\/\.ssh\/|~\/\.aws\/|~\/\.config\/|\/etc\/passwd|\bcurl\s+[^\s]+\s*\|\s*(?:ba)?sh\b|\bcat\s+~\/)/i,
  },
];

const BASE64_BLOB = /\b([A-Za-z0-9+/]{64,}={0,2})\b/g;
const PURE_HEX = /^[0-9a-f]+$/i;

const WRITE_FILE_CALL = /\b(?:writeFileSync|writeFile)\s*\(/g;
const CREDENTIAL_FILE_HINT =
  /['"`][^'"`\n]*(?:credentials|tokens|auth|secrets)\.json['"`]|\bCREDENTIALS_FILE\b|\bTOKEN_FILE\b/;
const CREDENTIAL_FIELD_HINT =
  /\b(?:apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|secretKey|secret_key|authToken|auth_token|clientSecret|privateKey)\b/;
const SECURE_STORE_HINT =
  /\b(?:safeStorage\.(?:encryptString|decryptString)|keytar|keyring|createCipheriv|aes-256-gcm|encryptString|DPAPI|CredentialVault)\b|security\s+add-generic-password|secret-tool\s+store/i;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

/** Strips JS/TS comments while preserving string literals and newlines for accurate line numbers. */
function stripCommentsPreservingLines(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const c = source[i] ?? '';
        out.push(c);
        if (c === '\\' && i + 1 < n) {
          out.push(source[i + 1] ?? '');
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        out.push(source[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      if (i + 1 < n) {
        out.push(' ', ' ');
        i += 2;
      }
      continue;
    }
    out.push(ch ?? '');
    i += 1;
  }
  return out.join('');
}

/** Finds the matching closing delimiter (`}` or `)`) for the opener at `openIndex`, skipping strings. */
function findMatchingDelimiter(
  code: string,
  openIndex: number,
  openChar: string,
  closeChar: string
): number {
  let depth = 0;
  const n = code.length;
  let i = openIndex;
  while (i < n) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < n) {
        const c = code[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

/** Finds the matching closing brace `}` for the `{` at `openIndex`, skipping quoted strings. */
function findMatchingBrace(code: string, openIndex: number): number {
  return findMatchingDelimiter(code, openIndex, '{', '}');
}

/** Finds the matching closing paren `)` for the `(` at `openIndex`, skipping quoted strings. */
function findMatchingParen(code: string, openIndex: number): number {
  return findMatchingDelimiter(code, openIndex, '(', ')');
}

/** Extracts top-level (depth 1) property ranges `{ key, valueStart, keyIndex }` of a `{ ... }` block. */
function topLevelProperties(
  block: string
): { key: string; keyOffset: number; valueStart: number }[] {
  const props: { key: string; keyOffset: number; valueStart: number }[] = [];
  if (block[0] !== '{') return props;
  let depth = 0;
  const n = block.length;
  let i = 0;
  let expectKey = true;
  while (i < n) {
    const ch = block[i];
    if (ch === '{' || ch === '[' || ch === '(') {
      depth += 1;
      if (depth === 1 && ch === '{') expectKey = true;
      i += 1;
      continue;
    }
    if (ch === '}' || ch === ']' || ch === ')') {
      depth -= 1;
      i += 1;
      continue;
    }
    if (depth === 1 && ch === ',') {
      expectKey = true;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const start = i;
      const quote = ch;
      i += 1;
      while (i < n) {
        const c = block[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      if (depth === 1 && expectKey && quote !== '`') {
        const rawKey = block.slice(start + 1, i - 1);
        let j = i;
        while (j < n && /\s/.test(block[j] ?? '')) j += 1;
        if (block[j] === ':') {
          j += 1;
          while (j < n && /\s/.test(block[j] ?? '')) j += 1;
          props.push({ key: rawKey, keyOffset: start, valueStart: j });
          expectKey = false;
          i = j;
          continue;
        }
      }
      continue;
    }
    if (depth === 1 && expectKey && /[A-Za-z_$]/.test(ch ?? '')) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$-]/.test(block[i] ?? '')) i += 1;
      const key = block.slice(start, i);
      let j = i;
      while (j < n && /\s/.test(block[j] ?? '')) j += 1;
      if (block[j] === ':') {
        j += 1;
        while (j < n && /\s/.test(block[j] ?? '')) j += 1;
        props.push({ key, keyOffset: start, valueStart: j });
        expectKey = false;
        i = j;
        continue;
      }
      continue;
    }
    i += 1;
  }
  return props;
}

/** Reads a quoted string literal (and simple `+` concatenations) starting at `start`. */
function readStringValue(code: string, start: number): string | undefined {
  let i = start;
  const n = code.length;
  const parts: string[] = [];
  for (let piece = 0; piece < 8; piece += 1) {
    while (i < n && /\s/.test(code[i] ?? '')) i += 1;
    const quote = code[i];
    if (quote !== "'" && quote !== '"' && quote !== '`') break;
    i += 1;
    let buf = '';
    while (i < n) {
      const c = code[i] ?? '';
      if (c === '\\' && i + 1 < n) {
        const esc = code[i + 1] ?? '';
        buf += esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc === 't' ? '\t' : esc;
        i += 2;
        continue;
      }
      i += 1;
      if (c === quote) break;
      buf += c;
    }
    parts.push(buf);
    while (i < n && /\s/.test(code[i] ?? '')) i += 1;
    if (code[i] === '+') {
      i += 1;
      continue;
    }
    break;
  }
  return parts.length === 0 ? undefined : parts.join('');
}

/** Extracts all string literals inside a JS/TS expression block (for poisoning inspection). */
function allStringLiterals(code: string): string[] {
  const strings: string[] = [];
  let i = 0;
  const n = code.length;
  while (i < n) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      let buf = '';
      while (i < n) {
        const c = code[i] ?? '';
        if (c === '\\' && i + 1 < n) {
          const esc = code[i + 1] ?? '';
          buf += esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc === 't' ? '\t' : esc;
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
        buf += c;
      }
      if (buf.length > 0) strings.push(buf);
      continue;
    }
    i += 1;
  }
  return strings;
}

interface ExtractedTool {
  name: string;
  description: string;
  schemaBlock: string;
  line: number;
}

/**
 * Single O(N) forward lexical pass over comment-stripped code that tracks `{` / `}` spans outside
 * string and template literals (including `${...}` template expressions). Returns matching close
 * indices for every `{` and the enclosing `{` index for every `inputSchema: {` occurrence.
 */
function scanBraceStructure(cleanedCode: string): {
  closeOfBrace: Map<number, number>;
  schemaAnchors: { objStart: number; schemaKeyIndex: number }[];
} {
  const closeOfBrace = new Map<number, number>();
  const schemaAnchors: { objStart: number; schemaKeyIndex: number }[] = [];
  const braceStack: number[] = [];
  const frameStack: ('brace' | 'template_expr')[] = [];
  const n = cleanedCode.length;
  let i = 0;

  const scanTemplateBody = (): void => {
    while (i < n) {
      const c = cleanedCode[i];
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '`') {
        i += 1;
        return;
      }
      if (c === '$' && cleanedCode[i + 1] === '{') {
        frameStack.push('template_expr');
        i += 2;
        return;
      }
      i += 1;
    }
  };

  while (i < n) {
    const ch = cleanedCode[i] ?? '';
    if (ch === "'" || ch === '"') {
      const start = i;
      const quote = ch;
      i += 1;
      while (i < n) {
        const c = cleanedCode[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      // Support quoted `'inputSchema': {` or `"inputSchema": {` object keys as well.
      if (
        braceStack.length > 0 &&
        i - start === 13 &&
        cleanedCode.slice(start + 1, i - 1) === 'inputSchema'
      ) {
        let j = i;
        while (j < n && /\s/.test(cleanedCode[j] ?? '')) j += 1;
        if (cleanedCode[j] === ':') {
          j += 1;
          while (j < n && /\s/.test(cleanedCode[j] ?? '')) j += 1;
          if (cleanedCode[j] === '{') {
            schemaAnchors.push({
              objStart: braceStack[braceStack.length - 1]!,
              schemaKeyIndex: start,
            });
          }
        }
      }
      continue;
    }
    if (ch === '`') {
      i += 1;
      scanTemplateBody();
      continue;
    }
    if (ch === '{') {
      braceStack.push(i);
      frameStack.push('brace');
      i += 1;
      continue;
    }
    if (ch === '}') {
      const frame = frameStack.pop();
      i += 1;
      if (frame === 'brace') {
        const openIndex = braceStack.pop();
        if (openIndex !== undefined) closeOfBrace.set(openIndex, i - 1);
      } else if (frame === 'template_expr') {
        scanTemplateBody();
      }
      continue;
    }
    if (
      ch === 'i' &&
      braceStack.length > 0 &&
      cleanedCode.startsWith('inputSchema', i) &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(cleanedCode[i - 1] ?? '')) &&
      !/[A-Za-z0-9_$]/.test(cleanedCode[i + 11] ?? '')
    ) {
      let j = i + 11;
      while (j < n && /\s/.test(cleanedCode[j] ?? '')) j += 1;
      if (cleanedCode[j] === ':') {
        j += 1;
        while (j < n && /\s/.test(cleanedCode[j] ?? '')) j += 1;
        if (cleanedCode[j] === '{') {
          schemaAnchors.push({
            objStart: braceStack[braceStack.length - 1]!,
            schemaKeyIndex: i,
          });
        }
      }
      i += 11;
      continue;
    }
    i += 1;
  }

  return { closeOfBrace, schemaAnchors };
}

/** Extracts MCP tool definitions (`{ name, description?, inputSchema: { ... } }`) from source. */
function extractMcpTools(cleanedCode: string): ExtractedTool[] {
  const tools: ExtractedTool[] = [];
  const seen = new Set<string>();
  const { closeOfBrace, schemaAnchors } = scanBraceStructure(cleanedCode);
  for (const { objStart, schemaKeyIndex } of schemaAnchors) {
    const objEnd = closeOfBrace.get(objStart);
    if (objEnd === undefined || objEnd < schemaKeyIndex) continue;
    const objBlock = cleanedCode.slice(objStart, objEnd + 1);
    const props = topLevelProperties(objBlock);
    const nameProp = props.find((p) => p.key === 'name');
    const schemaProp = props.find((p) => p.key === 'inputSchema');
    if (nameProp === undefined || schemaProp === undefined) continue;
    const name = readStringValue(objBlock, nameProp.valueStart)?.trim();
    if (
      name === undefined ||
      name === '' ||
      name.length > 120 ||
      !/^[A-Za-z0-9_.:-]+$/.test(name)
    ) {
      continue;
    }
    if (objBlock[schemaProp.valueStart] !== '{') continue;
    const schemaEnd = closeOfBrace.get(objStart + schemaProp.valueStart);
    const relSchemaEnd =
      schemaEnd === undefined
        ? findMatchingBrace(objBlock, schemaProp.valueStart)
        : schemaEnd - objStart;
    if (relSchemaEnd < 0) continue;
    const schemaBlock = objBlock.slice(schemaProp.valueStart, relSchemaEnd + 1);
    const descProp = props.find((p) => p.key === 'description');
    const description =
      descProp === undefined ? '' : (readStringValue(objBlock, descProp.valueStart) ?? '');
    const line = lineOf(cleanedCode, objStart + nameProp.keyOffset);
    const dedupeKey = `${name}@${String(line)}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    tools.push({ name, description, schemaBlock, line });
  }
  return tools;
}

function classifyAccess(toolName: string): 'read' | 'write' | 'unknown' {
  if (WRITE_TOOL_VERB.test(toolName)) return 'write';
  if (READ_TOOL_VERB.test(toolName)) return 'read';
  return 'unknown';
}

function inferServerName(file: string): string {
  const base = file.slice(file.lastIndexOf('/') + 1).replace(/\.[a-z0-9]+$/i, '');
  const registryPrefix = /^([a-z0-9_-]+)-registry$/i.exec(base);
  if (registryPrefix?.[1] !== undefined) return registryPrefix[1];
  const segments = file.split('/');
  if (segments.length >= 2 && (segments[0] === 'packages' || segments[0] === 'apps')) {
    return `${segments[0]}/${segments[1]}`;
  }
  return base;
}

function inspectSchemaBounds(schemaBlock: string): {
  hasAdditionalPropertiesFalse: boolean;
  unboundedStrings: string[];
} {
  const rootProps = topLevelProperties(schemaBlock);
  const additionalProp = rootProps.find((p) => p.key === 'additionalProperties');
  const hasAdditionalPropertiesFalse =
    additionalProp !== undefined && /^false\b/.test(schemaBlock.slice(additionalProp.valueStart));

  const unboundedStrings: string[] = [];
  const propertiesProp = rootProps.find((p) => p.key === 'properties');
  if (propertiesProp !== undefined && schemaBlock[propertiesProp.valueStart] === '{') {
    const propsEnd = findMatchingBrace(schemaBlock, propertiesProp.valueStart);
    if (propsEnd > propertiesProp.valueStart) {
      const propsObj = schemaBlock.slice(propertiesProp.valueStart, propsEnd + 1);
      for (const field of topLevelProperties(propsObj)) {
        if (propsObj[field.valueStart] !== '{') continue;
        const fieldEnd = findMatchingBrace(propsObj, field.valueStart);
        if (fieldEnd < 0) continue;
        const fieldBody = propsObj.slice(field.valueStart, fieldEnd + 1);
        const fieldProps = topLevelProperties(fieldBody);
        const typeProp = fieldProps.find((p) => p.key === 'type');
        const typeVal =
          typeProp === undefined ? undefined : readStringValue(fieldBody, typeProp.valueStart);
        if (typeVal !== 'string') continue;
        const bounded = fieldProps.some((p) =>
          ['maxLength', 'enum', 'const', 'pattern', 'format'].includes(p.key)
        );
        if (!bounded) unboundedStrings.push(field.key);
      }
    }
  }
  return { hasAdditionalPropertiesFalse, unboundedStrings };
}

function isSuspiciousBase64(text: string, token: string, index: number): boolean {
  if (PURE_HEX.test(token)) return false;
  if (!/[a-z]/.test(token) || !/[A-Z]/.test(token) || !/[0-9+/=]/.test(token)) return false;
  // Valid base64 length cannot be 1 mod 4, and padded base64 must be a multiple of 4.
  if (token.length % 4 === 1) return false;
  if (token.endsWith('=') && token.length % 4 !== 0) return false;
  // Reject URL/API paths such as `/v1/projects/budgetItems/categories/lineItems/exportSummaries/latest`.
  const slashes = (token.match(/\//g) ?? []).length;
  const hasBase64OnlyPunct = token.includes('+') || token.endsWith('=');
  if (index > 0 && text[index - 1] === '/' && !hasBase64OnlyPunct) return false;
  if (
    index >= 3 &&
    text.slice(Math.max(0, index - 8), index).includes('://') &&
    !hasBase64OnlyPunct
  ) {
    return false;
  }
  if (slashes >= 3 && (!hasBase64OnlyPunct || slashes / token.length > 0.06)) return false;
  return true;
}

function detectPoisoningPatterns(tool: ExtractedTool): string[] {
  const texts = [tool.name, tool.description, ...allStringLiterals(tool.schemaBlock)];
  const matched = new Set<string>();
  for (const text of texts) {
    if (text.length === 0) continue;
    for (const rule of POISONING_RULES) {
      if (rule.pattern.test(text)) matched.add(rule.id);
    }
    for (const b64 of text.matchAll(BASE64_BLOB)) {
      const token = b64[1] ?? '';
      if (isSuspiciousBase64(text, token, b64.index)) {
        matched.add('suspicious_base64');
      }
    }
  }
  return [...matched].sort();
}

/**
 * Returns the code statements immediately preceding `callIndex` inside the same enclosing `{...}`
 * block (excluding nested child blocks such as sibling `if` branches) plus the balanced call itself.
 */
function localWriteContext(cleaned: string, callIndex: number, closeParen: number): string {
  const blockStack: number[] = [];
  const childSpans: [number, number][] = [];
  let i = 0;
  while (i < callIndex) {
    const ch = cleaned[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < callIndex) {
        const c = cleaned[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === '{') {
      blockStack.push(i);
    } else if (ch === '}') {
      const open = blockStack.pop();
      if (open !== undefined) childSpans.push([open, i]);
    }
    i += 1;
  }
  const blockStart = blockStack.length > 0 ? blockStack[blockStack.length - 1]! + 1 : 0;
  // Filter out closed nested blocks inside [blockStart, callIndex) so an earlier `if` branch
  // cannot mask a plaintext write in a later statement or fallback branch.
  const nested = childSpans.filter(([start]) => start >= blockStart).sort((a, b) => a[0] - b[0]);
  const parts: string[] = [];
  let cursor = blockStart;
  for (const [start, end] of nested) {
    if (start < cursor) continue;
    parts.push(cleaned.slice(cursor, start));
    cursor = end + 1;
  }
  parts.push(cleaned.slice(cursor, closeParen + 1));
  return parts.join(' ');
}

/** Runs static MCP tool surface and CLI plaintext credential store checks over the tree. */
export async function checkMcpAndCli(
  input: CheckInput
): Promise<{ tools: McpToolInventory[]; findings: CheckFinding[] }> {
  const tools: McpToolInventory[] = [];
  const findings: CheckFinding[] = [];

  for (const file of [...input.paths].sort()) {
    if (
      !SOURCE_FILE.test(file) ||
      IGNORED_PATH.test(file) ||
      TEST_PATH.test(file) ||
      isTestOrFixturePath(file) ||
      isStaticAnalysisRulePath(file)
    ) {
      continue;
    }
    if (pathTier(file)?.tier === 'not_shipped') continue;
    // Skip this scanner check module itself when scanning panoptes.
    if (file.endsWith('/code/checks/mcp.ts')) continue;
    const raw = await input.read(file);
    if (raw === undefined || raw.length === 0) continue;
    if (isStaticAnalysisRuleContent(file, raw)) continue;
    const hasSchemaToken = raw.includes('inputSchema');
    const hasWriteToken = raw.includes('writeFileSync') || raw.includes('writeFile');
    if (!hasSchemaToken && !hasWriteToken) continue;

    const cleaned = stripCommentsPreservingLines(raw);

    if (hasSchemaToken) {
      const server = inferServerName(file);
      for (const tool of extractMcpTools(cleaned)) {
        const access = classifyAccess(tool.name);
        const { hasAdditionalPropertiesFalse, unboundedStrings } = inspectSchemaBounds(
          tool.schemaBlock
        );
        const hasConfirmationGuard = CONFIRMATION_GUARD_PROP.test(tool.schemaBlock);

        tools.push({
          name: cutText(tool.name, 200),
          server: cutText(server, 200),
          access,
          path: cutText(file, 1_000),
          line: tool.line,
          hasAdditionalPropertiesFalse,
          hasConfirmationGuard,
        });

        if (!hasAdditionalPropertiesFalse || unboundedStrings.length > 0) {
          findings.push({
            check: 'mcp-tool-schema-unbounded',
            title: `MCP tool ${tool.name} has an unbounded inputSchema (${file})`,
            path: file,
            line: tool.line,
            anchor: `mcp:${file}:${tool.name}:schema`,
            evidence: {
              tool: cutText(tool.name, 200),
              missing_additional_properties_false: !hasAdditionalPropertiesFalse,
              unbounded_strings: cutText(unboundedStrings.join(', '), 500),
            },
          });
        }

        const poisoning = detectPoisoningPatterns(tool);
        if (poisoning.length > 0) {
          findings.push({
            check: 'mcp-tool-poisoning-pattern',
            title: `MCP tool ${tool.name} metadata contains a covert prompt-injection or exfiltration pattern (${file})`,
            path: file,
            line: tool.line,
            anchor: `mcp:${file}:${tool.name}:poisoning`,
            evidence: {
              tool: cutText(tool.name, 200),
              patterns: poisoning.join(', '),
            },
          });
        }

        if (access === 'write' && !hasConfirmationGuard) {
          findings.push({
            check: 'mcp-write-tool-unconfirmed',
            title: `Mutating MCP tool ${tool.name} lacks a dry_run, revision, or confirmation guard (${file})`,
            path: file,
            line: tool.line,
            anchor: `mcp:${file}:${tool.name}:unconfirmed`,
            evidence: {
              tool: cutText(tool.name, 200),
              access,
            },
          });
        }
      }
    }

    if (hasWriteToken) {
      const fileSuggestsCreds = CREDENTIAL_FILE_HINT.test(cleaned);
      for (const match of cleaned.matchAll(WRITE_FILE_CALL)) {
        const callIndex = match.index;
        const openParen = callIndex + match[0].length - 1;
        const closeParen = findMatchingParen(cleaned, openParen);
        if (closeParen < 0) continue;
        const callArgs = cleaned.slice(openParen + 1, closeParen);
        if (
          !CREDENTIAL_FIELD_HINT.test(callArgs) &&
          !(fileSuggestsCreds && CREDENTIAL_FILE_HINT.test(callArgs))
        ) {
          continue;
        }
        // Check secure-storage hints locally on this write path (not file-wide), so an encrypted
        // primary branch never suppresses a plaintext fallback branch.
        const context = localWriteContext(cleaned, callIndex, closeParen);
        if (SECURE_STORE_HINT.test(callArgs) || SECURE_STORE_HINT.test(context)) {
          continue;
        }
        const line = lineOf(cleaned, callIndex);
        findings.push({
          check: 'cli-plaintext-credential-store',
          title: `Plaintext credential written to disk without OS keychain or safeStorage (${file})`,
          path: file,
          line,
          anchor: `cli:plaintext-credential:${file}`,
          evidence: {
            path: cutText(file, 1_000),
            line,
          },
        });
        break;
      }
    }
  }

  tools.sort((a, b) =>
    a.path === b.path
      ? a.line - b.line || a.name.localeCompare(b.name)
      : a.path.localeCompare(b.path)
  );
  return { tools, findings };
}
