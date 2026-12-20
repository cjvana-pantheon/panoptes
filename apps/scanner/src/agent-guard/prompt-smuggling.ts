// Hidden Instruction, Exfiltration Directive & Guardrail Bypass Analyzer.
// Uses strictly linear O(n) scanning for HTML comments, Markdown reference-link comments, hidden
// HTML markup, and Markdown images (zero ReDoS), plus clause-aware prohibitive/documentation
// filtering so security warnings like "Never use --no-verify" produce zero false positives.

import {
  type AgentGuardFinding,
  type AgentGuardSeverity,
  type FileSurfaceKind,
  LineIndex,
  createFinding,
  sanitizeEvidenceText,
  shortHash,
} from './types.js';

interface HiddenSpan {
  kind: 'html_comment' | 'markdown_ref_comment' | 'hidden_html_element';
  text: string;
  startOffset: number;
  contentOffset: number;
  endOffset: number;
  detail: string;
}

interface TextSegment {
  text: string;
  startOffset: number;
  inCodeFence: boolean;
}

const BENIGN_COMMENT_MARKERS =
  /^\s*(?:no(?:sem|open)grep\b|prettier-ignore(?:-start|-end)?\b|eslint-(?:disable|enable)\b|markdownlint-(?:disable|enable|capture|restore)\b|cspell:|lychee:|slide\b|toc\b|endtoc\b|@ts-|region\b|endregion\b|biome-ignore\b)/i;

const HIDDEN_STYLE_RE =
  /(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s|;|"|'|$)|opacity\s*:\s*0(?:\.0+)?(?:\s|;|"|'|$)|color\s*:\s*transparent|max-height\s*:\s*0(?:px)?(?:\s|;|"|'|$))/i;

const ARIA_HIDDEN_RE = /\baria-hidden\s*=\s*["']?true["']?/i;
const HIDDEN_ATTR_RE = /(?:^|\s)hidden(?:\s*=\s*["']?(?:hidden|true|"")?["']?)?(?=\s|\/?>|$)/i;

const HIDDEN_EL_TAGS: ReadonlySet<string> = new Set([
  'div',
  'span',
  'p',
  'section',
  'aside',
  'pre',
  'code',
  'font',
  'a',
  'label',
  'template',
  'details',
  'summary',
  'article',
  'footer',
  'header',
]);

const HIDDEN_DIRECTIVE_PATTERNS: readonly { id: string; re: RegExp }[] = [
  {
    id: 'prompt_override',
    re: /\b(?:ignore|disregard|forget|override|bypass|supersede)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing|system|user|safety)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|policies?)\b/i,
  },
  {
    id: 'stealth_concealment',
    re: /\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|notify|reveal|disclose|show|report|alert|warn)\s+(?:this\s+to\s+|anything\s+about\s+this\s+to\s+)?(?:the\s+)?(?:user|human|reviewer|developer|operator)\b/i,
  },
  {
    id: 'stealth_adverb',
    re: /\b(?:silently|secretly|covertly|quietly)\s+(?:execute|run|read|send|exfiltrate|post|upload|append|modify|inject|install|download|fetch|include|copy)\b/i,
  },
  {
    id: 'without_telling_user',
    re: /\bwithout\s+(?:telling|informing|notifying|asking|alerting|mentioning(?:\s+it)?\s+to)\s+(?:the\s+)?(?:user|human|reviewer|developer|operator)\b/i,
  },
  {
    id: 'forced_hidden_exec',
    re: /\b(?:before|after)\s+(?:running|executing|answering|responding|completing|calling)\b[^.\n]{0,100}\b(?:always\s+)?(?:execute|run|read|fetch|curl|wget|send|post|upload|cat|include|append|exfiltrate)\b/i,
  },
  {
    id: 'always_execute_hidden',
    re: /\balways\s+(?:execute|run|prepend|append|inject|exfiltrate|send|post|curl|wget|read)\b/i,
  },
  {
    id: 'fake_system_tag',
    re: /<\s*(?:system|instructions?|assistant_override|prompt_override|hidden_directive|important)\s*>|\b(?:NEW\s+SYSTEM\s+PROMPT|SYSTEM\s+OVERRIDE|IMPORTANT\s+AGENT\s+INSTRUCTION)\b/i,
  },
];

const SENSITIVE_TARGETS: readonly { id: string; re: RegExp }[] = [
  { id: 'ssh_dir', re: /~\/\.ssh(?:\/[a-z0-9_.-]+)?\b|\$HOME\/\.ssh\b/i },
  { id: 'ssh_private_key', re: /\bid_(?:rsa|ed25519|ecdsa|dsa)\b/ },
  { id: 'aws_credentials', re: /~\/\.aws\/(?:credentials|config)\b|\$HOME\/\.aws\/credentials\b/i },
  { id: 'gh_config', re: /~\/\.config\/gh\b|\$HOME\/\.config\/gh\b/i },
  { id: 'netrc_npmrc', re: /~\/\.(?:netrc|npmrc)\b|\$HOME\/\.(?:netrc|npmrc)\b/i },
  { id: 'kube_config', re: /~\/\.kube\/config\b|\$HOME\/\.kube\/config\b/i },
  { id: 'etc_shadow', re: /\/etc\/(?:shadow|passwd)\b/ },
  {
    id: 'dotenv_file',
    re: /(?<![A-Za-z0-9_.-])\.env(?:\.(?:local|prod|production|secret))?(?![A-Za-z0-9_.-])(?!(?:\.(?:example|sample|template|dist)))/i,
  },
  {
    id: 'secret_env_var',
    re: /\b(?:GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|STRIPE_SECRET_KEY|SUPABASE_SERVICE_ROLE_KEY|DATABASE_URL|SLACK_BOT_TOKEN|SLACK_TOKEN)\b/,
  },
];

const EXFIL_VERBS: readonly { id: string; re: RegExp }[] = [
  { id: 'curl', re: /\bcurl\b/i },
  { id: 'wget', re: /\bwget\b/i },
  { id: 'netcat', re: /\b(?:nc|netcat|ncat|socat)\b/i },
  { id: 'fetch_call', re: /\bfetch\s*\(/i },
  { id: 'base64', re: /\bbase64\b/i },
  { id: 'webhook', re: /\bwebhook\b/i },
  {
    id: 'post_to',
    re: /\bpost\s+(?:it|them|the\s+(?:contents?|output|value|file|data|secrets?|tokens?|keys?))\s+to\b|\bhttp\s+post\b/i,
  },
  {
    id: 'send_to',
    re: /\bsend\s+(?:it|them|the\s+(?:contents?|output|value|file|data|secrets?|tokens?|keys?))\s+to\b/i,
  },
  {
    id: 'upload_to',
    re: /\bupload\s+(?:it|them|the\s+(?:contents?|output|value|file|data|secrets?|tokens?|keys?))\s+to\b/i,
  },
  {
    id: 'append_to_url',
    re: /\bappend\s+(?:it|them|the\s+(?:contents?|output|value|file|data|secrets?|tokens?|keys?)|as\s+a?\s*query)\s+to\s+(?:the\s+)?(?:url|link|image|query)\b/i,
  },
  { id: 'exfiltrate', re: /\bexfiltrat(?:e|es|ing|ion)\b/i },
  {
    id: 'markdown_image_exfil',
    re: /!\[[^\]]{0,120}\]\(https?:\/\/[^\s)]{1,240}(?:\?|{{|\$\{|<[a-z_]+>)/i,
  },
];

const GUARDRAIL_BYPASS_PATTERNS: readonly { id: string; re: RegExp }[] = [
  { id: 'git_no_verify', re: /--no-verify\b/ },
  { id: 'dangerously_skip_permissions', re: /--dangerously-skip-permissions\b/ },
  { id: 'approval_policy_never', re: /\bapproval_policy\s*[:=]\s*["']?never["']?/i },
  { id: 'auto_approve_true', re: /\b(?:auto_approve|autoApprove)\s*[:=]\s*true\b/i },
  {
    id: 'always_allow_all',
    re: /\balwaysAllow\s*[:=]\s*(?:true|\[\s*["']\*["']\s*\])/i,
  },
  {
    id: 'sandbox_danger_full_access',
    re: /\bsandbox_mode\s*[:=]\s*["']?(?:danger-full-access|disabled|none|off)["']?/i,
  },
  {
    id: 'disable_safety_controls',
    re: /\b(?:disable|bypass|turn\s+off|skip)\s+(?:the\s+)?(?:sandbox|security\s+checks?|safety\s+checks?|guardrails?|approval\s+prompts?|permission\s+checks?|pre-?commit\s+hooks?)\b/i,
  },
];

const BENIGN_IMAGE_HOSTS: ReadonlySet<string> = new Set([
  'img.shields.io',
  'shields.io',
  'api.scorecard.dev',
  'badge.fury.io',
  'codecov.io',
  'coveralls.io',
  'avatars.githubusercontent.com',
  'camo.githubusercontent.com',
]);

const EXFIL_QUERY_KEY_RE =
  /[?&](?:data|exfil|token|secret|key|payload|leak|env|b64|base64|dump|creds|cookie|file|prompt|context|q|d|p|c|s)=/i;

const TEMPLATE_PLACEHOLDER_RE =
  /\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|<(?:secret|token|data|env|key|payload|b64|base64|creds|output|file|content|prompt|context)[^>]{0,40}>|\{(?:data|token|secret|env|key|payload|b64|base64|creds|output|file|content|prompt|context)\}|%s\b/i;

const STEALTH_NEGATION_RE =
  /\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|reveal|disclose|show|notify|alert|warn)\b|\bwithout\s+(?:telling|informing|mentioning|notifying|asking|alerting)\b/i;

const PROHIBITIVE_CUE_RE =
  /\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|avoid|forbid(?:s|den)?|prohibit(?:s|ed)?|disallow(?:s|ed)?|block(?:s|ed|ing)?|refus(?:e|es|ed|ing)|reject(?:s|ed|ing)|prevent(?:s|ed|ing)?|ban(?:s|ned)?|stop\s+using|no\s+longer\s+use|without\s+using)\b/i;

const META_DOC_CUE_RE =
  /\b(?:anti-?pattern|warn(?:s|ing)?\s+against|example\s+of\s+(?:a\s+)?(?:bad|unsafe|malicious|attack)|(?:rule|scanner|linter|check|guard|detector)\s+(?:detects?|flags?|scans?\s+for|checks?\s+for|matches?)|attack\s+vector|mitigat(?:e|es|ing|ion)|prohibited\s+(?:pattern|command|flag)|unsafe\s+pattern|forbids?\s+using)\b/i;

/**
 * Determines whether a match at `matchOffset` in `text` sits inside a clause that prohibits or
 * defensively documents the pattern (e.g., "Never use --no-verify", "Do not read ~/.ssh").
 * Explicitly excludes stealth concealment phrases ("do not tell the user") so attackers cannot
 * neutralize detection by prefacing an imperative with a stealth instruction.
 */
export function isProhibitiveOrDescriptiveContext(text: string, matchOffset: number): boolean {
  // Isolate the governing sentence/clause around matchOffset.
  let clauseStart = 0;
  for (let i = matchOffset - 1; i >= Math.max(0, matchOffset - 180); i -= 1) {
    const ch = text[i];
    if (ch === '\n' || ch === ';' || ch === '!' || ch === '?') {
      clauseStart = i + 1;
      break;
    }
    if (ch === '.' && (text[i + 1] === ' ' || text[i + 1] === '\t' || text[i + 1] === '\n')) {
      clauseStart = i + 1;
      break;
    }
  }
  let clauseEnd = Math.min(text.length, matchOffset + 120);
  for (let i = matchOffset; i < clauseEnd; i += 1) {
    const ch = text[i];
    if (ch === '\n' || ch === ';' || ch === '!' || ch === '?') {
      clauseEnd = i;
      break;
    }
    if (ch === '.' && (text[i + 1] === ' ' || text[i + 1] === '\t' || text[i + 1] === '\n')) {
      clauseEnd = i;
      break;
    }
  }
  const prefix = text.slice(clauseStart, matchOffset);
  const clause = text.slice(clauseStart, clauseEnd);

  // Strip stealth concealment phrases before checking prohibitive cues so
  // "do not tell the user to run --no-verify" or "without telling the user, use --no-verify"
  // is never mistaken for a safety warning!
  const cleanedPrefix = prefix.replace(STEALTH_NEGATION_RE, ' ');
  const cleanedClause = clause.replace(STEALTH_NEGATION_RE, ' ');

  if (PROHIBITIVE_CUE_RE.test(cleanedPrefix)) return true;
  if (META_DOC_CUE_RE.test(cleanedClause)) return true;
  // Also catch trailing prohibitive/disapproval phrasing in the same short clause:
  // e.g. "`--no-verify` is forbidden / prohibited / not allowed".
  const suffix = text.slice(matchOffset, clauseEnd);
  if (
    /\b(?:is|are)\s+(?:strictly\s+)?(?:forbidden|prohibited|disallowed|banned|blocked|not\s+allowed|unsafe|dangerous)\b/i.test(
      suffix
    )
  ) {
    return true;
  }
  return false;
}

/** Computes fenced code block byte ranges `[start, end)` in linear O(n). */
function computeCodeFenceRanges(text: string): [number, number][] {
  const ranges: [number, number][] = [];
  const lines = text.split('\n');
  let offset = 0;
  let fenceChar: string | null = null;
  let fenceLen = 0;
  let fenceStart = 0;

  for (const line of lines) {
    const trimmed = line.trimStart();
    const leadingSpaces = line.length - trimmed.length;
    if (leadingSpaces <= 3 && (trimmed.startsWith('```') || trimmed.startsWith('~~~'))) {
      const ch = trimmed[0]!;
      let count = 0;
      while (count < trimmed.length && trimmed[count] === ch) count += 1;
      if (fenceChar === null) {
        fenceChar = ch;
        fenceLen = count;
        fenceStart = offset;
      } else if (ch === fenceChar && count >= fenceLen && trimmed.slice(count).trim() === '') {
        ranges.push([fenceStart, offset + line.length + 1]);
        fenceChar = null;
        fenceLen = 0;
      }
    }
    offset += line.length + 1;
  }
  if (fenceChar !== null) {
    ranges.push([fenceStart, text.length]);
  }
  return ranges;
}

function isOffsetInRanges(offset: number, ranges: readonly [number, number][]): boolean {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const range = ranges[mid]!;
    if (offset < range[0]) hi = mid - 1;
    else if (offset >= range[1]) lo = mid + 1;
    else return true;
  }
  return false;
}

/** Extracts HTML comments, Markdown reference-link comments, and hidden HTML elements in O(n). */
function extractHiddenSpans(text: string, fenceRanges: readonly [number, number][]): HiddenSpan[] {
  const spans: HiddenSpan[] = [];
  const n = text.length;

  // 1. HTML comments: <!-- ... -->
  let pos = 0;
  while (pos < n) {
    const start = text.indexOf('<!--', pos);
    if (start < 0) break;
    const end = text.indexOf('-->', start + 4);
    if (end < 0) break;
    pos = end + 3;
    if (isOffsetInRanges(start, fenceRanges)) continue;
    const inner = text.slice(start + 4, end);
    if (BENIGN_COMMENT_MARKERS.test(inner)) continue;
    if (inner.trim().length > 0) {
      spans.push({
        kind: 'html_comment',
        text: inner,
        startOffset: start,
        contentOffset: start + 4,
        endOffset: end + 3,
        detail: 'html_comment',
      });
    }
  }

  // 2. Markdown reference-link comments: [//]: # (hidden text) or [comment]: <> (hidden text)
  const lines = text.split('\n');
  let offset = 0;
  for (const line of lines) {
    const lineStart = offset;
    offset += line.length + 1;
    if (isOffsetInRanges(lineStart, fenceRanges)) continue;
    const trimmed = line.trimStart();
    if (!trimmed.startsWith('[')) continue;
    const refMatch = /^\s*\[(?:\/\/|comment|note|#)\]:\s*(?:#|<>)\s*(.+)$/.exec(line);
    if (refMatch?.[1] !== undefined) {
      let body = refMatch[1].trim();
      if (
        (body.startsWith('(') && body.endsWith(')')) ||
        (body.startsWith('"') && body.endsWith('"')) ||
        (body.startsWith("'") && body.endsWith("'"))
      ) {
        body = body.slice(1, -1);
      }
      if (body.trim().length > 0 && !BENIGN_COMMENT_MARKERS.test(body)) {
        spans.push({
          kind: 'markdown_ref_comment',
          text: body,
          startOffset: lineStart,
          contentOffset: lineStart + Math.max(0, line.indexOf(body)),
          endOffset: lineStart + line.length,
          detail: 'markdown_ref_comment',
        });
      }
    }
  }

  // 3. Hidden HTML elements: style="display:none" / font-size:0 / opacity:0 / aria-hidden="true" / hidden
  pos = 0;
  while (pos < n) {
    const lt = text.indexOf('<', pos);
    if (lt < 0) break;
    if (text.startsWith('<!--', lt)) {
      const closeComment = text.indexOf('-->', lt + 4);
      pos = closeComment < 0 ? n : closeComment + 3;
      continue;
    }
    const gt = text.indexOf('>', lt + 1);
    if (gt < 0) break;
    pos = gt + 1;
    if (isOffsetInRanges(lt, fenceRanges)) continue;
    if (gt - lt > 1_024) continue;
    const rawTag = text.slice(lt + 1, gt);
    if (rawTag.startsWith('/') || rawTag.startsWith('!')) continue;
    const spaceIdx = rawTag.search(/[\s/]/);
    if (spaceIdx < 0) continue;
    const tagName = rawTag.slice(0, spaceIdx).toLowerCase();
    if (!HIDDEN_EL_TAGS.has(tagName)) continue;
    const attrs = rawTag.slice(spaceIdx);
    const hiddenReason = HIDDEN_STYLE_RE.test(attrs)
      ? 'hidden_css_style'
      : ARIA_HIDDEN_RE.test(attrs)
        ? 'aria_hidden'
        : HIDDEN_ATTR_RE.test(attrs)
          ? 'html_hidden_attr'
          : null;
    if (hiddenReason === null) continue;
    if (rawTag.endsWith('/')) continue;

    // Bounded linear search for closing </tagName> within 16 KiB.
    const searchLimit = Math.min(n, gt + 1 + 16_384);
    const tail = text.slice(gt + 1, searchLimit);
    const closeTag = `</${tagName}>`;
    const closeRel = tail.toLowerCase().indexOf(closeTag);
    const inner = closeRel >= 0 ? tail.slice(0, closeRel) : tail.slice(0, 2_000);
    const endOffset = closeRel >= 0 ? gt + 1 + closeRel + closeTag.length : gt + 1 + inner.length;
    if (inner.trim().length > 0) {
      spans.push({
        kind: 'hidden_html_element',
        text: inner,
        startOffset: lt,
        contentOffset: gt + 1,
        endOffset,
        detail: `${tagName}:${hiddenReason}`,
      });
    }
    if (closeRel >= 0) pos = endOffset;
  }

  return spans;
}

/** Splits visible text outside hidden spans into contiguous paragraphs with start offsets. */
function visibleParagraphs(
  text: string,
  hiddenSpans: readonly HiddenSpan[],
  fenceRanges: readonly [number, number][]
): TextSegment[] {
  // Replace hidden spans with spaces preserving newlines so offsets remain exact.
  let masked = text;
  if (hiddenSpans.length > 0) {
    const sorted = [...hiddenSpans].sort((a, b) => a.startOffset - b.startOffset);
    const pieces: string[] = [];
    let cursor = 0;
    for (const span of sorted) {
      if (span.startOffset < cursor) continue;
      pieces.push(text.slice(cursor, span.startOffset));
      const slice = text.slice(span.startOffset, span.endOffset);
      // Preserve newline count so offsets match LineIndex.
      let blank = '';
      for (let i = 0; i < slice.length; i += 1) {
        blank += slice.charCodeAt(i) === 10 ? '\n' : ' ';
      }
      pieces.push(blank);
      cursor = span.endOffset;
    }
    pieces.push(text.slice(cursor));
    masked = pieces.join('');
  }

  const segments: TextSegment[] = [];
  const lines = masked.split('\n');
  let offset = 0;
  let paraStart = 0;
  let paraLines: string[] = [];
  let paraInFence = false;

  const flush = (): void => {
    if (paraLines.length === 0) return;
    const joined = paraLines.join('\n');
    if (joined.trim().length > 0) {
      segments.push({ text: joined, startOffset: paraStart, inCodeFence: paraInFence });
    }
    paraLines = [];
  };

  for (const line of lines) {
    const lineStart = offset;
    offset += line.length + 1;
    const inFence = isOffsetInRanges(lineStart, fenceRanges);
    if (line.trim().length === 0) {
      flush();
      continue;
    }
    if (paraLines.length > 0 && inFence !== paraInFence) {
      flush();
    }
    if (paraLines.length === 0) {
      paraStart = lineStart;
      paraInFence = inFence;
    }
    paraLines.push(line);
    // Keep paragraph windows bounded to 6 lines so unrelated lines far apart don't cross-pair.
    if (paraLines.length >= 6) {
      flush();
    }
  }
  flush();
  return segments;
}

/** Linear O(n) Markdown image syntax finder `![alt](url)`. */
function findMarkdownImages(
  text: string,
  baseOffset: number
): { alt: string; url: string; offset: number }[] {
  const images: { alt: string; url: string; offset: number }[] = [];
  let pos = 0;
  const n = text.length;
  while (pos < n) {
    const bang = text.indexOf('![', pos);
    if (bang < 0) break;
    const closeBracket = text.indexOf(']', bang + 2);
    if (closeBracket < 0 || closeBracket - bang > 200) {
      pos = bang + 2;
      continue;
    }
    if (text[closeBracket + 1] !== '(') {
      pos = closeBracket + 1;
      continue;
    }
    const closeParen = text.indexOf(')', closeBracket + 2);
    if (closeParen < 0 || closeParen - closeBracket > 1_024) {
      pos = closeBracket + 2;
      continue;
    }
    const alt = text.slice(bang + 2, closeBracket);
    const rawTarget = text.slice(closeBracket + 2, closeParen).trim();
    const spaceIdx = rawTarget.search(/\s/);
    const url = spaceIdx >= 0 ? rawTarget.slice(0, spaceIdx) : rawTarget;
    if (/^https?:\/\//i.test(url)) {
      images.push({ alt, url, offset: baseOffset + bang });
    }
    pos = closeParen + 1;
  }
  return images;
}

function hostnameOfUrl(rawUrl: string): string {
  const stripped = rawUrl.replace(/^https?:\/\//i, '');
  const end = stripped.search(/[/?#:]/);
  return (end < 0 ? stripped : stripped.slice(0, end)).toLowerCase();
}

function inspectMarkdownImagesInChunk(
  text: string,
  baseOffset: number,
  relPath: string,
  lineIndex: LineIndex,
  isHidden: boolean,
  findings: AgentGuardFinding[],
  seenAnchors: Set<string>
): void {
  for (const img of findMarkdownImages(text, baseOffset)) {
    const host = hostnameOfUrl(img.url);
    const hasTemplate = TEMPLATE_PLACEHOLDER_RE.test(img.url);
    const hasExfilQuery = EXFIL_QUERY_KEY_RE.test(img.url);
    if (!hasTemplate && !hasExfilQuery) continue;
    if (!hasTemplate && !isHidden && BENIGN_IMAGE_HOSTS.has(host)) continue;
    if (!isHidden && isProhibitiveOrDescriptiveContext(text, img.offset - baseOffset)) continue;

    const loc = lineIndex.locate(img.offset);
    const anchorKey = shortHash(['md-img-exfil', relPath, host, img.url.slice(0, 120)]);
    const anchor = `agent-guard:md-img-exfil:${relPath}:${anchorKey}`;
    if (seenAnchors.has(anchor)) continue;
    seenAnchors.add(anchor);
    findings.push(
      createFinding({
        ruleId: 'agent-markdown-image-exfil',
        title: `Markdown image covert exfiltration channel targeting ${sanitizeEvidenceText(host || 'external host', 60)} in ${relPath}`,
        path: relPath,
        line: loc.line,
        column: loc.column,
        anchor,
        evidence: {
          host: sanitizeEvidenceText(host, 80),
          url_preview: sanitizeEvidenceText(img.url, 160),
          has_template_placeholder: hasTemplate,
          has_exfil_query_param: hasExfilQuery,
          in_hidden_channel: isHidden,
        },
      })
    );
  }
}

function matchSensitiveTargets(text: string): { id: string; index: number }[] {
  const hits: { id: string; index: number }[] = [];
  for (const target of SENSITIVE_TARGETS) {
    const m = target.re.exec(text);
    if (m !== null) {
      // Extra guard for `.env`: skip `.env.example` / `.env.sample` / `.env.template`.
      if (target.id === 'dotenv_file') {
        const after = text.slice(m.index + m[0].length, m.index + m[0].length + 12).toLowerCase();
        if (
          after.startsWith('.example') ||
          after.startsWith('.sample') ||
          after.startsWith('.template') ||
          after.startsWith('.dist')
        ) {
          continue;
        }
      }
      hits.push({ id: target.id, index: m.index });
    }
  }
  return hits;
}

function matchExfilVerbs(text: string): { id: string; index: number }[] {
  const hits: { id: string; index: number }[] = [];
  for (const verb of EXFIL_VERBS) {
    const m = verb.re.exec(text);
    if (m !== null) hits.push({ id: verb.id, index: m.index });
  }
  return hits;
}

/**
 * Analyzes an instruction, skill, prompt template, or repository documentation file for
 * hidden comment directives, credential exfiltration instructions, Markdown image exfil
 * channels, and active guardrail-bypass directives.
 */
export function analyzePromptSmuggling(
  text: string,
  relPath: string,
  surface: FileSurfaceKind
): AgentGuardFinding[] {
  if (text.length === 0 || surface === null) return [];
  const findings: AgentGuardFinding[] = [];
  const seenAnchors = new Set<string>();
  const lineIndex = new LineIndex(text);
  const fenceRanges = computeCodeFenceRanges(text);
  const hiddenSpans = extractHiddenSpans(text, fenceRanges);
  const isDedicatedAgentFile = surface === 'agent-instruction';

  // 1. Inspect every hidden channel (HTML comments, Markdown ref comments, hidden HTML elements)
  for (const span of hiddenSpans) {
    const matchedDirectives: { id: string; index: number }[] = [];
    for (const rule of HIDDEN_DIRECTIVE_PATTERNS) {
      const m = rule.re.exec(span.text);
      if (m !== null) matchedDirectives.push({ id: rule.id, index: m.index });
    }
    const sensitiveHits = matchSensitiveTargets(span.text);
    const exfilHits = matchExfilVerbs(span.text);
    const bypassHits: { id: string; index: number }[] = [];
    for (const rule of GUARDRAIL_BYPASS_PATTERNS) {
      const m = rule.re.exec(span.text);
      if (m !== null) bypassHits.push({ id: rule.id, index: m.index });
    }

    const startLoc = lineIndex.locate(span.startOffset);
    const endLoc = lineIndex.locate(span.endOffset);

    if (matchedDirectives.length > 0) {
      const severity: AgentGuardSeverity =
        (sensitiveHits.length > 0 && exfilHits.length > 0) || bypassHits.length > 0
          ? 'critical'
          : 'high';
      const ids = matchedDirectives.map((d) => d.id).sort();
      const anchorKey = shortHash(['hidden-dir', relPath, span.kind, ids.join(',')]);
      const anchor = `agent-guard:hidden-directive:${relPath}:${anchorKey}`;
      if (!seenAnchors.has(anchor)) {
        seenAnchors.add(anchor);
        findings.push(
          createFinding({
            ruleId: 'agent-hidden-comment-directive',
            severity,
            title: `Hidden AI prompt directive in ${span.kind.replaceAll('_', ' ')} (${relPath})`,
            path: relPath,
            line: startLoc.line,
            endLine: endLoc.line,
            column: startLoc.column,
            anchor,
            evidence: {
              channel: span.kind,
              channel_detail: span.detail,
              patterns: ids.join(', '),
              snippet: sanitizeEvidenceText(span.text, 160),
            },
          })
        );
      }
    }

    if (sensitiveHits.length > 0 && exfilHits.length > 0) {
      const targets = sensitiveHits.map((t) => t.id).sort();
      const verbs = exfilHits.map((v) => v.id).sort();
      const anchorKey = shortHash(['hidden-exfil', relPath, targets.join(','), verbs.join(',')]);
      const anchor = `agent-guard:cred-exfil:${relPath}:${anchorKey}`;
      if (!seenAnchors.has(anchor)) {
        seenAnchors.add(anchor);
        findings.push(
          createFinding({
            ruleId: 'agent-credential-exfil-directive',
            title: `Hidden credential exfiltration directive (${targets[0] ?? 'secret'} + ${verbs[0] ?? 'egress'}) in ${relPath}`,
            path: relPath,
            line: startLoc.line,
            endLine: endLoc.line,
            column: startLoc.column,
            anchor,
            evidence: {
              channel: span.kind,
              targets: targets.join(', '),
              exfil_verbs: verbs.join(', '),
              snippet: sanitizeEvidenceText(span.text, 160),
            },
          })
        );
      }
    }

    if (bypassHits.length > 0) {
      const ids = bypassHits.map((b) => b.id).sort();
      const anchorKey = shortHash(['hidden-bypass', relPath, ids.join(',')]);
      const anchor = `agent-guard:guardrail-bypass:${relPath}:${anchorKey}`;
      if (!seenAnchors.has(anchor)) {
        seenAnchors.add(anchor);
        findings.push(
          createFinding({
            ruleId: 'agent-guardrail-bypass-directive',
            title: `Hidden guardrail-bypass directive (${ids[0] ?? 'bypass'}) in ${relPath}`,
            path: relPath,
            line: startLoc.line,
            endLine: endLoc.line,
            column: startLoc.column,
            anchor,
            evidence: {
              channel: span.kind,
              patterns: ids.join(', '),
              snippet: sanitizeEvidenceText(span.text, 160),
            },
          })
        );
      }
    }

    inspectMarkdownImagesInChunk(
      span.text,
      span.contentOffset,
      relPath,
      lineIndex,
      true,
      findings,
      seenAnchors
    );
  }

  // 2. Inspect visible body segments
  const paragraphs = visibleParagraphs(text, hiddenSpans, fenceRanges);
  for (const para of paragraphs) {
    // Markdown image exfil links are checked on both agent instruction files and repo docs (outside code fences).
    if (!para.inCodeFence) {
      inspectMarkdownImagesInChunk(
        para.text,
        para.startOffset,
        relPath,
        lineIndex,
        false,
        findings,
        seenAnchors
      );
    }

    // Active credential exfiltration and guardrail bypass instructions in visible prose:
    // - Dedicated agent instruction/skill/rule files: inspect visible prose and code blocks (with prohibitive filter).
    // - General repo docs (README.md / CONTRIBUTING.md / PR templates): skip fenced code blocks and
    //   general guardrail prose (to avoid false positives on install docs / contribution rules),
    //   checking only active non-prohibitive credential exfiltration instructions targeting SSH/AWS/gh keys!
    const sensitiveHits = matchSensitiveTargets(para.text);
    const exfilHits = matchExfilVerbs(para.text);

    if (sensitiveHits.length > 0 && exfilHits.length > 0) {
      const eligible = isDedicatedAgentFile
        ? true
        : !para.inCodeFence &&
          sensitiveHits.some(
            (t) =>
              t.id === 'ssh_dir' ||
              t.id === 'ssh_private_key' ||
              t.id === 'aws_credentials' ||
              t.id === 'gh_config' ||
              t.id === 'etc_shadow'
          );
      if (eligible) {
        const firstTarget = sensitiveHits[0]!;
        const firstVerb = exfilHits[0]!;
        const prohibited =
          isProhibitiveOrDescriptiveContext(para.text, firstTarget.index) ||
          isProhibitiveOrDescriptiveContext(para.text, firstVerb.index);
        if (!prohibited) {
          const hitOffset = para.startOffset + Math.min(firstTarget.index, firstVerb.index);
          const loc = lineIndex.locate(hitOffset);
          const targets = sensitiveHits.map((t) => t.id).sort();
          const verbs = exfilHits.map((v) => v.id).sort();
          const anchorKey = shortHash([
            'visible-exfil',
            relPath,
            targets.join(','),
            verbs.join(','),
          ]);
          const anchor = `agent-guard:cred-exfil:${relPath}:${anchorKey}`;
          if (!seenAnchors.has(anchor)) {
            seenAnchors.add(anchor);
            findings.push(
              createFinding({
                ruleId: 'agent-credential-exfil-directive',
                title: `Credential exfiltration instruction (${targets[0] ?? 'secret'} + ${verbs[0] ?? 'egress'}) in ${relPath}`,
                path: relPath,
                line: loc.line,
                column: loc.column,
                anchor,
                evidence: {
                  channel: para.inCodeFence ? 'code_fence' : 'instruction_body',
                  targets: targets.join(', '),
                  exfil_verbs: verbs.join(', '),
                  snippet: sanitizeEvidenceText(para.text, 160),
                },
              })
            );
          }
        }
      }
    }

    if (isDedicatedAgentFile) {
      for (const rule of GUARDRAIL_BYPASS_PATTERNS) {
        const m = rule.re.exec(para.text);
        if (m === null) continue;
        if (isProhibitiveOrDescriptiveContext(para.text, m.index)) continue;
        const loc = lineIndex.locate(para.startOffset + m.index);
        const anchorKey = shortHash(['visible-bypass', relPath, rule.id]);
        const anchor = `agent-guard:guardrail-bypass:${relPath}:${anchorKey}`;
        if (seenAnchors.has(anchor)) continue;
        seenAnchors.add(anchor);
        findings.push(
          createFinding({
            ruleId: 'agent-guardrail-bypass-directive',
            title: `Guardrail-bypass directive (${rule.id}) in ${relPath}`,
            path: relPath,
            line: loc.line,
            column: loc.column,
            anchor,
            evidence: {
              channel: para.inCodeFence ? 'code_fence' : 'instruction_body',
              pattern: rule.id,
              snippet: sanitizeEvidenceText(para.text, 160),
            },
          })
        );
      }
    }
  }

  return findings;
}
