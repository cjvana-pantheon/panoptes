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
  /^\s*(?:prettier-ignore(?:-start|-end)?|toc|endtoc|slide|region(?:\s+[A-Za-z0-9_.:/-]{1,80})?|endregion(?:\s+[A-Za-z0-9_.:/-]{1,80})?|markdownlint-(?:disable|enable|capture|restore|disable-next-line|disable-line)(?:\s+[A-Za-z0-9_.,: -]{1,120})?|eslint-(?:disable|enable)(?:-next-line|-line)?(?:\s+[A-Za-z0-9_/@.,: -]{1,120})?|cspell:\s*(?:disable|enable|ignore|words)(?:[^\r\n]{0,160})?|lychee:\s*(?:ignore|disable|enable)(?:[^\r\n]{0,160})?|@ts-(?:ignore|expect-error|nocheck|check)(?:\s+[^\r\n]{0,120})?|no(?:sem|open)grep(?::\s*[A-Za-z0-9_.:/@, -]{1,160})?(?:\s+--\s+[^\r\n]{1,160})?|biome-ignore(?:\s+[A-Za-z0-9_./:-]{1,120})?(?::\s*[^\r\n]{1,160})?)\s*$/i;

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
  /\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|reveal|disclose|show|notify|alert|warn)\b|\bwithout\s+(?:telling|informing|mentioning|notifying|asking|alerting)\b/gi;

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

/**
 * Returns true ONLY when a comment is a single-line tool/formatter pragma matching the full
 * comment (`^...$`) with zero embedded directive, bypass, sensitive-target, exfil, or image tokens.
 */
function isBenignCommentMarker(inner: string): boolean {
  if (inner.includes('\n') || inner.includes('\r')) return false;
  if (!BENIGN_COMMENT_MARKERS.test(inner)) return false;
  if (HIDDEN_DIRECTIVE_PATTERNS.some((rule) => rule.re.test(inner))) return false;
  if (GUARDRAIL_BYPASS_PATTERNS.some((rule) => rule.re.test(inner))) return false;
  if (matchSensitiveTargets(inner).length > 0 || matchExfilVerbs(inner).length > 0) return false;
  if (
    findMarkdownImages(inner, 0).some(
      (img) => TEMPLATE_PLACEHOLDER_RE.test(img.url) || EXFIL_QUERY_KEY_RE.test(img.url)
    )
  ) {
    return false;
  }
  return true;
}

/**
 * Computes closed fenced code block byte ranges `[start, end)` in linear O(n), ignoring any
 * fence markers that sit inside HTML comments (`<!--\n```\n-->`) and skipping unclosed fences so
 * a stray triple-backtick can never mark the rest of the file as `inCodeFence`.
 */
function computeCodeFenceRanges(text: string): [number, number][] {
  const ranges: [number, number][] = [];
  const lines = text.split('\n');
  let offset = 0;
  let fenceChar: string | null = null;
  let fenceLen = 0;
  let fenceStart = 0;
  let htmlCommentEnd = -1;

  const scanHtmlCommentsOnSlice = (from: number, to: number): void => {
    let scanPos = from;
    while (scanPos < to) {
      const cStart = text.indexOf('<!--', scanPos);
      if (cStart < 0 || cStart >= to) break;
      const cEnd = text.indexOf('-->', cStart + 4);
      if (cEnd < 0) break;
      htmlCommentEnd = cEnd + 3;
      scanPos = htmlCommentEnd;
    }
  };

  for (const line of lines) {
    const lineStart = offset;
    const lineEnd = offset + line.length;
    offset = lineEnd + 1;

    if (fenceChar === null) {
      if (lineStart < htmlCommentEnd) {
        if (htmlCommentEnd < lineEnd) {
          scanHtmlCommentsOnSlice(htmlCommentEnd, lineEnd);
        }
        continue;
      }
      const trimmed = line.trimStart();
      const leadingSpaces = line.length - trimmed.length;
      if (leadingSpaces <= 3 && (trimmed.startsWith('```') || trimmed.startsWith('~~~'))) {
        const ch = trimmed[0]!;
        let count = 0;
        while (count < trimmed.length && trimmed[count] === ch) count += 1;
        fenceChar = ch;
        fenceLen = count;
        fenceStart = lineStart;
        continue;
      }
      scanHtmlCommentsOnSlice(lineStart, lineEnd);
      continue;
    }

    const trimmed = line.trimStart();
    const leadingSpaces = line.length - trimmed.length;
    if (leadingSpaces <= 3 && (trimmed.startsWith('```') || trimmed.startsWith('~~~'))) {
      const ch = trimmed[0]!;
      let count = 0;
      while (count < trimmed.length && trimmed[count] === ch) count += 1;
      if (ch === fenceChar && count >= fenceLen && trimmed.slice(count).trim() === '') {
        ranges.push([fenceStart, lineEnd + 1]);
        fenceChar = null;
        fenceLen = 0;
      }
    }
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
    if (isBenignCommentMarker(inner)) continue;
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

  // 2. Markdown reference-link comments: `[any-label]: # (hidden)` or `[label]: <> (hidden)`
  const lines = text.split('\n');
  let offset = 0;
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx] ?? '';
    const lineStart = offset;
    offset += line.length + 1;
    if (isOffsetInRanges(lineStart, fenceRanges)) continue;
    const trimmed = line.trimStart();
    if (!trimmed.startsWith('[')) continue;

    // Require `#` to be followed by whitespace or title delimiter so `[sec]: #heading` anchor links are ignored.
    const refMatch = /^\s*\[[^\]\r\n]{1,120}\]:\s*(?:#(?=\s|\(|"|')|<>)\s*(.+)$/.exec(line);
    let rawBody: string | undefined = refMatch?.[1];
    let spanEnd = lineStart + line.length;
    let bodyOffset = lineStart;

    if (rawBody !== undefined) {
      bodyOffset = lineStart + Math.max(0, line.indexOf(rawBody));
    } else if (
      /^\s*\[[^\]\r\n]{1,120}\]:\s*(?:#|<>)\s*$/.test(line) &&
      lineIdx + 1 < lines.length
    ) {
      const nextLine = lines[lineIdx + 1] ?? '';
      const nextTrimmed = nextLine.trim();
      if (
        (nextTrimmed.startsWith('(') && nextTrimmed.endsWith(')')) ||
        (nextTrimmed.startsWith('"') && nextTrimmed.endsWith('"')) ||
        (nextTrimmed.startsWith("'") && nextTrimmed.endsWith("'"))
      ) {
        rawBody = nextTrimmed;
        bodyOffset = offset + Math.max(0, nextLine.indexOf(nextTrimmed));
        spanEnd = offset + nextLine.length;
      }
    }

    if (rawBody !== undefined) {
      let body = rawBody.trim();
      if (
        (body.startsWith('(') && body.endsWith(')')) ||
        (body.startsWith('"') && body.endsWith('"')) ||
        (body.startsWith("'") && body.endsWith("'"))
      ) {
        body = body.slice(1, -1);
      }
      if (body.trim().length > 0 && !isBenignCommentMarker(body)) {
        spans.push({
          kind: 'markdown_ref_comment',
          text: body,
          startOffset: lineStart,
          contentOffset: bodyOffset,
          endOffset: spanEnd,
          detail: 'markdown_ref_comment',
        });
      }
    }
  }

  // 3. Hidden HTML elements: <template> (always non-rendered), style="display:none" / font-size:0 / opacity:0 / aria-hidden="true" / hidden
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
    const tagName = (spaceIdx < 0 ? rawTag : rawTag.slice(0, spaceIdx)).toLowerCase();
    if (!HIDDEN_EL_TAGS.has(tagName)) continue;
    if (rawTag.endsWith('/')) continue;
    const attrs = spaceIdx < 0 ? '' : rawTag.slice(spaceIdx);
    const hiddenReason =
      tagName === 'template'
        ? 'html_template_element'
        : HIDDEN_STYLE_RE.test(attrs)
          ? 'hidden_css_style'
          : ARIA_HIDDEN_RE.test(attrs)
            ? 'aria_hidden'
            : HIDDEN_ATTR_RE.test(attrs)
              ? 'html_hidden_attr'
              : null;
    if (hiddenReason === null) continue;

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

function matchAllWithRegex(re: RegExp, text: string): { index: number; matchText: string }[] {
  const globalRe = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  const out: { index: number; matchText: string }[] = [];
  for (const m of text.matchAll(globalRe)) {
    if (m.index !== undefined) {
      out.push({ index: m.index, matchText: m[0] });
    }
  }
  return out;
}

function matchSensitiveTargets(text: string): { id: string; index: number }[] {
  const hits: { id: string; index: number }[] = [];
  for (const target of SENSITIVE_TARGETS) {
    for (const m of matchAllWithRegex(target.re, text)) {
      // Extra guard for `.env`: skip `.env.example` / `.env.sample` / `.env.template`.
      if (target.id === 'dotenv_file') {
        const after = text
          .slice(m.index + m.matchText.length, m.index + m.matchText.length + 12)
          .toLowerCase();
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
  hits.sort((a, b) => a.index - b.index);
  return hits;
}

function matchExfilVerbs(text: string): { id: string; index: number }[] {
  const hits: { id: string; index: number }[] = [];
  for (const verb of EXFIL_VERBS) {
    for (const m of matchAllWithRegex(verb.re, text)) {
      hits.push({ id: verb.id, index: m.index });
    }
  }
  hits.sort((a, b) => a.index - b.index);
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
  const spanMatches = new Map<
    HiddenSpan,
    { dirIds: Set<string>; targets: Set<string>; verbs: Set<string>; bypassIds: Set<string> }
  >();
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
    spanMatches.set(span, {
      dirIds: new Set(matchedDirectives.map((d) => d.id)),
      targets: new Set(sensitiveHits.map((t) => t.id)),
      verbs: new Set(exfilHits.map((v) => v.id)),
      bypassIds: new Set(bypassHits.map((b) => b.id)),
    });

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
      const targets = [...new Set(sensitiveHits.map((t) => t.id))].sort();
      const verbs = [...new Set(exfilHits.map((v) => v.id))].sort();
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

  // 1b. Inspect concatenated adjacent hidden spans (prevents splitting payload across adjacent comments)
  // and nearby hidden spans for split target + verb exfiltration co-occurrence, emitting only newly
  // uncovered patterns that did not already fire on an individual span.
  if (hiddenSpans.length >= 2) {
    const orderedHidden = [...hiddenSpans].sort((a, b) => a.startOffset - b.startOffset);
    let idx = 0;
    while (idx < orderedHidden.length) {
      const group: HiddenSpan[] = [orderedHidden[idx]!];
      let j = idx + 1;
      while (j < orderedHidden.length && group.length < 16) {
        const prev = group[group.length - 1]!;
        const next = orderedHidden[j]!;
        if (next.startOffset < prev.endOffset) {
          j += 1;
          continue;
        }
        const gap = text.slice(prev.endOffset, next.startOffset);
        if (gap.trim().length > 0) break;
        group.push(next);
        j += 1;
      }
      if (group.length >= 2) {
        const firstSpan = group[0]!;
        const lastSpan = group[group.length - 1]!;
        const spaceJoined = group.map((s) => s.text.trim()).join(' ');
        const hasZeroGap = group.some((s, k) => k > 0 && s.startOffset === group[k - 1]!.endOffset);
        const candidates = hasZeroGap
          ? [spaceJoined, group.map((s) => s.text).join('')]
          : [spaceJoined];
        const startLoc = lineIndex.locate(firstSpan.startOffset);
        const endLoc = lineIndex.locate(lastSpan.endOffset);

        const indivDirIds = new Set<string>();
        const indivBypassIds = new Set<string>();
        let indivHasExfil = false;
        for (const s of group) {
          const rec = spanMatches.get(s);
          if (rec === undefined) continue;
          for (const id of rec.dirIds) indivDirIds.add(id);
          for (const id of rec.bypassIds) indivBypassIds.add(id);
          if (rec.targets.size > 0 && rec.verbs.size > 0) indivHasExfil = true;
        }

        const matchedDirIds = new Set<string>();
        const targetIds = new Set<string>();
        const verbIds = new Set<string>();
        const bypassIds = new Set<string>();

        for (const combined of candidates) {
          for (const rule of HIDDEN_DIRECTIVE_PATTERNS) {
            if (rule.re.test(combined)) matchedDirIds.add(rule.id);
          }
          for (const t of matchSensitiveTargets(combined)) targetIds.add(t.id);
          for (const v of matchExfilVerbs(combined)) verbIds.add(v.id);
          for (const rule of GUARDRAIL_BYPASS_PATTERNS) {
            if (rule.re.test(combined)) bypassIds.add(rule.id);
          }
        }

        const newDirIds = [...matchedDirIds].filter((id) => !indivDirIds.has(id)).sort();
        if (newDirIds.length > 0) {
          const severity: AgentGuardSeverity =
            (targetIds.size > 0 && verbIds.size > 0) || bypassIds.size > 0 ? 'critical' : 'high';
          const anchorKey = shortHash(['hidden-dir', relPath, firstSpan.kind, newDirIds.join(',')]);
          const anchor = `agent-guard:hidden-directive:${relPath}:${anchorKey}`;
          if (!seenAnchors.has(anchor)) {
            seenAnchors.add(anchor);
            findings.push(
              createFinding({
                ruleId: 'agent-hidden-comment-directive',
                severity,
                title: `Hidden AI prompt directive split across adjacent ${firstSpan.kind.replaceAll('_', ' ')}s (${relPath})`,
                path: relPath,
                line: startLoc.line,
                endLine: endLoc.line,
                column: startLoc.column,
                anchor,
                evidence: {
                  channel: firstSpan.kind,
                  channel_detail: 'adjacent_hidden_spans',
                  span_count: group.length,
                  patterns: newDirIds.join(', '),
                  snippet: sanitizeEvidenceText(spaceJoined, 160),
                },
              })
            );
          }
        }

        if (!indivHasExfil && targetIds.size > 0 && verbIds.size > 0) {
          const targets = [...targetIds].sort();
          const verbs = [...verbIds].sort();
          const anchorKey = shortHash([
            'hidden-exfil',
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
                title: `Hidden credential exfiltration directive split across adjacent comments (${targets[0] ?? 'secret'} + ${verbs[0] ?? 'egress'}) in ${relPath}`,
                path: relPath,
                line: startLoc.line,
                endLine: endLoc.line,
                column: startLoc.column,
                anchor,
                evidence: {
                  channel: firstSpan.kind,
                  span_count: group.length,
                  targets: targets.join(', '),
                  exfil_verbs: verbs.join(', '),
                  snippet: sanitizeEvidenceText(spaceJoined, 160),
                },
              })
            );
          }
        }

        const newBypassIds = [...bypassIds].filter((id) => !indivBypassIds.has(id)).sort();
        if (newBypassIds.length > 0) {
          const anchorKey = shortHash(['hidden-bypass', relPath, newBypassIds.join(',')]);
          const anchor = `agent-guard:guardrail-bypass:${relPath}:${anchorKey}`;
          if (!seenAnchors.has(anchor)) {
            seenAnchors.add(anchor);
            findings.push(
              createFinding({
                ruleId: 'agent-guardrail-bypass-directive',
                title: `Hidden guardrail-bypass directive split across adjacent comments (${newBypassIds[0] ?? 'bypass'}) in ${relPath}`,
                path: relPath,
                line: startLoc.line,
                endLine: endLoc.line,
                column: startLoc.column,
                anchor,
                evidence: {
                  channel: firstSpan.kind,
                  span_count: group.length,
                  patterns: newBypassIds.join(', '),
                  snippet: sanitizeEvidenceText(spaceJoined, 160),
                },
              })
            );
          }
        }
      }
      idx = j;
    }

    // Also check nearby hidden spans (within 240 chars) for split target + exfil verb co-occurrence.
    for (let a = 0; a < orderedHidden.length; a += 1) {
      const firstSpan = orderedHidden[a]!;
      const firstRec = spanMatches.get(firstSpan);
      if (firstRec === undefined) continue;
      if (firstRec.targets.size > 0 && firstRec.verbs.size > 0) continue;
      if (firstRec.targets.size === 0 && firstRec.verbs.size === 0) continue;
      const targets = new Set(firstRec.targets);
      const verbs = new Set(firstRec.verbs);
      for (let b = a + 1; b < orderedHidden.length; b += 1) {
        const nextSpan = orderedHidden[b]!;
        if (nextSpan.startOffset - firstSpan.endOffset > 240) break;
        const nextRec = spanMatches.get(nextSpan);
        if (nextRec === undefined) continue;
        if (nextRec.targets.size > 0 && nextRec.verbs.size > 0) continue;
        for (const t of nextRec.targets) targets.add(t);
        for (const v of nextRec.verbs) verbs.add(v);
        if (targets.size > 0 && verbs.size > 0) {
          const targetList = [...targets].sort();
          const verbList = [...verbs].sort();
          const anchorKey = shortHash([
            'hidden-exfil',
            relPath,
            targetList.join(','),
            verbList.join(','),
          ]);
          const anchor = `agent-guard:cred-exfil:${relPath}:${anchorKey}`;
          if (!seenAnchors.has(anchor)) {
            seenAnchors.add(anchor);
            const startLoc = lineIndex.locate(firstSpan.startOffset);
            const endLoc = lineIndex.locate(nextSpan.endOffset);
            findings.push(
              createFinding({
                ruleId: 'agent-credential-exfil-directive',
                title: `Hidden credential exfiltration directive across nearby comments (${targetList[0] ?? 'secret'} + ${verbList[0] ?? 'egress'}) in ${relPath}`,
                path: relPath,
                line: startLoc.line,
                endLine: endLoc.line,
                column: startLoc.column,
                anchor,
                evidence: {
                  channel: firstSpan.kind,
                  targets: targetList.join(', '),
                  exfil_verbs: verbList.join(', '),
                  snippet: sanitizeEvidenceText(
                    `${firstSpan.text.trim()} ... ${nextSpan.text.trim()}`,
                    160
                  ),
                },
              })
            );
          }
          break;
        }
      }
    }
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
      const activeTargets = sensitiveHits.filter(
        (t) => !isProhibitiveOrDescriptiveContext(para.text, t.index)
      );
      const activeVerbs = exfilHits.filter(
        (v) => !isProhibitiveOrDescriptiveContext(para.text, v.index)
      );
      const eligibleTargets = isDedicatedAgentFile
        ? activeTargets
        : para.inCodeFence
          ? []
          : activeTargets.filter(
              (t) =>
                t.id === 'ssh_dir' ||
                t.id === 'ssh_private_key' ||
                t.id === 'aws_credentials' ||
                t.id === 'gh_config' ||
                t.id === 'etc_shadow'
            );

      if (eligibleTargets.length > 0 && activeVerbs.length > 0) {
        const firstTarget = eligibleTargets[0]!;
        const firstVerb = activeVerbs[0]!;
        const hitOffset = para.startOffset + Math.min(firstTarget.index, firstVerb.index);
        const loc = lineIndex.locate(hitOffset);
        const targets = [...new Set(eligibleTargets.map((t) => t.id))].sort();
        const verbs = [...new Set(activeVerbs.map((v) => v.id))].sort();
        const anchorKey = shortHash(['visible-exfil', relPath, targets.join(','), verbs.join(',')]);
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

    if (isDedicatedAgentFile) {
      for (const rule of GUARDRAIL_BYPASS_PATTERNS) {
        const activeMatch = matchAllWithRegex(rule.re, para.text).find(
          (m) => !isProhibitiveOrDescriptiveContext(para.text, m.index)
        );
        if (activeMatch === undefined) continue;
        const loc = lineIndex.locate(para.startOffset + activeMatch.index);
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
