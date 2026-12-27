import { z } from 'zod';
import {
  ACTOR_KINDS,
  ALERT_STATES,
  CASE_STATUSES,
  CASE_VERDICTS,
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  SEVERITIES,
  ANALYSIS_VERDICTS,
} from './enums.js';
import { TIMELINE_CATEGORIES, timelineStateSchema } from './timeline.js';
import { PROVIDER_NAMES } from './providers.js';
export const RUN_OUTCOMES = [
  'running',
  'draft',
  'failed',
  'stale',
  'accepted',
  'dismissed',
] as const;
export const RUN_FAILURES = ['timeout', 'unavailable', 'invalid', 'interrupted'] as const;
export const RUN_FAILURE_CATEGORIES = [
  'wire_not_json',
  'wire_schema',
  'wire_empty',
  'wire_truncated',
  'wire_filtered',
  'citation_out_of_range',
  'verdict_unsupported',
  'prose_redacted_empty',
  'prose_format_invalid',
  'prose_too_long',
  'schema_invalid',
  'provider_unavailable',
  'provider_rate_limited',
  'provider_budget',
  'provider_timeout',
  'provider_refused',
  'stale_evidence',
  'lease_expired',
  'interrupted',
] as const;
export type RunFailureCategory = (typeof RUN_FAILURE_CATEGORIES)[number];

export const RUN_FAILURE_STAGES = ['wire', 'local_validation', 'provider', 'lifecycle'] as const;
export type RunFailureStage = (typeof RUN_FAILURE_STAGES)[number];

export function failureStageForCategory(category: RunFailureCategory): RunFailureStage {
  switch (category) {
    case 'wire_not_json':
    case 'wire_schema':
    case 'wire_empty':
    case 'wire_truncated':
    case 'wire_filtered':
      return 'wire';
    case 'citation_out_of_range':
    case 'verdict_unsupported':
    case 'prose_redacted_empty':
    case 'prose_format_invalid':
    case 'prose_too_long':
    case 'schema_invalid':
      return 'local_validation';
    case 'provider_unavailable':
    case 'provider_rate_limited':
    case 'provider_budget':
    case 'provider_timeout':
    case 'provider_refused':
      return 'provider';
    case 'stale_evidence':
    case 'lease_expired':
    case 'interrupted':
      return 'lifecycle';
  }
}

export const MODEL_CALL_OUTCOMES = [
  'succeeded',
  'invalid_output',
  'provider_error',
  'budget_refused',
  'anomaly',
  'in_flight',
  'released',
] as const;
export type ModelCallOutcome = (typeof MODEL_CALL_OUTCOMES)[number];

export const INVESTIGATOR_BLOCKERS = [
  'switched_off',
  'zdr_not_enforced',
  'key_missing',
  'profile_held',
  'budget_exceeded',
] as const;
export type InvestigatorBlocker = (typeof INVESTIGATOR_BLOCKERS)[number];

export const RUNNER_KINDS = ['codex', 'model_provider'] as const;
export type RunnerKind = (typeof RUNNER_KINDS)[number];
const run = z.object({
  id: z.guid(),
  item_id: z.guid(),
  case_id: z.guid(),
  runner_id: z.guid().nullable(),
  runner_kind: z.enum(RUNNER_KINDS),
  model_call_id: z.guid().nullable(),
  evidence_hash: z.string(),
  started_at: z.date(),
  finished_at: z.date().nullable(),
  outcome: z.enum(RUN_OUTCOMES),
  failure: z.enum(RUN_FAILURES).nullable(),
  failure_category: z.enum(RUN_FAILURE_CATEGORIES).nullable(),
  reviewed_by: z.guid().nullable(),
  reviewed_at: z.date().nullable(),
  input_tokens: z.int().nullable(),
  output_tokens: z.int().nullable(),
});
export const RUNNER_STATES = ['connecting', 'online', 'limited', 'unavailable'] as const;
export const settingsSchema = z.strictObject({
  enabled: z.boolean(),
  attempt_limit: z.int().min(1).max(100),
  reserve_percent: z.int().min(0).max(95),
});
export const pairingSchema = z.strictObject({
  fingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  prefix: z.string().regex(/^[A-Za-z0-9]{8}$/),
  pairing_code: z.string().regex(/^[A-F0-9]{6}$/),
});
export const limitsSchema = settingsSchema.extend({
  revision: z.int().nonnegative(),
  linked: z.boolean(),
  runner_state: z.enum(RUNNER_STATES).nullable(),
  attempts: z.int(),
  tokens: z.int(),
  pending: z.boolean(),
});
const preference = z.object({
  account_id: z.guid(),
  paired_id: z.guid().nullable(),
  checked_at: z.date().nullable(),
  runner_state: z.enum(RUNNER_STATES).nullable(),
  revision: z.int().nonnegative(),
  ...settingsSchema.shape,
});
export const investigatorRecords = {
  investigator_preferences: {
    schema: preference,
    row: preference,
    fromRow: (row: unknown) => preference.parse(row),
    untrusted: [],
  },
  investigator_runs: {
    schema: run,
    row: run,
    fromRow: (row: unknown) => run.parse(row),
    untrusted: [],
  },
} as const;

export const CASE_TARGET_KINDS = [
  'user',
  'admin',
  'api_key',
  'share_link',
  'organisation',
  'organization',
  'org',
  'project',
  'account',
  'team',
  'invitation',
  'member',
  'session',
  'export',
  'file',
  'workspace',
  'repository',
  'repo',
  'package',
  'site',
  'deployment',
  'provider_feed',
  'service',
  'integration',
  'billing',
  'subscription',
  'invoice',
  'role',
  'event',
  'asset',
  'share_family',
  'webhook_provider',
  'cron_job',
  'db_table',
  'db_function',
] as const;
// Notes are plain text, never instructions. Accept ordinary words and punctuation,
// withholding credential-bearing clauses, machine data and ambiguous values before
// applying a display bound. Keep this pure so the runner can check the same input.
const hidden = '[redacted]';
const secretClause =
  /(?:password|passwd|passphrase|secret|token|credential|authorization|cookie|bearer|webhook|signature|private[_.-]?key|api[_.-]?key|access[_.-]?key|connection[_.-]?string|client[_.-]?key|session[_.-]?(?:id|key)|signing[_.-]?key|recovery[_.-]?code|pairing[_.-]?code|database[_.-]?url|(?:^|[\W_])(?:basic|pwd|auth|jwt|otp|pin|dsn|key|code|mnemonic|passcode|passkey|seed|totp|sid)(?:\b|_)|[=:{}<>])/i;
const jwtPrefix = /(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{6,}/;
const opaque =
  /[a-z0-9]{16,}|[a-z0-9_-]{25,}|\d{5,}|(?:panoptes|pansl|sk|pk|rk|whsec|gh[pousr]|github_pat|xox[baprs]|sbp|eyj|akia|asia)[_-][a-z0-9]|[a-z]\d[a-z0-9]|\d[a-z]+\d|(?:\d+\.){2}|[^\w.,!?()' -]/i;
const mixedCase = /[a-z][A-Z][a-zA-Z0-9]+[A-Z]|[A-Z]{10,}/;
const clock = /^(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?[.,]?$/;
const citation = /^\[(?:[1-9]|[1-4]\d|50)\][.,]?$/;
const activity = new Set<string>(EVENT_ACTIONS);
const heading =
  /^(?:note|notes|status|reported|assessment|assessments|follow-up|follow-ups|result|results|impact|impacts|action|actions|summary|alert|alerts|observation|observations|observed|reason|reasons|incident|incidents|case|cases|exports|reads|outcome|outcomes|update|updates|evidence|limit|limits|limitation|limitations|gap|gaps|fact|facts|rationale|timeline|context|caveat|caveats|attribution|unknown|unknowns|scope|signal|signals|event|events|finding|findings|detail|details|recommendation|recommendations|next|step|steps|question|questions|verdict|confidence|uncertainty|uncertainties|redaction|redactions|sampling|missing|background|overview|conclusion|conclusions|analysis|activity|behavior|risk|risks|severity|window|period|duration|actor|actors|service|services|target|targets|source|sources):$/i;
export function redactCaseText(text: string): string {
  if (!text.isWellFormed() || text.length > 20_000) return hidden;
  const normalized = text.normalize('NFKC').replaceAll(/\s+/gu, ' ').trim();
  if (!normalized) return '';
  if (/-----|BEGIN [A-Z ]*KEY|\p{Cf}/iu.test(normalized)) return hidden;
  const words: string[] = [];
  for (const word of normalized.split(' ')) {
    if (
      clock.test(word) ||
      heading.test(word) ||
      citation.test(word) ||
      activity.has(word.replace(/[.,]$/, ''))
    ) {
      words.push(word);
      continue;
    }
    // A credential value can contain spaces or line breaks. Never keep a
    // suffix after a credential label, key-value pair or structured fragment.
    const stop = secretClause.test(word);
    if (stop || jwtPrefix.test(word) || opaque.test(word) || mixedCase.test(word)) {
      if (words.at(-1) !== hidden) words.push(hidden);
      if (stop) break;
    } else words.push(word);
  }
  return words.join(' ');
}

// Fail-closed prose redactor for model-generated brief summary and rationale fields ONLY.
// Inputs sent to the model already passed strict redactCaseText and scrubKeyShapes, so this
// preserves legitimate English security terminology and non-secret section headings while
// still redacting PEM blocks, URLs, emails, IPs, opaque tokens, prefixed key shapes,
// key-value assignments, unlisted header labels and explicit credential-value clauses.
const proseDomainTerms = new Set<string>([...EVENT_ACTIONS, ...CASE_TARGET_KINDS]);
const proseIsoTimestamp =
  /^\(?\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,6})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\)?[.,;!?]?$/;
const proseClock = /^\(?(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?Z?\)?[.,;!?]?$/;
const prosePercent = /^\(?\d{1,3}(?:\.\d{1,2})?%\)?[.,;!?]?$/;
const proseCitation = /^\(?\[(?:[1-9]|[1-4]\d|50)\]\)?[.,;!?]?$/;
const proseUrl = /^[a-z][a-z0-9+.-]*:\/\//i;
const proseIpv6 = /^(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i;
const proseKeyPrefix =
  /(?:^|[^a-z0-9])(?:(?:panoptes|pansl|sk|pk|rk|whsec|gh[pousr]|github_pat|xox[baprs]|sbp|akia|asia|glpat|pypi|npm|sq0(?:atp|csp))[_-][a-z0-9]|sb_secret_[a-z0-9]|aiza[a-z0-9_-]{10,}|age-secret-key-1[a-z0-9]{10,}|sg\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,})/i;
const proseJwtPrefix = jwtPrefix;
const proseAwsKey = /(?:^|[^A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?:$|[^A-Za-z0-9])/;
const proseOpaque =
  /[a-z0-9]{16,}|[a-z0-9_-]{25,}|\d{5,}|[a-z]\d[a-z0-9]|\d[a-z]+\d|(?:\d+\.){2}|[^\w.,!?()' -]/i;
const proseSecretHeadingStem =
  /^(?:password|passwords|passwd|passphrase|passphrases|secret|secrets|token|tokens|credential|credentials|authorization|auth|cookie|cookies|bearer|basic|webhook|webhooks|signature|signatures|key|keys|code|codes|pwd|jwt|jwts|otp|otps|pin|pins|dsn|mnemonic|passcode|passcodes|passkey|passkeys|seed|totp|sid|header|headers|host|hostname|url|uri|link|links|endpoint|email|emails|address|ip|ipv4|ipv6|user|username|login|client|session|access|private|signing|recovery|pairing|database|connection|proxy|cert|certificate|hash|digest|salt|nonce|hmac|oauth|saml|oidc|ssh|tls|ssl|pgp|gpg|smtp|imap|ldap|value|values)$|(?:password|passwd|passphrase|secret|token|credential|authorization|cookie|bearer|webhook|signature|apikey|key)$/i;
const proseSecretWord =
  /^(?:password|passwd|passphrase|secret|token|credential|authorization|cookie|bearer|basic|webhook|signature|key|code|pwd|jwt|otp|pin|dsn|mnemonic|passcode|passkey|seed|totp|sid|auth|api[_.-]key|private[_.-]key|access[_.-]key|signing[_.-]key|session[_.-](?:id|key)|client[_.-](?:key|secret)|connection[_.-]string|database[_.-]url|recovery[_.-]code|pairing[_.-]code)$/i;
const proseSecretFragment =
  /(?:password|passwd|passphrase|secret|token|credential|authorization|cookie|bearer|webhook|signature|apikey|privatekey|accesskey|signingkey|sessionkey|clientkey|databaseurl|connectionstring|passcode|passkey|totp|hmac|jwt|otp|dsn)/i;
const proseCredentialModifier =
  /^(?:api|access|private|secret|signing|session|client|refresh|auth|authentication|authorization|bearer|basic|recovery|pairing|database|connection|webhook|master|encryption|ssh|tls|hmac|oauth|x-api|x-auth|custom|user|account|service|admin|root|db|smtp|provider)$/i;
const proseBearerFollowups = new Set([
  'token',
  'tokens',
  'auth',
  'authentication',
  'authorization',
  'credential',
  'credentials',
  'header',
  'headers',
  'scheme',
  'access',
  'of',
]);
const proseNumericCodeLabels = new Set(['otp', 'pin', 'totp', 'passcode']);
const proseValueAssignableLabels = new Set([
  'password',
  'passwd',
  'passphrase',
  'secret',
  'token',
  'key',
  'pin',
  'otp',
  'pwd',
  'passcode',
  'credential',
]);
const prosePredicateSuffix = /^[a-z]{4,15}(?:ed|ing|able|ible|ive|ful|less|ous|ly)$/;
const proseSafePredicates = new Set([
  '[redacted]',
  'a',
  'an',
  'the',
  'not',
  'no',
  'never',
  'none',
  'still',
  'already',
  'also',
  'only',
  'just',
  'now',
  'then',
  'yet',
  'likely',
  'unlikely',
  'possibly',
  'probably',
  'potentially',
  'apparently',
  'presumably',
  'currently',
  'recently',
  'previously',
  'normally',
  'usually',
  'typically',
  'being',
  'been',
  'active',
  'inactive',
  'valid',
  'invalid',
  'expired',
  'revoked',
  'rotated',
  'changed',
  'unchanged',
  'modified',
  'updated',
  'created',
  'deleted',
  'removed',
  'replaced',
  'reset',
  'cleared',
  'issued',
  'generated',
  'granted',
  'denied',
  'rejected',
  'accepted',
  'blocked',
  'allowed',
  'enabled',
  'disabled',
  'configured',
  'present',
  'absent',
  'missing',
  'unavailable',
  'available',
  'unknown',
  'unclear',
  'ambiguous',
  'unverified',
  'verified',
  'unconfirmed',
  'confirmed',
  'expected',
  'unexpected',
  'consistent',
  'inconsistent',
  'sufficient',
  'insufficient',
  'suspicious',
  'benign',
  'legitimate',
  'authorized',
  'unauthorized',
  'compromised',
  'exposed',
  'leaked',
  'reused',
  'shared',
  'dormant',
  'stale',
  'old',
  'new',
  'weak',
  'strong',
  'protected',
  'encrypted',
  'hashed',
  'redacted',
  'masked',
  'hidden',
  'omitted',
  'required',
  'optional',
  'used',
  'needed',
  'held',
  'owned',
  'managed',
  'controlled',
  'stored',
  'cached',
  'sent',
  'received',
  'logged',
  'recorded',
  'observed',
  'reported',
  'noted',
  'listed',
  'shown',
  'visible',
  'cited',
  'referenced',
  'linked',
  'associated',
  'related',
  'connected',
  'tied',
  'bound',
  'scoped',
  'limited',
  'restricted',
  'subject',
  'public',
  'private',
  'internal',
  'external',
  'local',
  'remote',
  'part',
  'one',
  'in',
  'on',
  'at',
  'for',
  'from',
  'to',
  'of',
  'with',
  'without',
  'under',
  'over',
  'within',
  'outside',
  'between',
  'among',
  'too',
  'very',
  'more',
  'less',
  'most',
  'so',
  'as',
  'than',
  'whether',
  'empty',
  'blank',
  'null',
  'set',
  'unset',
  'short',
  'long',
  'high',
  'low',
]);

function stripProsePunctuation(word: string): string {
  return word.replace(/^[("']+|[.,!?;)"']+$/g, '');
}

function isPureProsePunctuation(word: string): boolean {
  return /^(?:\.{1,3}|[\u2013\u2014])$/.test(word);
}

function isSafeProseHeading(word: string): boolean {
  if (heading.test(word)) return true;
  if (!/^[A-Za-z]{2,24}:$/.test(word)) return false;
  return !proseSecretHeadingStem.test(word.slice(0, -1).toLowerCase());
}

function isStructuredSecretIdentifier(core: string): boolean {
  if (proseDomainTerms.has(core)) return false;
  if (/^x-[a-z0-9-]+$/i.test(core)) return true;
  if (/[_.]/.test(core)) {
    if (proseSecretWord.test(core)) return true;
    const parts = core.split(/[_.]+/);
    if (parts.some((part) => proseSecretWord.test(part) || proseSecretFragment.test(part))) {
      return true;
    }
  }
  if (
    /[a-z][A-Z]/.test(core) &&
    (proseSecretFragment.test(core) || /(?:Key|Code|Pwd|Auth|Sid|Pin)$/.test(core))
  ) {
    return true;
  }
  return false;
}

function isProseOpaque(word: string): boolean {
  if (word === hidden) return false;
  if (
    proseClock.test(word) ||
    proseIsoTimestamp.test(word) ||
    proseCitation.test(word) ||
    prosePercent.test(word) ||
    isPureProsePunctuation(word)
  ) {
    return false;
  }
  const core = stripProsePunctuation(word);
  if (!core) return true;
  if (proseDomainTerms.has(core)) return false;
  return (
    proseKeyPrefix.test(word) ||
    proseJwtPrefix.test(word) ||
    proseAwsKey.test(word) ||
    proseOpaque.test(core) ||
    mixedCase.test(core)
  );
}

function isProseSecretValue(word: string, numericCode: boolean): boolean {
  if (word === hidden || isPureProsePunctuation(word) || isSafeProseHeading(word)) return false;
  if (/[=:{}<>]/.test(word)) return true;
  if (/^["']|["']$/.test(word)) return true;
  const core = stripProsePunctuation(word);
  if (!core) return false;
  if (numericCode && /^\d{4,10}$/.test(core)) return true;
  if (isProseOpaque(word)) return true;
  if (isStructuredSecretIdentifier(core)) return true;
  if (/[a-z]\d|\d[a-z]/i.test(core) || /[a-z][A-Z]/.test(core)) return true;
  return false;
}

function isProseSingleTokenColonValue(word: string): boolean {
  const core = stripProsePunctuation(word);
  return proseUrl.test(core) || proseIpv6.test(core);
}

function startsProseSecretClause(tokens: readonly string[], index: number, depth = 0): boolean {
  const word = tokens[index];
  if (word === undefined || word === hidden) return false;
  if (/[={}<>]/.test(word)) return true;
  if (word.includes(':')) {
    if (proseClock.test(word) || proseIsoTimestamp.test(word) || isSafeProseHeading(word)) {
      return false;
    }
    if (word.endsWith(':')) return true;
    return !isProseSingleTokenColonValue(word);
  }
  const next = tokens[index + 1];
  if (next !== undefined && next.startsWith('=') && !/[.!?]$/.test(word)) return true;
  const core = stripProsePunctuation(word);
  if (!core) return false;
  if (isStructuredSecretIdentifier(core)) return true;
  const endsClause = /[.,!?;)]$/.test(word);
  if (!endsClause && next !== undefined) {
    if (proseSecretWord.test(core)) {
      const lower = core.toLowerCase();
      if (lower === 'bearer') {
        if (
          next !== hidden &&
          !isPureProsePunctuation(next) &&
          !proseBearerFollowups.has(stripProsePunctuation(next).toLowerCase())
        ) {
          return true;
        }
      } else if (isProseSecretValue(next, proseNumericCodeLabels.has(lower))) {
        return true;
      } else if (/^(?:is|was|equals)$/i.test(next)) {
        const value = tokens[index + 2];
        if (value !== undefined && value !== hidden && !isPureProsePunctuation(value)) {
          const isNumeric = proseNumericCodeLabels.has(lower);
          if (isProseSecretValue(value, isNumeric)) return true;
          if (/^(?:is|equals)$/i.test(next) && proseValueAssignableLabels.has(lower)) {
            const cleaned = stripProsePunctuation(value).toLowerCase();
            if (!proseSafePredicates.has(cleaned) && !prosePredicateSuffix.test(cleaned)) {
              return true;
            }
          }
        }
      }
    }
    if (depth < 2 && proseCredentialModifier.test(core)) {
      if (startsProseSecretClause(tokens, index + 1, depth + 1)) return true;
    }
  }
  return false;
}

export function redactBriefProse(text: string): string {
  if (!text.isWellFormed() || text.length > 20_000) return hidden;
  const normalized = text.normalize('NFKC').replaceAll(/\s+/gu, ' ').trim();
  if (!normalized) return '';
  if (/-----|BEGIN [A-Z ]*KEY|\p{Cf}/iu.test(normalized)) return hidden;
  const tokens = normalized.split(' ');
  const words: string[] = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const word = tokens[index]!;
    if (word === hidden) {
      if (words.at(-1) !== hidden) words.push(hidden);
      continue;
    }
    if (
      proseClock.test(word) ||
      proseIsoTimestamp.test(word) ||
      proseCitation.test(word) ||
      prosePercent.test(word) ||
      isPureProsePunctuation(word)
    ) {
      words.push(word);
      continue;
    }
    if (word.endsWith(':') && isSafeProseHeading(word)) {
      words.push(word);
      continue;
    }
    const stop = startsProseSecretClause(tokens, index);
    if (stop || isProseOpaque(word)) {
      if (words.at(-1) !== hidden) words.push(hidden);
      if (stop) break;
    } else {
      words.push(word);
    }
  }
  return words.join(' ');
}

export const CASE_CONTEXT_LIMITS = {
  services: 12,
  actors: 16,
  alerts: 12,
  events: 48,
  timeline: 30,
  title: 160,
  name: 96,
  summary: 240,
  note: 480,
} as const;
const limits = CASE_CONTEXT_LIMITS;
const stamp = z.iso.datetime();
const total = z.int().nonnegative();
const kind = z.enum(EVENT_ACTOR_KINDS);
const ref = (to: number) => z.int().min(1).max(to);
const text = (max: number) =>
  z
    .strictObject({
      untrusted: z.literal(true),
      text: z
        .string()
        .min(1)
        .max(max)
        .refine((value) => redactCaseText(value) === value),
    })
    .readonly()
    .nullable();
const named = text(limits.name);
export const CASE_CONTEXT_OMISSIONS = [
  'sensitive_text',
  'nonhuman_notes',
  'uncited_events',
  'unavailable_events',
  'unsupported_action',
  'unrecognized_target',
  'service_limit',
  'actor_limit',
  'alert_limit',
  'timeline_limit',
  'event_limit',
  'text_limit',
  'signal_limit',
] as const;
// Only normalized fields may enter a proposal. All references are local indexes
// within this evidence, never account IDs, event identifiers or source keys.
export const caseContextSchema = z.strictObject({
  title: text(limits.title),
  status: z.enum(CASE_STATUSES),
  verdict: z.enum(CASE_VERDICTS),
  opened_at: stamp,
  updated_at: stamp,
  last_alert_at: stamp,
  assigned: z.boolean(),
  services: z
    .array(
      z.strictObject({
        ref: ref(limits.services),
        name: named,
        events: total,
      })
    )
    .max(limits.services),
  actors: z
    .array(
      z.strictObject({
        ref: ref(limits.actors),
        kind,
        name: named,
        role: named,
      })
    )
    .max(limits.actors),
  timeline: z
    .array(
      z.strictObject({
        at: stamp,
        category: z.enum(TIMELINE_CATEGORIES).exclude(['draft']),
        state: timelineStateSchema,
        previous_state: timelineStateSchema.nullable(),
        actor_kind: z.enum(ACTOR_KINDS).nullable(),
        severity: z.enum(SEVERITIES).nullable(),
        event_count: total.nullable(),
        reconstructed: z.boolean(),
        text: text(limits.note),
      })
    )
    .max(limits.timeline),
  alerts: z
    .array(
      z.strictObject({
        ref: ref(limits.alerts),
        rule: text(limits.title),
        summary: text(limits.summary),
        state: z.enum(ALERT_STATES),
        severity: z.enum(SEVERITIES),
        at: stamp,
        first_event_at: stamp,
        last_event_at: stamp,
        event_count: total,
        retained_events: total,
        actor: kind.nullable(),
        actor_ref: ref(limits.actors).nullable(),
        rule_version: z.int().positive().nullable(),
      })
    )
    .max(limits.alerts),
  events: z
    .array(
      z.strictObject({
        at: stamp,
        action: z.enum(EVENT_ACTIONS),
        outcome: z.enum(EVENT_OUTCOMES),
        actor: kind,
        actor_ref: ref(limits.actors).nullable(),
        target_kind: z.enum(CASE_TARGET_KINDS).nullable(),
        target_ref: ref(limits.events).nullable(),
        service_ref: ref(limits.services).nullable(),
        provider: z.enum(PROVIDER_NAMES).nullable(),
        alerts: z.array(ref(limits.alerts)).max(limits.alerts),
        direct: z.boolean(),
      })
    )
    .max(limits.events),
  totals: z.strictObject({
    services: total,
    actors: total,
    alerts: total,
    events: total,
    timeline: total,
    notes: total,
    conclusions: total,
    reported_events: total,
    missing_events: total,
  }),
  redacted: z.boolean(),
  truncated: z.boolean(),
  omissions: z.array(z.enum(CASE_CONTEXT_OMISSIONS)).max(CASE_CONTEXT_OMISSIONS.length),
});
export type CaseContext = z.infer<typeof caseContextSchema>;

// The original aggregate-only shape remains valid for previously saved drafts.
export const evidenceSchema = z.strictObject({
  severity: z.enum(SEVERITIES),
  alerts: z.int().nonnegative(),
  events: z.int().nonnegative(),
  signals: z
    .array(
      z.strictObject({
        minute: z.int(),
        action: z.enum(EVENT_ACTIONS),
        actor: z.enum(EVENT_ACTOR_KINDS),
        outcome: z.enum(EVENT_OUTCOMES),
        count: z.int().positive(),
      })
    )
    .max(50),
  truncated: z.boolean(),
  context: caseContextSchema.optional(),
});
export const assignmentSchema = z.strictObject({ id: z.guid(), evidence: evidenceSchema });
export const briefSchema = z.strictObject({
  summary: z.string().trim().min(1).max(1400),
  rationale: z.string().trim().min(1).max(1800),
  verdict: z.enum(ANALYSIS_VERDICTS),
  next_step: z.enum(['review_activity', 'ask_owner', 'check_deployment', 'collect_context']),
  evidence: z.array(z.int().min(1).max(50)).max(10),
});
export type CaseEvidence = z.infer<typeof evidenceSchema>;
export type Brief = z.infer<typeof briefSchema>;
