// Enterprise SIEM formatters and SSRF-hardened HTTP export sink:
// - OCSF 1.3.0 Security Finding (class_uid: 2001) JSON serializer
// - ArcSight CEF (CEF:0|Panoptes|Panoptes|...) serializer with header & extension escaping
// - RFC 5424 Syslog formatter with [panoptes@32473 ...] structured data & CRLF stripping
// - Splunk HEC / Generic SIEM HTTP envelope builder & DNS-pinned HTTPS transport
import type { Severity } from '@panoptes/core';
import { z } from 'zod';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  headline,
  sanitizeSafeHttpsLink,
} from './types.js';
import { buildWebhookSignatureHeaders } from './webhook.js';

export const OCSF_SCHEMA_VERSION = '1.3.0';
export const OCSF_SECURITY_FINDING_CLASS_UID = 2001;
export const OCSF_FINDINGS_CATEGORY_UID = 2;
export const PANOPTES_SIEM_VENDOR = 'Panoptes';
export const PANOPTES_SIEM_PRODUCT = 'Panoptes';
export const PANOPTES_SIEM_VERSION = '1.0.0';
export const PANOPTES_SYSLOG_SD_ID = 'panoptes@32473';

export type SiemFormat = 'ocsf' | 'cef' | 'syslog' | 'splunk_hec';
export type SplunkHecEventFormat = 'ocsf' | 'cef' | 'syslog';

const REDACTED = '[REDACTED]';

const PEM_BLOCK_PATTERN = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/gi;
const URL_CREDENTIAL_PATTERN =
  /\b(https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s/@:]+:[^\s/@]+@/gi;
const AUTH_SCHEME_PATTERN = /\b(Bearer|Basic|GenieKey|Splunk)\s+[A-Za-z0-9+/=._-]{8,}/gi;
const PREFIXED_SECRET_PATTERN =
  /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|pk|rk|whsec)_(?:live|test)_[A-Za-z0-9]{10,}|sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{16,}|panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{16,}|pansl_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g;
const KV_SECRET_PATTERN =
  /\b(password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|client[_-]?secret|auth[_-]?token|refresh[_-]?token|session[_-]?token|routing[_-]?key|token)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)/gi;

/**
 * Redacts common credential, token, PEM key, DSN, and inline secret assignment patterns
 * before outbound SIEM serialization.
 */
export function scrubSiemCredentials(input: string): string {
  return input
    .replace(PEM_BLOCK_PATTERN, REDACTED)
    .replace(URL_CREDENTIAL_PATTERN, '$1://[REDACTED]@')
    .replace(AUTH_SCHEME_PATTERN, `$1 ${REDACTED}`)
    .replace(PREFIXED_SECRET_PATTERN, REDACTED)
    .replace(KV_SECRET_PATTERN, `$1$2${REDACTED}`);
}

/**
 * Scrubs credentials, removes control and format characters, collapses whitespace, and
 * bounds text length for safe single-line SIEM fields.
 */
export function sanitizeSiemText(input: string, maxLength = 500): string {
  const scrubbed = scrubSiemCredentials(input);
  const cleaned = scrubbed
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > maxLength
    ? cleaned.slice(0, Math.max(0, maxLength - 3)) + '...'
    : cleaned;
}

function sanitizeSiemIdentifier(input: string, maxLength = 64, fallback = 'unknown'): string {
  const clean = input
    .replace(/[^A-Za-z0-9._:-]/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, maxLength);
  return clean === '' ? fallback : clean;
}

// ---------------------------------------------------------------------------
// 1. OCSF 1.3.0 Security Finding (class_uid: 2001)
// ---------------------------------------------------------------------------

export interface OcsfSeverity {
  readonly severity_id: 1 | 2 | 3 | 4 | 5;
  readonly severity: 'Informational' | 'Low' | 'Medium' | 'High' | 'Critical';
}

export function mapOcsfSeverity(severity: Severity): OcsfSeverity {
  switch (severity) {
    case 'info':
      return { severity_id: 1, severity: 'Informational' };
    case 'low':
      return { severity_id: 2, severity: 'Low' };
    case 'medium':
      return { severity_id: 3, severity: 'Medium' };
    case 'high':
      return { severity_id: 4, severity: 'High' };
    case 'critical':
      return { severity_id: 5, severity: 'Critical' };
  }
}

export interface OcsfFormatOptions {
  readonly loggedAt?: Date;
  readonly productVersion?: string;
  readonly cloudProvider?: string;
  readonly accountUid?: string;
  readonly resourceUid?: string;
  readonly resourceType?: string;
}

export interface OcsfSecurityFinding {
  readonly class_uid: 2001;
  readonly class_name: 'Security Finding';
  readonly category_uid: 2;
  readonly category_name: 'Findings';
  readonly activity_id: 1 | 3;
  readonly activity_name: 'Create' | 'Close';
  readonly type_uid: 200101 | 200103;
  readonly type_name: 'Security Finding: Create' | 'Security Finding: Close';
  readonly severity_id: 1 | 2 | 3 | 4 | 5;
  readonly severity: 'Informational' | 'Low' | 'Medium' | 'High' | 'Critical';
  readonly state_id: 1 | 4;
  readonly state: 'New' | 'Resolved';
  readonly status_id: 1 | 4;
  readonly status: 'New' | 'Resolved';
  readonly time: number;
  readonly time_dt: string;
  readonly message: string;
  readonly metadata: {
    readonly version: '1.3.0';
    readonly product: {
      readonly name: 'Panoptes';
      readonly vendor_name: 'Panoptes';
      readonly version: string;
      readonly feature: {
        readonly name: string;
      };
    };
    readonly uid: string;
    readonly correlation_uid: string;
    readonly original_time: string;
    readonly logged_time: number;
  };
  readonly finding_info: {
    readonly uid: string;
    readonly title: string;
    readonly desc: string;
    readonly created_time: number;
    readonly created_time_dt: string;
    readonly product_uid: 'panoptes';
    readonly types: readonly string[];
    readonly analytic: {
      readonly name: string;
      readonly type_id: 1;
      readonly type: 'Rule';
    };
    readonly src_url?: string;
  };
  readonly resources: readonly {
    readonly uid: string;
    readonly type: string;
  }[];
  readonly cloud?: {
    readonly provider: string;
    readonly account?: {
      readonly uid: string;
    };
  };
}

/**
 * Serializes a Panoptes SinkMessage into a strictly sanitized OCSF 1.3.0 Security Finding
 * (`class_uid: 2001`) JSON object compatible with Amazon Security Lake, Splunk, Datadog,
 * Elastic, Chronicle, and Microsoft Sentinel.
 */
export function formatOcsfSecurityFinding(
  message: SinkMessage,
  options: OcsfFormatOptions = {}
): OcsfSecurityFinding {
  const isResolve = message.action === 'resolve';
  const activityId: 1 | 3 = isResolve ? 3 : 1;
  const activityName: 'Create' | 'Close' = isResolve ? 'Close' : 'Create';
  const typeUid: 200101 | 200103 = isResolve ? 200103 : 200101;
  const typeName: 'Security Finding: Create' | 'Security Finding: Close' = isResolve
    ? 'Security Finding: Close'
    : 'Security Finding: Create';
  const stateId: 1 | 4 = isResolve ? 4 : 1;
  const stateLabel: 'New' | 'Resolved' = isResolve ? 'Resolved' : 'New';
  const sev = mapOcsfSeverity(message.severity);
  const occurredMs = message.occurredAt.getTime();
  const occurredIso = message.occurredAt.toISOString();
  const loggedAtMs = (options.loggedAt ?? message.occurredAt).getTime();
  const topic = sanitizeSiemIdentifier(message.topic, 64, 'notice');
  const subjectKind = sanitizeSiemIdentifier(message.subjectKind, 64, 'notice');
  const dedupKey = sanitizeSiemText(message.dedupKey, 255);
  const title = sanitizeSiemText(message.title, 200);
  const summary = sanitizeSiemText(message.summary, 1000);
  const safeDeepLink = sanitizeSafeHttpsLink(message.deepLink);
  const productVersion = sanitizeSiemText(options.productVersion ?? PANOPTES_SIEM_VERSION, 32);

  const resourceUid = options.resourceUid
    ? sanitizeSiemText(options.resourceUid, 256)
    : message.subjectId
      ? sanitizeSiemText(message.subjectId, 128)
      : null;
  const resourceType = options.resourceType
    ? sanitizeSiemIdentifier(options.resourceType, 64, subjectKind)
    : subjectKind;

  const resources = resourceUid ? [{ uid: resourceUid, type: resourceType }] : [];

  const cloudProvider = options.cloudProvider ? sanitizeSiemText(options.cloudProvider, 64) : null;
  const accountUid = options.accountUid ? sanitizeSiemText(options.accountUid, 128) : null;

  return {
    class_uid: OCSF_SECURITY_FINDING_CLASS_UID,
    class_name: 'Security Finding',
    category_uid: OCSF_FINDINGS_CATEGORY_UID,
    category_name: 'Findings',
    activity_id: activityId,
    activity_name: activityName,
    type_uid: typeUid,
    type_name: typeName,
    severity_id: sev.severity_id,
    severity: sev.severity,
    state_id: stateId,
    state: stateLabel,
    status_id: stateId,
    status: stateLabel,
    time: occurredMs,
    time_dt: occurredIso,
    message: headline(title, summary).slice(0, 1200),
    metadata: {
      version: OCSF_SCHEMA_VERSION,
      product: {
        name: PANOPTES_SIEM_PRODUCT,
        vendor_name: PANOPTES_SIEM_VENDOR,
        version: productVersion,
        feature: {
          name: topic,
        },
      },
      uid: sanitizeSiemText(message.noticeId ?? message.dedupKey, 255),
      correlation_uid: dedupKey,
      original_time: occurredIso,
      logged_time: loggedAtMs,
    },
    finding_info: {
      uid: sanitizeSiemText(message.subjectId ?? message.dedupKey, 255),
      title,
      desc: summary,
      created_time: occurredMs,
      created_time_dt: occurredIso,
      product_uid: 'panoptes',
      types: [subjectKind, topic],
      analytic: {
        name: `panoptes.${topic}`,
        type_id: 1,
        type: 'Rule',
      },
      ...(safeDeepLink ? { src_url: safeDeepLink } : {}),
    },
    resources,
    ...(cloudProvider
      ? {
          cloud: {
            provider: cloudProvider,
            ...(accountUid ? { account: { uid: accountUid } } : {}),
          },
        }
      : {}),
  };
}

// ---------------------------------------------------------------------------
// 2. ArcSight CEF (Common Event Format)
// ---------------------------------------------------------------------------

export function mapCefSeverity(severity: Severity): 1 | 3 | 5 | 8 | 10 {
  switch (severity) {
    case 'info':
      return 1;
    case 'low':
      return 3;
    case 'medium':
      return 5;
    case 'high':
      return 8;
    case 'critical':
      return 10;
  }
}

/**
 * Escapes a CEF header field per ArcSight CEF specification: scrubs secrets, strips
 * all newlines/control characters, then escapes backslashes and pipes (`\` -> `\\`, `|` -> `\|`).
 */
export function escapeCefHeaderField(input: string, maxLength = 200): string {
  const clean = sanitizeSiemText(input, maxLength);
  return clean.replaceAll('\\', '\\\\').replaceAll('|', '\\|');
}

/**
 * Escapes a CEF extension value per ArcSight CEF specification: scrubs secrets, strips
 * non-newline control characters, escapes `\`, `=`, and converts CR/LF into escaped `\n`
 * sequences so raw newlines can never inject synthetic log records.
 */
export function escapeCefExtensionValue(input: string, maxLength = 1000): string {
  const scrubbed = scrubSiemCredentials(input);
  const normalized = scrubbed
    .replaceAll('\r\n', '\n')
    .replaceAll('\r', '\n')
    .replace(/[\p{Cc}\p{Cf}]/gu, (ch) => (ch === '\n' ? '\n' : ' '))
    .trim();
  const bounded =
    normalized.length > maxLength
      ? normalized.slice(0, Math.max(0, maxLength - 3)) + '...'
      : normalized;
  return bounded.replaceAll('\\', '\\\\').replaceAll('=', '\\=').replaceAll('\n', '\\n');
}

export interface CefFormatOptions {
  readonly productVersion?: string;
}

/**
 * Formats a Panoptes SinkMessage as a single-line ArcSight CEF event:
 * `CEF:0|Panoptes|Panoptes|<version>|<signatureId>|<name>|<severity>|<extensions>`
 */
export function formatCefEvent(message: SinkMessage, options: CefFormatOptions = {}): string {
  const version = escapeCefHeaderField(options.productVersion ?? PANOPTES_SIEM_VERSION, 32);
  const signatureId = escapeCefHeaderField(
    `${sanitizeSiemIdentifier(message.subjectKind, 32)}.${sanitizeSiemIdentifier(message.topic, 64)}`,
    100
  );
  const name = escapeCefHeaderField(message.title, 200);
  const severity = mapCefSeverity(message.severity);
  const safeDeepLink = sanitizeSafeHttpsLink(message.deepLink);

  const extensions: [string, string][] = [
    ['rt', String(message.occurredAt.getTime())],
    ['externalId', escapeCefExtensionValue(message.dedupKey, 255)],
    ['cat', escapeCefExtensionValue(message.subjectKind, 64)],
    ['act', escapeCefExtensionValue(message.action ?? 'trigger', 32)],
    ['msg', escapeCefExtensionValue(message.summary, 1000)],
    ['cs1', escapeCefExtensionValue(message.topic, 64)],
    ['cs1Label', 'Topic'],
    ['cs2', escapeCefExtensionValue(message.severity, 32)],
    ['cs2Label', 'PanoptesSeverity'],
  ];

  if (message.subjectId) {
    extensions.push(['cs3', escapeCefExtensionValue(message.subjectId, 128)]);
    extensions.push(['cs3Label', 'SubjectId']);
  }
  if (message.noticeId) {
    extensions.push(['deviceExternalId', escapeCefExtensionValue(message.noticeId, 128)]);
  }
  if (safeDeepLink) {
    extensions.push(['request', escapeCefExtensionValue(safeDeepLink, 512)]);
  }

  const extStr = extensions.map(([k, v]) => `${k}=${v}`).join(' ');
  return `CEF:0|${PANOPTES_SIEM_VENDOR}|${PANOPTES_SIEM_PRODUCT}|${version}|${signatureId}|${name}|${String(severity)}|${extStr}`;
}

// ---------------------------------------------------------------------------
// 3. RFC 5424 Syslog Formatter
// ---------------------------------------------------------------------------

export function mapSyslogSeverity(severity: Severity): 2 | 3 | 4 | 5 | 6 {
  switch (severity) {
    case 'critical':
      return 2; // Critical
    case 'high':
      return 3; // Error
    case 'medium':
      return 4; // Warning
    case 'low':
      return 5; // Notice
    case 'info':
      return 6; // Informational
  }
}

function sanitizeSyslogHeaderToken(raw: string | undefined, maxLength: number): string {
  if (!raw) return '-';
  // RFC 5424 PRINTUSASCII: %d33-126 (no spaces, no control chars, no non-ASCII).
  const clean = raw.replace(/[^!-~]/g, '').slice(0, maxLength);
  return clean === '' ? '-' : clean;
}

/**
 * Escapes an RFC 5424 SD-PARAM value per Section 6.3.3 (`\` -> `\\`, `"` -> `\"`, `]` -> `\]`)
 * after credential redaction and strict CR/LF/control-character removal.
 */
export function escapeSyslogSdValue(input: string, maxLength = 256): string {
  const clean = sanitizeSiemText(input, maxLength);
  return clean.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll(']', '\\]');
}

export interface SyslogFormatOptions {
  readonly facility?: number;
  readonly hostname?: string;
  readonly appName?: string;
  readonly procId?: string;
}

/**
 * Formats a Panoptes SinkMessage as a strictly single-line RFC 5424 Syslog message with
 * `[panoptes@32473 ...]` structured data and full CRLF/control-char injection prevention.
 */
export function formatSyslogRfc5424(
  message: SinkMessage,
  options: SyslogFormatOptions = {}
): string {
  const rawFacility = options.facility ?? 10; // security/authorization messages
  const facility =
    Number.isInteger(rawFacility) && rawFacility >= 0 && rawFacility <= 23 ? rawFacility : 10;
  const sev = mapSyslogSeverity(message.severity);
  const pri = facility * 8 + sev;

  const timestamp = message.occurredAt.toISOString();
  const hostname = sanitizeSyslogHeaderToken(options.hostname ?? 'panoptes', 255);
  const appName = sanitizeSyslogHeaderToken(options.appName ?? 'panoptes', 48);
  const procId = sanitizeSyslogHeaderToken(options.procId, 128);
  const msgId = sanitizeSyslogHeaderToken(message.topic, 32);
  const safeDeepLink = sanitizeSafeHttpsLink(message.deepLink);

  const sdParams: [string, string][] = [
    ['severity', escapeSyslogSdValue(message.severity, 32)],
    ['topic', escapeSyslogSdValue(message.topic, 64)],
    ['subjectKind', escapeSyslogSdValue(message.subjectKind, 64)],
    ['action', escapeSyslogSdValue(message.action ?? 'trigger', 32)],
    ['dedupKey', escapeSyslogSdValue(message.dedupKey, 255)],
  ];
  if (message.subjectId) {
    sdParams.push(['subjectId', escapeSyslogSdValue(message.subjectId, 128)]);
  }
  if (message.noticeId) {
    sdParams.push(['noticeId', escapeSyslogSdValue(message.noticeId, 128)]);
  }
  if (safeDeepLink) {
    sdParams.push(['deepLink', escapeSyslogSdValue(safeDeepLink, 512)]);
  }

  const structuredData = `[${PANOPTES_SYSLOG_SD_ID} ${sdParams.map(([k, v]) => `${k}="${v}"`).join(' ')}]`;
  const title = sanitizeSiemText(message.title, 200);
  const summary = sanitizeSiemText(message.summary, 1000);
  const msg = headline(title, summary).slice(0, 1200);

  return `<${String(pri)}>1 ${timestamp} ${hostname} ${appName} ${procId} ${msgId} ${structuredData} ${msg}`;
}

// ---------------------------------------------------------------------------
// 4. Splunk HEC & Generic SIEM HTTP Envelope + SSRF-Hardened Transport
// ---------------------------------------------------------------------------

export interface SplunkHecOptions {
  readonly host?: string;
  readonly source?: string;
  readonly sourcetype?: string;
  readonly index?: string;
  readonly eventFormat?: SplunkHecEventFormat;
  readonly loggedAt?: Date;
  readonly productVersion?: string;
}

export interface SplunkHecEnvelope {
  readonly time: number;
  readonly host: string;
  readonly source: string;
  readonly sourcetype: string;
  readonly index?: string;
  readonly event: OcsfSecurityFinding | string;
}

/**
 * Builds a Splunk HTTP Event Collector (`/services/collector/event`) JSON envelope wrapping
 * a strictly sanitized OCSF 1.3.0 Security Finding (default), CEF line, or RFC 5424 Syslog line.
 */
export function buildSplunkHecPayload(
  message: SinkMessage,
  options: SplunkHecOptions = {}
): SplunkHecEnvelope {
  const eventFormat = options.eventFormat ?? 'ocsf';
  const defaultSourcetype =
    eventFormat === 'ocsf'
      ? 'panoptes:ocsf'
      : eventFormat === 'cef'
        ? 'panoptes:cef'
        : 'panoptes:syslog';

  const event: OcsfSecurityFinding | string =
    eventFormat === 'ocsf'
      ? formatOcsfSecurityFinding(message, {
          ...(options.loggedAt ? { loggedAt: options.loggedAt } : {}),
          ...(options.productVersion ? { productVersion: options.productVersion } : {}),
        })
      : eventFormat === 'cef'
        ? formatCefEvent(message, {
            ...(options.productVersion ? { productVersion: options.productVersion } : {}),
          })
        : formatSyslogRfc5424(message, {
            ...(options.host ? { hostname: options.host } : {}),
          });

  const cleanIndex = options.index ? sanitizeSiemIdentifier(options.index, 64, '') : '';

  return {
    time: Number((message.occurredAt.getTime() / 1000).toFixed(3)),
    host: sanitizeSyslogHeaderToken(options.host ?? 'panoptes', 128),
    source: sanitizeSiemText(options.source ?? 'panoptes', 128),
    sourcetype: sanitizeSiemText(options.sourcetype ?? defaultSourcetype, 128),
    ...(cleanIndex !== '' ? { index: cleanIndex } : {}),
    event,
  };
}

export interface SiemHttpEnvelope {
  readonly contentType: string;
  readonly body: string;
  readonly format: SiemFormat;
}

export interface SiemEnvelopeOptions extends SplunkHecOptions {
  readonly facility?: number;
}

/**
 * Builds an HTTP content-type and serialized payload body for any supported SIEM wire format.
 */
export function buildSiemHttpEnvelope(
  message: SinkMessage,
  format: SiemFormat,
  options: SiemEnvelopeOptions = {}
): SiemHttpEnvelope {
  switch (format) {
    case 'ocsf':
      return {
        format,
        contentType: 'application/json',
        body: JSON.stringify(
          formatOcsfSecurityFinding(message, {
            ...(options.loggedAt ? { loggedAt: options.loggedAt } : {}),
            ...(options.productVersion ? { productVersion: options.productVersion } : {}),
          })
        ),
      };
    case 'splunk_hec':
      return {
        format,
        contentType: 'application/json',
        body: JSON.stringify(buildSplunkHecPayload(message, options)),
      };
    case 'cef':
      return {
        format,
        contentType: 'text/plain; charset=utf-8',
        body: formatCefEvent(message, {
          ...(options.productVersion ? { productVersion: options.productVersion } : {}),
        }),
      };
    case 'syslog':
      return {
        format,
        contentType: 'text/plain; charset=utf-8',
        body: formatSyslogRfc5424(message, {
          ...(options.facility !== undefined ? { facility: options.facility } : {}),
          ...(options.host ? { hostname: options.host } : {}),
        }),
      };
  }
}

const siemConfigSchema = z.object({
  url: z.string().min(10).max(2048),
  format: z.enum(['ocsf', 'cef', 'syslog', 'splunk_hec']).default('ocsf'),
  auth_scheme: z.enum(['splunk', 'bearer', 'hmac']).optional(),
  index: z
    .string()
    .regex(/^[A-Za-z0-9._-]{1,64}$/)
    .optional(),
  source: z.string().min(1).max(128).optional(),
  sourcetype: z.string().min(1).max(128).optional(),
  host: z.string().min(1).max(128).optional(),
  hec_event_format: z.enum(['ocsf', 'cef', 'syslog']).optional(),
});

const SIEM_TOKEN_PATTERN = /^[^\p{Cc}\p{Cf}\s]{8,1024}$/u;

/**
 * Delivers a Panoptes SinkMessage to a Splunk HEC or generic HTTPS SIEM ingestion endpoint
 * using Panoptes's SSRF-hardened DNS-pinned HTTPS transport (`ssrf.ts`).
 */
export async function sendSiemNotification(
  secret: string,
  targetConfig: Readonly<Record<string, unknown>>,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  const cleanSecret = secret.trim();
  if (!SIEM_TOKEN_PATTERN.test(cleanSecret)) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }

  const config = siemConfigSchema.safeParse(targetConfig);
  if (!config.success) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_config',
      retryable: false,
    };
  }

  const authScheme =
    config.data.auth_scheme ?? (config.data.format === 'splunk_hec' ? 'splunk' : 'bearer');
  if (authScheme === 'hmac' && (cleanSecret.length < 16 || cleanSecret.length > 512)) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }

  let target;
  try {
    target = await validateSinkUrl(config.data.url, {
      ...(options.webhookAllowedHosts && options.webhookAllowedHosts.length > 0
        ? { allowedHosts: options.webhookAllowedHosts }
        : {}),
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
  } catch (error) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: error instanceof SinkSsrfError ? error.code : 'invalid_url',
      retryable: false,
    };
  }

  const envelope = buildSiemHttpEnvelope(message, config.data.format, {
    loggedAt: now,
    ...(config.data.host ? { host: config.data.host } : {}),
    ...(config.data.source ? { source: config.data.source } : {}),
    ...(config.data.sourcetype ? { sourcetype: config.data.sourcetype } : {}),
    ...(config.data.index ? { index: config.data.index } : {}),
    ...(config.data.hec_event_format ? { eventFormat: config.data.hec_event_format } : {}),
  });

  const headers: Record<string, string> = {
    'content-type': envelope.contentType,
  };
  if (authScheme === 'splunk') {
    headers.authorization = `Splunk ${cleanSecret}`;
  } else if (authScheme === 'bearer') {
    headers.authorization = `Bearer ${cleanSecret}`;
  } else {
    const ts = Math.floor(now.getTime() / 1000);
    Object.assign(headers, buildWebhookSignatureHeaders(cleanSecret, ts, envelope.body));
  }

  try {
    const res = await pinnedSinkPost(target, {
      headers,
      body: envelope.body,
      timeoutMs: options.timeoutMs ?? 8_000,
      maxResponseBytes: 16 * 1024,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
    });
    if (res.status >= 300 && res.status < 400) {
      return {
        status: 'failed',
        httpStatus: res.status,
        externalRef: null,
        retryAfterMs: null,
        errorClass: 'redirect_refused',
        retryable: false,
      };
    }
    if (res.status >= 200 && res.status < 300) {
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: `siem:${config.data.format}:${String(res.status)}`,
        retryAfterMs: null,
        errorClass: null,
        retryable: false,
      };
    }
    if (res.status === 429) {
      return {
        status: 'rate_limited',
        httpStatus: 429,
        externalRef: null,
        retryAfterMs: parseRetryAfterMs(res.headers, now.getTime()) ?? 60_000,
        errorClass: 'rate_limited',
        retryable: true,
      };
    }
    const retryable = res.status === 408 || res.status >= 500;
    return {
      status: 'failed',
      httpStatus: res.status,
      externalRef: null,
      retryAfterMs: null,
      errorClass: retryable ? 'unavailable' : 'refused',
      retryable,
    };
  } catch {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'unreachable',
      retryable: true,
    };
  }
}
