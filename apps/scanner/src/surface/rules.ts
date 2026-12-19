// The website checks, as judgements over what one surface.check read (check.ts does the reading).
// Every rule says passed, failed or not_run; not_run when what it reads could not be read, so a later
// check closes a finding only when it read the same thing again and the rule passed.
//
// Rule ids are `surface:<check>`, filed with source posture on the `domain:<name>` asset.

import { cutText } from '../close.js';

export type SurfaceSeverity = 'high' | 'medium' | 'low';

/** The final https answer; read only over a connection whose certificate checked out. */
export interface HttpsReading {
  status: number;
  /** Response headers, names lower case, repeated headers joined with ", ". */
  headers: Record<string, string>;
  /** When the certificate the name itself presented ends. */
  certNotAfter: Date | null;
}

export type HttpReading =
  | { kind: 'answered'; status: number; location: string | null }
  /** Nothing listens for plain http: nothing is served unencrypted. */
  | { kind: 'refused' }
  /** A timeout or another failure: the rule is not run. */
  | { kind: 'unread' };

export interface SurfaceReading {
  name: string;
  /** The final https answer, or null when the page was not read. */
  https: HttpsReading | null;
  /**
   * When the certificate the domain itself presented ends (preserved independently of `https`
   * when TLS succeeded on hop 0 before a cross-site redirect such as Cloudflare Access).
   */
  certNotAfter?: Date | null;
  /** Whether the TLS handshake on the domain itself succeeded. */
  tlsVerified?: boolean;
  /** The TLS error code when the connection refused the certificate, else null. */
  tlsError: string | null;
  http: HttpReading;
  /** The TXT strings at _dmarc.<name> (or the registrable name), [] for none, null unread. */
  dmarc: string[] | null;
  /** The TXT strings at the name, [] for none, null unread. */
  spf: string[] | null;
  /**
   * How many CAA records apply to the name: those of the closest name, climbing from the name
   * towards the root, that has any; 0 for none anywhere, null unread.
   */
  caa: number | null;
  /** The name the CAA records were found at, when not the name itself. */
  caaAt?: string;
  /**
   * The watched name this one sits under (another watched name is its suffix), when there is one:
   * the organisational domain its mail records are judged at. Undefined for a top name.
   */
  top?: string;
  /** For a name under `top`: whether `dmarc` was read at its own _dmarc (it publishes one). */
  dmarcOwn?: boolean;
  /** For a name under `top`: how many MX records it has, null unread. */
  mx?: number | null;
}

export interface RuleOutcome {
  rule: string;
  result: 'passed' | 'failed' | 'not_run';
  severity: SurfaceSeverity;
  title: string;
  description: string;
  remediation: string;
  evidence: Record<string, string | number | boolean>;
  /** For a passed rule, what the comment on a finding it closes says instead of "fixed". */
  closeNote?: string;
}

/** Six months, in seconds, as HSTS max-age counts it. */
export const HSTS_MIN_SECONDS = 15_768_000;
/** A certificate this close to its end is reported. */
export const CERT_WARN_DAYS = 21;
const CERT_URGENT_DAYS = 7;
const DAY_MS = 86_400_000;

/** Second-level labels under which a registration takes three labels (example.co.uk). */
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'ne', 'or']);

/** Shared hosting / PaaS public suffixes where sibling subdomains belong to different tenants. */
const SHARED_HOSTING_SUFFIXES = new Set([
  'netlify.app',
  'supabase.co',
  'vercel.app',
  'pages.dev',
  'workers.dev',
  'cloudflareaccess.com',
  'github.io',
  'fly.dev',
  'onrender.com',
  'herokuapp.com',
  'azurewebsites.net',
  'appspot.com',
  'cloudfront.net',
]);

/**
 * The registrable name of a host: its last two labels, or its last three when the second-to-last is
 * a common second-level label under a two-letter country code (example.co.uk) or under a known
 * shared hosting suffix (app.netlify.app). Used to keep redirects on the same site.
 */
export function registrableName(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  const lastTwo = labels.slice(-2).join('.');
  if (SHARED_HOSTING_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  const tld = labels.at(-1) ?? '';
  const second = labels.at(-2) ?? '';
  const take = tld.length === 2 && SECOND_LEVEL.has(second) && labels.length >= 3 ? 3 : 2;
  return labels.slice(-take).join('.');
}

/** Whether `url` is https on a host of the same registrable name as `name`. */
export function sameSiteHttps(url: string, name: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return (
    parsed.protocol === 'https:' &&
    parsed.username === '' &&
    parsed.password === '' &&
    registrableName(parsed.hostname) === registrableName(name)
  );
}

function directives(policy: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of policy.split(';')) {
    const words = part.trim().split(/\s+/).filter(Boolean);
    const [directive, ...values] = words;
    if (directive !== undefined && !out.has(directive.toLowerCase())) {
      out.set(
        directive.toLowerCase(),
        values.map((value) => value.toLowerCase())
      );
    }
  }
  return out;
}

function cut(text: string, max: number): string {
  return cutText(text, max);
}

/** Judges one reading. `now` decides how close the certificate's end is. */
export function judgeSurface(read: SurfaceReading, now: Date): RuleOutcome[] {
  const out: RuleOutcome[] = [];
  const add = (
    rule: string,
    result: RuleOutcome['result'],
    severity: SurfaceSeverity,
    text: { title: string; description: string; remediation: string },
    evidence: RuleOutcome['evidence'] = {}
  ): void => {
    out.push({ rule, result, severity, ...text, evidence });
  };
  const page = read.https;
  const header = (name: string): string | undefined => page?.headers[name];

  // Strict-Transport-Security.
  const hsts = header('strict-transport-security');
  const maxAge = hsts === undefined ? null : Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? 0);
  add(
    'surface:hsts-missing',
    page === null ? 'not_run' : maxAge !== null && maxAge >= HSTS_MIN_SECONDS ? 'passed' : 'failed',
    'medium',
    {
      title:
        hsts === undefined
          ? `${read.name} sends no Strict-Transport-Security header`
          : `${read.name} asks browsers to keep to https for under six months`,
      description:
        'Without Strict-Transport-Security for at least six months, a browser that is sent to the ' +
        'plain-http address can be served a page an attacker on the network controls.',
      remediation:
        'Send Strict-Transport-Security: max-age=63072000; includeSubDomains on every https answer.',
    },
    maxAge === null ? { present: false } : { present: true, max_age: maxAge }
  );

  // Content-Security-Policy.
  const csp = header('content-security-policy');
  const reportOnly = header('content-security-policy-report-only');
  add(
    'surface:csp-missing',
    page === null ? 'not_run' : csp === undefined ? 'failed' : 'passed',
    'medium',
    {
      title:
        reportOnly === undefined
          ? `${read.name} enforces no Content-Security-Policy`
          : `${read.name} has only a report-only Content-Security-Policy`,
      description:
        'With no enforced Content-Security-Policy, any script injected into the page runs. A ' +
        'report-only policy reports what it would block and blocks nothing.',
      remediation:
        'Send an enforced Content-Security-Policy (start from the report-only one once its reports ' +
        'are clean).',
    },
    { report_only: reportOnly !== undefined }
  );
  const problems: string[] = [];
  if (csp !== undefined) {
    const parsed = directives(csp);
    const scripts = parsed.get('script-src') ?? parsed.get('default-src') ?? [];
    if (scripts.includes("'unsafe-eval'")) problems.push('unsafe-eval');
    if (!parsed.has('default-src')) problems.push('no default-src');
    if (!parsed.has('frame-ancestors')) problems.push('no frame-ancestors');
  }
  add(
    'surface:csp-weak',
    page === null || csp === undefined ? 'not_run' : problems.length > 0 ? 'failed' : 'passed',
    'medium',
    {
      title: `${read.name}'s Content-Security-Policy leaves gaps (${problems.join(', ')})`,
      description:
        "A policy that allows 'unsafe-eval' lets injected text run as code; one with no " +
        'default-src leaves every unnamed kind of resource open; one with no frame-ancestors lets ' +
        'any site frame the page.',
      remediation:
        "Drop 'unsafe-eval', add default-src 'self' and frame-ancestors 'none' (or the sites that " +
        'may frame it).',
    },
    { problems: problems.join(', '), policy: cut(csp ?? '', 2_000) }
  );

  // X-Content-Type-Options.
  const nosniff = header('x-content-type-options');
  add(
    'surface:nosniff-missing',
    page === null ? 'not_run' : nosniff?.trim().toLowerCase() === 'nosniff' ? 'passed' : 'failed',
    'low',
    {
      title: `${read.name} sends no X-Content-Type-Options: nosniff`,
      description:
        'Without nosniff a browser may guess a response is a script or a page from its content and ' +
        'run an uploaded file as one.',
      remediation: 'Send X-Content-Type-Options: nosniff on every answer.',
    },
    { present: nosniff !== undefined }
  );

  // Plain http.
  const http = read.http;
  const redirected =
    http.kind === 'answered' &&
    http.status >= 300 &&
    http.status < 400 &&
    http.location !== null &&
    sameSiteHttps(http.location, read.name);
  add(
    'surface:http-not-redirected',
    http.kind === 'unread'
      ? 'not_run'
      : http.kind === 'refused' || redirected
        ? 'passed'
        : 'failed',
    'medium',
    {
      title: `http://${read.name}/ is not redirected to https`,
      description:
        'A page served over plain http can be read and changed by anyone on the network path, and ' +
        'links and bookmarks to the http address reach it.',
      remediation:
        'Answer every plain-http request with a permanent redirect to the https address.',
    },
    http.kind === 'answered' ? { status: http.status, redirect: http.location !== null } : {}
  );

  // The certificate (evaluated independently of page reading when hop 0 completed TLS).
  const effectiveCertNotAfter = read.certNotAfter ?? page?.certNotAfter ?? null;
  const daysLeft =
    effectiveCertNotAfter === null
      ? null
      : Math.floor((effectiveCertNotAfter.getTime() - now.getTime()) / DAY_MS);
  add(
    'surface:cert-expiring',
    daysLeft === null ? 'not_run' : daysLeft < CERT_WARN_DAYS ? 'failed' : 'passed',
    daysLeft !== null && daysLeft < CERT_URGENT_DAYS ? 'high' : 'medium',
    {
      title: `${read.name}'s certificate ends in ${daysLeft ?? '?'} days`,
      description:
        'When the certificate ends, browsers refuse the site. Automatic renewal that has stopped ' +
        'shows up here first.',
      remediation: 'Renew the certificate, and check why automatic renewal did not.',
    },
    daysLeft === null
      ? {}
      : { days_left: daysLeft, not_after: effectiveCertNotAfter?.toISOString() ?? '' }
  );
  add(
    'surface:cert-invalid',
    read.tlsError !== null
      ? 'failed'
      : page !== null || read.tlsVerified === true || effectiveCertNotAfter !== null
        ? 'passed'
        : 'not_run',
    'high',
    {
      title: `${read.name}'s certificate does not check out`,
      description:
        'Browsers refuse a certificate that has ended, is for another name or is not signed by a ' +
        'trusted authority.',
      remediation: 'Install a valid certificate for the name with its full chain.',
    },
    read.tlsError === null ? {} : { error: cut(read.tlsError, 100) }
  );

  // Mail and certificate records. A name under another watched name (read.top) inherits that
  // name's DMARC policy unless it publishes its own, receives mail only with an MX record, and
  // shares the CAA records of the closest name up the tree that has any: each is judged where it
  // applies, so one missing record is one finding, on the top name.
  const top = read.top;
  if (top !== undefined && read.dmarcOwn !== true) {
    for (const rule of ['surface:dmarc-missing', 'surface:dmarc-p-none']) {
      out.push({
        rule,
        result: read.dmarc === null ? 'not_run' : 'passed',
        severity: 'medium',
        title: `${read.name} inherits the DMARC policy of ${top}`,
        description:
          'A subdomain that publishes no DMARC record of its own is covered by the policy of its ' +
          'organisational domain, which is judged there.',
        remediation: `Judge and fix the policy at _dmarc.${top}.`,
        evidence: { present: false, judged_at: top },
        closeNote: `Closed by the platform: ${read.name} publishes no DMARC record of its own, so the policy of its organisational domain ${top} applies, and is judged there.`,
      });
    }
  } else {
    judgeDmarc(read, add, out);
  }
  if (top !== undefined && read.mx === 0) {
    out.push({
      rule: 'surface:spf-missing',
      result: 'passed',
      severity: 'medium',
      title: `${read.name} receives no mail`,
      description: 'A name with no MX record receives no mail; SPF is judged at the top name.',
      remediation: `Judge SPF at ${top}.`,
      evidence: { mx: 0, judged_at: top },
      closeNote: `Closed by the platform: ${read.name} has no MX record, so SPF is judged where mail is received and at ${top} only.`,
    });
  } else {
    add(
      'surface:spf-missing',
      read.spf === null || (top !== undefined && (read.mx ?? null) === null)
        ? 'not_run'
        : read.spf.some((text) => /^v=spf1(\s|$)/i.test(text.trim()))
          ? 'passed'
          : 'failed',
      'medium',
      {
        title: `${read.name} publishes no SPF record`,
        description:
          'Without SPF, receiving mail servers cannot tell which servers may send mail for the domain.',
        remediation:
          'Publish a TXT record v=spf1 naming the services that send mail, ending in -all (or ' +
          "'v=spf1 -all' for a domain that sends none).",
      }
    );
  }
  const caaText = {
    title: `${read.name} has no CAA record`,
    description:
      'Without CAA, any certificate authority may issue a certificate for the name, so a ' +
      'mistake or a compromise at any of them works against it.',
    remediation: 'Publish CAA records naming the authorities that issue for the domain.',
  };
  if (read.caa === 0 && top !== undefined) {
    out.push({
      rule: 'surface:caa-missing',
      result: 'passed',
      severity: 'low',
      ...caaText,
      evidence: { judged_at: top },
      closeNote: `Closed by the platform: no name from ${read.name} up to the root publishes CAA; that is filed once, on ${top}.`,
    });
  } else {
    add(
      'surface:caa-missing',
      read.caa === null ? 'not_run' : read.caa > 0 ? 'passed' : 'failed',
      'low',
      caaText,
      read.caaAt === undefined ? {} : { found_at: read.caaAt }
    );
  }
  return out;
}

type Add = (
  rule: string,
  result: RuleOutcome['result'],
  severity: SurfaceSeverity,
  text: { title: string; description: string; remediation: string },
  evidence?: RuleOutcome['evidence']
) => void;

/** DMARC judged at the name: no record, or a policy that does nothing. */
function judgeDmarc(read: SurfaceReading, add: Add, out: RuleOutcome[]): void {
  const dmarc = read.dmarc?.find((text) => /^v\s*=\s*DMARC1\b/i.test(text.trim()));
  const policy =
    dmarc === undefined ? null : (/\bp\s*=\s*([a-z]+)/i.exec(dmarc)?.[1]?.toLowerCase() ?? null);
  // No record at all, and a record whose policy does nothing (p=none, or no p), are two findings,
  // each with its own id and title. A record that is there passes the first: a finding filed under
  // the first id for p=none, before the second existed, is closed saying where it went.
  add(
    'surface:dmarc-missing',
    read.dmarc === null ? 'not_run' : dmarc === undefined ? 'failed' : 'passed',
    'medium',
    {
      title: `${read.name} publishes no DMARC policy`,
      description:
        'Without a DMARC record, mail that forges the domain is delivered as if it came from it.',
      remediation:
        'Publish a TXT record at _dmarc with v=DMARC1; p=quarantine (then reject) and a rua address.',
    },
    { present: dmarc !== undefined }
  );
  const lax = dmarc !== undefined && (policy === null || policy === 'none');
  if (read.dmarc !== null && lax && out.at(-1)?.rule === 'surface:dmarc-missing') {
    const last = out.at(-1);
    if (last !== undefined) {
      last.closeNote =
        'Closed by the platform: a DMARC record exists. Its p=none policy is now reported by its ' +
        'own check, surface:dmarc-p-none.';
    }
  }
  add(
    'surface:dmarc-p-none',
    read.dmarc === null ? 'not_run' : lax ? 'failed' : 'passed',
    'medium',
    {
      title: `${read.name}'s DMARC policy is p=none`,
      description:
        'A DMARC record with p=none only reports: mail that forges the domain is still delivered ' +
        'as if it came from it.',
      remediation: 'Raise the policy to p=quarantine, then p=reject, once its reports look right.',
    },
    { present: dmarc !== undefined, ...(policy === null ? {} : { policy }) }
  );
}
