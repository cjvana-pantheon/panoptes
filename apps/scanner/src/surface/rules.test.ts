// The website checks as pure judgements over what one check read: the headers of the final https
// answer, the plain-http answer, the certificate and three DNS answers. Each rule passes, fails or
// is not run (when what it reads could not be read), so a later check closes only what it re-read.

import { describe, expect, it } from 'vitest';
import { type SurfaceReading, judgeSurface, registrableName } from './rules.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const DAY = 86_400_000;

const GOOD_CSP = "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'";

function reading(overrides: Partial<SurfaceReading> = {}): SurfaceReading {
  return {
    name: 'example.org',
    https: {
      status: 200,
      headers: {
        'strict-transport-security': 'max-age=63072000; includeSubDomains',
        'content-security-policy': GOOD_CSP,
        'x-content-type-options': 'nosniff',
      },
      certNotAfter: new Date(NOW.getTime() + 90 * DAY),
    },
    tlsError: null,
    http: { kind: 'answered', status: 301, location: 'https://example.org/' },
    dmarc: ['v=DMARC1; p=reject; rua=mailto:d@example.org'],
    spf: ['v=spf1 include:_spf.example.net -all', 'google-site-verification=x'],
    caa: 1,
    ...overrides,
  };
}

function outcome(read: SurfaceReading, rule: string) {
  return judgeSurface(read, NOW).find((one) => one.rule === rule);
}

describe('registrableName', () => {
  it('takes the last two labels, or three under a known second-level label', () => {
    expect(registrableName('example.org')).toBe('example.org');
    expect(registrableName('www.app.example.org')).toBe('example.org');
    expect(registrableName('shop.example.co.uk')).toBe('example.co.uk');
    expect(registrableName('example.com.au')).toBe('example.com.au');
    // Shared hosting suffixes keep tenant subdomains distinct.
    expect(registrableName('app-a.netlify.app')).toBe('app-a.netlify.app');
    expect(registrableName('app-b.netlify.app')).toBe('app-b.netlify.app');
    expect(registrableName('proj-a.supabase.co')).toBe('proj-a.supabase.co');
    expect(registrableName('proj-b.supabase.co')).toBe('proj-b.supabase.co');
  });
});

describe('the website rules', () => {
  it('passes every rule for a well set up site', () => {
    expect(judgeSurface(reading(), NOW).filter((one) => one.result !== 'passed')).toEqual([]);
  });

  it('surface:hsts-missing for no header or a max-age under six months', () => {
    const none = reading();
    if (none.https !== null) delete none.https.headers['strict-transport-security'];
    expect(outcome(none, 'surface:hsts-missing')).toMatchObject({
      result: 'failed',
      severity: 'medium',
    });
    const short = reading();
    if (short.https !== null) short.https.headers['strict-transport-security'] = 'max-age=86400';
    expect(outcome(short, 'surface:hsts-missing')).toMatchObject({
      result: 'failed',
      evidence: { max_age: 86400 },
    });
    const six = reading();
    if (six.https !== null) six.https.headers['strict-transport-security'] = 'max-age=15768000';
    expect(outcome(six, 'surface:hsts-missing')?.result).toBe('passed');
  });

  it('surface:csp-missing names a report-only policy, and surface:csp-weak lists what is weak', () => {
    const reportOnly = reading();
    if (reportOnly.https !== null) {
      delete reportOnly.https.headers['content-security-policy'];
      reportOnly.https.headers['content-security-policy-report-only'] = GOOD_CSP;
    }
    const missing = outcome(reportOnly, 'surface:csp-missing');
    expect(missing).toMatchObject({ result: 'failed', evidence: { report_only: true } });
    expect(missing?.title).toContain('report-only');
    // A weak policy is judged only when one is enforced.
    expect(outcome(reportOnly, 'surface:csp-weak')?.result).toBe('not_run');

    const weak = reading();
    if (weak.https !== null) {
      weak.https.headers['content-security-policy'] = "script-src 'self' 'unsafe-eval'";
    }
    expect(outcome(weak, 'surface:csp-weak')).toMatchObject({
      result: 'failed',
      evidence: { problems: 'unsafe-eval, no default-src, no frame-ancestors' },
    });
    const evalByDefault = reading();
    if (evalByDefault.https !== null) {
      evalByDefault.https.headers['content-security-policy'] =
        "default-src 'self' 'unsafe-eval'; frame-ancestors 'self'";
    }
    expect(outcome(evalByDefault, 'surface:csp-weak')).toMatchObject({
      result: 'failed',
      evidence: { problems: 'unsafe-eval' },
    });
  });

  it('surface:nosniff-missing when X-Content-Type-Options is not nosniff', () => {
    const off = reading();
    if (off.https !== null) off.https.headers['x-content-type-options'] = 'sniff';
    expect(outcome(off, 'surface:nosniff-missing')).toMatchObject({
      result: 'failed',
      severity: 'low',
    });
  });

  it('surface:http-not-redirected unless plain http redirects to https on the same name', () => {
    expect(
      outcome(
        reading({ http: { kind: 'answered', status: 200, location: null } }),
        'surface:http-not-redirected'
      )
    ).toMatchObject({ result: 'failed', evidence: { status: 200 } });
    expect(
      outcome(
        reading({ http: { kind: 'answered', status: 301, location: 'http://example.org/' } }),
        'surface:http-not-redirected'
      )?.result
    ).toBe('failed');
    expect(
      outcome(
        reading({ http: { kind: 'answered', status: 302, location: 'https://evil.example.net/' } }),
        'surface:http-not-redirected'
      )?.result
    ).toBe('failed');
    expect(
      outcome(
        reading({ http: { kind: 'answered', status: 308, location: 'https://www.example.org/' } }),
        'surface:http-not-redirected'
      )?.result
    ).toBe('passed');
    // Nothing served over plain http at all is not a page served unencrypted.
    expect(
      outcome(reading({ http: { kind: 'refused' } }), 'surface:http-not-redirected')?.result
    ).toBe('passed');
    expect(
      outcome(reading({ http: { kind: 'unread' } }), 'surface:http-not-redirected')?.result
    ).toBe('not_run');
  });

  it('surface:cert-expiring within 21 days (high within 7), and surface:cert-invalid', () => {
    const soon = reading();
    if (soon.https !== null) soon.https.certNotAfter = new Date(NOW.getTime() + 20 * DAY);
    expect(outcome(soon, 'surface:cert-expiring')).toMatchObject({
      result: 'failed',
      severity: 'medium',
    });
    const sooner = reading();
    if (sooner.https !== null) sooner.https.certNotAfter = new Date(NOW.getTime() + 3 * DAY);
    expect(outcome(sooner, 'surface:cert-expiring')).toMatchObject({
      result: 'failed',
      severity: 'high',
    });
    // The connection checks the certificate: a refused one means the page was not read.
    const bad = reading({ https: null, tlsError: 'CERT_HAS_EXPIRED' });
    expect(outcome(bad, 'surface:cert-invalid')).toMatchObject({
      result: 'failed',
      severity: 'high',
      evidence: { error: 'CERT_HAS_EXPIRED' },
    });
    expect(outcome(bad, 'surface:cert-expiring')?.result).toBe('not_run');
    expect(outcome(reading(), 'surface:cert-invalid')?.result).toBe('passed');
  });

  it('surface:dmarc-missing for no record, surface:dmarc-p-none, surface:spf-missing, and surface:caa-missing (low)', () => {
    expect(outcome(reading({ dmarc: [] }), 'surface:dmarc-missing')?.result).toBe('failed');
    expect(outcome(reading({ dmarc: [] }), 'surface:dmarc-p-none')?.result).toBe('passed');
    // A record with p=none is its own finding, with its own title; the record is not missing.
    const none = reading({ dmarc: ['v=DMARC1; p=none'] });
    expect(outcome(none, 'surface:dmarc-p-none')).toMatchObject({
      result: 'failed',
      title: "example.org's DMARC policy is p=none",
      evidence: { policy: 'none' },
    });
    const missing = outcome(none, 'surface:dmarc-missing');
    expect(missing?.result).toBe('passed');
    expect(missing?.closeNote).toContain('surface:dmarc-p-none');
    for (const rule of ['surface:dmarc-missing', 'surface:dmarc-p-none']) {
      expect(outcome(reading({ dmarc: ['v=DMARC1;p=quarantine'] }), rule)?.result).toBe('passed');
      expect(outcome(reading({ dmarc: null }), rule)?.result).toBe('not_run');
    }
    expect(outcome(reading({ spf: ['some-other=1'] }), 'surface:spf-missing')?.result).toBe(
      'failed'
    );
    expect(outcome(reading({ caa: 0 }), 'surface:caa-missing')).toMatchObject({
      result: 'failed',
      severity: 'low',
    });
    // A DNS answer that could not be read runs nothing.
    expect(
      outcome(reading({ dmarc: null, spf: null, caa: null }), 'surface:spf-missing')?.result
    ).toBe('not_run');
  });

  it('judges SPF only where mail is received (an MX record) or at the top watched name', () => {
    const sub = { name: 'hub.example.org', top: 'example.org', spf: [] };
    const noMail = outcome(reading({ ...sub, mx: 0 }), 'surface:spf-missing');
    expect(noMail?.result).toBe('passed');
    expect(noMail?.closeNote).toContain('example.org');
    expect(outcome(reading({ ...sub, mx: 2 }), 'surface:spf-missing')?.result).toBe('failed');
    expect(outcome(reading({ ...sub, mx: null }), 'surface:spf-missing')?.result).toBe('not_run');
    // The top name itself is judged with or without mail.
    expect(outcome(reading({ spf: [], mx: 0 }), 'surface:spf-missing')?.result).toBe('failed');
  });

  it('judges DMARC at the organisational domain unless the subdomain publishes its own', () => {
    const sub = { name: 'hub.example.org', top: 'example.org' };
    for (const rule of ['surface:dmarc-missing', 'surface:dmarc-p-none']) {
      const inherited = outcome(reading({ ...sub, dmarc: [], dmarcOwn: false }), rule);
      expect({ rule, result: inherited?.result }).toEqual({ rule, result: 'passed' });
      expect(inherited?.closeNote).toContain('example.org');
    }
    expect(
      outcome(
        reading({ ...sub, dmarc: ['v=DMARC1; p=none'], dmarcOwn: true }),
        'surface:dmarc-p-none'
      )?.result
    ).toBe('failed');
    expect(
      outcome(reading({ ...sub, dmarc: null, dmarcOwn: false }), 'surface:dmarc-missing')?.result
    ).toBe('not_run');
  });

  it('files a missing CAA once, on the top name, and passes where an ancestor has a record', () => {
    const sub = outcome(
      reading({ name: 'hub.example.org', top: 'example.org', caa: 0 }),
      'surface:caa-missing'
    );
    expect(sub?.result).toBe('passed');
    expect(sub?.closeNote).toContain('example.org');
    expect(outcome(reading({ caa: 0 }), 'surface:caa-missing')?.result).toBe('failed');
    const inherited = outcome(
      reading({ name: 'hub.example.org', top: 'example.org', caa: 2, caaAt: 'example.org' }),
      'surface:caa-missing'
    );
    expect(inherited).toMatchObject({ result: 'passed', evidence: { found_at: 'example.org' } });
  });

  it('runs no page rule when the page was not read', () => {
    const results = judgeSurface(reading({ https: null }), NOW);
    for (const rule of [
      'surface:hsts-missing',
      'surface:csp-missing',
      'surface:csp-weak',
      'surface:nosniff-missing',
      'surface:cert-expiring',
      'surface:cert-invalid',
    ]) {
      expect({ rule, result: results.find((one) => one.rule === rule)?.result }).toEqual({
        rule,
        result: 'not_run',
      });
    }
  });

  it('evaluates cert-expiring and cert-invalid from hop-0 TLS cert even when cross-site redirect leaves https null', () => {
    const expiring = new Date(NOW.getTime() + 5 * DAY);
    const results = judgeSurface(
      reading({ https: null, certNotAfter: expiring, tlsVerified: true }),
      NOW
    );
    expect(results.find((one) => one.rule === 'surface:csp-missing')?.result).toBe('not_run');
    expect(results.find((one) => one.rule === 'surface:hsts-missing')?.result).toBe('not_run');
    expect(results.find((one) => one.rule === 'surface:cert-invalid')?.result).toBe('passed');
    expect(results.find((one) => one.rule === 'surface:cert-expiring')).toMatchObject({
      result: 'failed',
      severity: 'high',
    });
  });

  it('sanitizes NUL and unpaired surrogates in CSP and TLS error evidence', () => {
    const dirtyCsp = reading();
    if (dirtyCsp.https !== null) {
      dirtyCsp.https.headers['content-security-policy'] = `script-src 'unsafe-eval' \u0000\uD800`;
    }
    const cspOutcome = outcome(dirtyCsp, 'surface:csp-weak');
    expect(String(cspOutcome?.evidence.policy)).not.toContain('\u0000');
    expect(String(cspOutcome?.evidence.policy).isWellFormed()).toBe(true);

    const dirtyTls = outcome(
      reading({ https: null, tlsError: 'ERR_TLS_\u0000\uD800' }),
      'surface:cert-invalid'
    );
    expect(String(dirtyTls?.evidence.error)).not.toContain('\u0000');
    expect(String(dirtyTls?.evidence.error).isWellFormed()).toBe(true);
  });
});
