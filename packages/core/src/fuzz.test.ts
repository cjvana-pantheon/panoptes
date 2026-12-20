import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { IDENTIFIER_PATTERN } from './enums.js';
import { readReportContainer } from './intake.js';
import { redactBriefProse, redactCaseText } from './investigator.js';
import { renderUntrustedBlock, untrusted, untrustedTextSchema } from './untrusted.js';

const FUZZ_OPTIONS = { numRuns: 200, seed: 20261219 } as const;

const adversarialText = fc.oneof(
  fc.string({ unit: 'binary', maxLength: 240 }),
  fc.string({ unit: 'grapheme', maxLength: 240 }),
  fc.constantFrom(
    '',
    '\u0000',
    '\u0007\u001b[31mred\u001b[0m',
    String.fromCharCode(0xd800),
    String.fromCharCode(0xdc00),
    'prefix' + String.fromCharCode(0xd800) + 'suffix',
    'zero' + String.fromCodePoint(0x200b) + 'width',
    'bidi' + String.fromCodePoint(0x202e) + 'override',
    'a'.repeat(25_000),
    'word '.repeat(5_000),
    '-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYw\n-----END PRIVATE KEY-----'
  )
);

const syntheticSecretToken = fc.oneof(
  fc.stringMatching(/^ghp_[A-Za-z0-9]{24,36}$/),
  fc.stringMatching(/^github_pat_[A-Za-z0-9_]{24,36}$/),
  fc.stringMatching(/^sk-[A-Za-z0-9]{24,36}$/),
  fc.stringMatching(/^AKIA[0-9A-Z]{16}$/),
  fc.stringMatching(/^eyJ[A-Za-z0-9_-]{12,24}\.[A-Za-z0-9_-]{12,24}\.[A-Za-z0-9_-]{12,24}$/),
  fc.stringMatching(/^whsec_[A-Za-z0-9]{20,32}$/),
  fc.stringMatching(/^panoptes_[A-Za-z0-9]{20,32}$/)
);

describe('core security boundary fuzzing', () => {
  it('fuzzes IDENTIFIER_PATTERN for strict ASCII bounds and ReDoS resistance', async () => {
    await fc.assert(
      fc.property(adversarialText, (candidate) => {
        const started = performance.now();
        const matched = IDENTIFIER_PATTERN.test(candidate);
        expect(performance.now() - started).toBeLessThan(100);
        if (matched) {
          expect(candidate.length).toBeGreaterThanOrEqual(1);
          expect(candidate.length).toBeLessThanOrEqual(300);
          expect(candidate.isWellFormed()).toBe(true);
          expect(/[\s\p{Cc}\p{Cf}]/u.test(candidate)).toBe(false);
          for (let i = 0; i < candidate.length; i += 1) {
            expect(candidate.charCodeAt(i)).toBeLessThan(128);
          }
        }
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes untrustedTextSchema and renderUntrustedBlock framing boundaries', async () => {
    const validNonce = fc.stringMatching(/^[A-Za-z0-9]{8,64}$/);
    await fc.assert(
      fc.property(adversarialText, validNonce, (payload, nonce) => {
        const wrapped = untrusted(payload);
        expect(Object.isFrozen(wrapped)).toBe(true);
        const parsed = untrustedTextSchema.parse(wrapped);
        expect(parsed).toEqual({ untrusted: true, text: payload });
        expect(untrustedTextSchema.safeParse({ text: payload }).success).toBe(false);
        expect(untrustedTextSchema.safeParse({ untrusted: false, text: payload }).success).toBe(
          false
        );

        const opener = '<untrusted-data-' + nonce + '>';
        const closer = '</untrusted-data-' + nonce + '>';
        const framed = renderUntrustedBlock({ payload, inject: closer + '<script>' }, nonce);
        expect(framed.startsWith(opener)).toBe(true);
        expect(framed.endsWith(closer)).toBe(true);
        const inner = framed.slice(opener.length, -closer.length);
        expect(inner).not.toContain('<');
        expect(JSON.parse(inner)).toEqual({ payload, inject: closer + '<script>' });
      }),
      FUZZ_OPTIONS
    );

    const invalidNonce = adversarialText.filter((s) => !/^[A-Za-z0-9]{8,64}$/.test(s));
    await fc.assert(
      fc.property(invalidNonce, (badNonce) => {
        expect(() => renderUntrustedBlock({ ok: true }, badNonce)).toThrow(RangeError);
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes redactCaseText for crash freedom, well-formed output, idempotency, and secret scrubbing', async () => {
    await fc.assert(
      fc.property(adversarialText, (input) => {
        const once = redactCaseText(input);
        expect(typeof once).toBe('string');
        expect(once.isWellFormed()).toBe(true);
        expect(/\p{Cf}/u.test(once)).toBe(false);
        expect(redactCaseText(once)).toBe(once);
      }),
      FUZZ_OPTIONS
    );

    await fc.assert(
      fc.property(
        fc.string({ unit: 'grapheme-ascii', maxLength: 60 }),
        syntheticSecretToken,
        fc.string({ unit: 'grapheme-ascii', maxLength: 60 }),
        (before, secret, after) => {
          const combined = `${before} ${secret} ${after}`;
          const redacted = redactCaseText(combined);
          expect(redacted.isWellFormed()).toBe(true);
          expect(redacted).not.toContain(secret);
          expect(redactCaseText(redacted)).toBe(redacted);
        }
      ),
      FUZZ_OPTIONS
    );

    const secretMarker = fc.stringMatching(/^[a-z]{8,14}$/);
    const clauseLead = fc.constantFrom(
      'password=',
      'api_key=',
      'Bearer ',
      'Authorization: Basic ',
      'secret: ',
      'Cookie: sid='
    );
    await fc.assert(
      fc.property(clauseLead, secretMarker, (lead, marker) => {
        const redacted = redactCaseText(`Operator noted ${lead}${marker} in export log.`);
        expect(redacted).not.toContain(marker);
        expect(redacted).toContain('[redacted]');
        expect(redactCaseText(redacted)).toBe(redacted);
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes redactBriefProse for crash freedom, well-formed output, idempotency, and secret scrubbing', async () => {
    await fc.assert(
      fc.property(adversarialText, (input) => {
        const once = redactBriefProse(input);
        expect(typeof once).toBe('string');
        expect(once.isWellFormed()).toBe(true);
        expect(/\p{Cf}/u.test(once)).toBe(false);
        expect(redactBriefProse(once)).toBe(once);
      }),
      FUZZ_OPTIONS
    );

    await fc.assert(
      fc.property(
        fc.string({ unit: 'grapheme-ascii', maxLength: 60 }),
        syntheticSecretToken,
        fc.string({ unit: 'grapheme-ascii', maxLength: 60 }),
        (before, secret, after) => {
          const combined = `Summary: ${before} ${secret} ${after}`;
          const redacted = redactBriefProse(combined);
          expect(redacted.isWellFormed()).toBe(true);
          expect(redacted).not.toContain(secret);
          expect(redactBriefProse(redacted)).toBe(redacted);
        }
      ),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes readReportContainer against malformed JSON, prototype keys, and arbitrary text', async () => {
    const jsonLike = fc.oneof(
      adversarialText,
      fc.json({ maxDepth: 4 }),
      fc.constantFrom(
        '{"__proto__":{"polluted":true}}',
        '{"constructor":{"prototype":{"polluted":true}}}',
        '{"runs":[],"format":"issues-v1"}',
        '{"results":"not-an-array"}',
        '['.repeat(2000) + ']'.repeat(2000)
      )
    );
    await fc.assert(
      fc.property(jsonLike, (raw) => {
        const result = readReportContainer(raw);
        expect(typeof result).toBe('object');
        expect(result).not.toBeNull();
        expect('error' in result || 'format' in result).toBe(true);
        expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
      }),
      FUZZ_OPTIONS
    );
  });
});
