import { untrusted, untrustedSource } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  redactCredentialClauses,
  redactModelMessages,
  redactSourceForAudit,
  scrubKeyShapes,
} from './redact.js';

// Every fixture is assembled from parts, so no credential-shaped literal sits in the source.
const hex = (length: number) => 'ab12cd34'.repeat(Math.ceil(length / 8)).slice(0, length);
const shapes: Record<string, { text: string; secret: string }> = {};
function shape(name: string, secret: string, text = secret) {
  shapes[name] = { text, secret };
}
shape('openrouter', ['sk', 'or', 'v1', hex(64)].join('-'));
shape('provider', ['sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0'].join('-'));
shape('github', 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8');
shape('github_fine', 'github' + '_pat_' + 'A1b2C3d4E5f6G7h8I9j0_K1l2M3n4');
shape('slack', 'xox' + 'b-' + '1234567890-abcdefghij');
shape('aws', 'AK' + 'IA' + 'ABCDEFGHIJKLMNOP');
shape('jwt', ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJmaXh0dXJlIn0', 'c2lnbmF0dXJlLXZhbHVl'].join('.'));
shape('desk', ['panoptes', 'Ab3dE6gH', 'a'.repeat(32)].join('_'));
shape('signin', 'pansl_' + 'b'.repeat(32));
shape('stripe', ['rk', 'live', 'A1b2C3d4E5f6G7h8'].join('_'));
shape('webhook_secret', 'wh' + 'sec_' + 'A1b2C3d4E5f6G7h8I9j0');
shape('digest', hex(64));
shape('bearer', 'A1b2C3d4.E5f6G7h8-I9j0K1l2', 'Authorization: Bearer A1b2C3d4.E5f6G7h8-I9j0K1l2');
shape('url', 'pass-word-1', 'postgresql://owner:' + 'pass-word-1' + '@db.example.test:5432/app');
shape(
  'discord',
  'A1b2C3d4E5f6G7h8I9j0',
  'https://discord.com/api/webhooks/' + '123456789012345678/' + 'A1b2C3d4E5f6G7h8I9j0'
);
const dashes = '-'.repeat(5);
const armor = (edge: string) => dashes + edge + ' PRIVATE ' + 'KEY' + dashes;
shape(
  'pem',
  'fixture-body-not-a-key',
  [armor('BEGIN'), 'fixture-body-not-a-key', armor('END')].join('\n')
);

describe('outgoing message redaction', () => {
  it.each(Object.entries(shapes))(
    'replaces a %s shaped value and keeps the words around it',
    (_, value) => {
      const result = scrubKeyShapes('before ' + value.text + ' after');
      expect(result.text).not.toContain(value.secret);
      expect(result.text.startsWith('before ')).toBe(true);
      expect(result.text.endsWith(' after')).toBe(true);
      expect(result.text).toContain('[redacted]');
      expect(result.replaced).toBeGreaterThanOrEqual(1);
      expect(scrubKeyShapes(result.text).text).toBe(result.text);
    }
  );

  it('leaves ordinary references, short hashes, dates and record ids alone', () => {
    const text =
      'Ticket 4f9c2a1 was reviewed on 2026-12-17 by the owner of case ' +
      '3fa85f64-5717-4562-b3fc-2c963f66afa6. Use model vendor/model-1.5 next.';
    expect(scrubKeyShapes(text)).toEqual({ text, replaced: 0 });
  });

  it('passes outside text through the case redaction and scrubs platform text for key shapes', () => {
    const note = 'Reviewed the export. password hunter2 remains';
    const desk = shapes.desk?.text ?? '';
    const result = redactModelMessages([
      { role: 'system', content: ['Classify the note. Reply with JSON.'] },
      { role: 'user', content: ['Note:', untrusted(note), 'Key ' + desk] },
      { role: 'user', content: [untrusted('second note with ' + desk)] },
    ]);
    expect(result.messages).toEqual([
      { role: 'system', content: 'Classify the note. Reply with JSON.' },
      // Literal text, so the expectation does not move with the redaction it checks.
      { role: 'user', content: 'Note:\nReviewed the export. [redacted]\nKey [redacted]' },
      { role: 'user', content: 'second note with [redacted]' },
    ]);
    const sent = JSON.stringify(result.messages);
    expect(sent).not.toContain('hunter2');
    expect(sent).not.toContain(desk);
    expect(result.redactions).toBe(3);
  });

  it('replaces a signed token whole wherever a word boundary comes before it', () => {
    const token = shapes.jwt?.text ?? '';
    for (const before of ['trace-', 'id="', 'token=', 'jwt: ', 'see.', '(', 'a-b-'])
      expect(scrubKeyShapes(before + token + ' after'), before).toEqual({
        text: before + '[redacted] after',
        replaced: 1,
      });
    // Two tokens in one dotted run are two replacements.
    expect(scrubKeyShapes(token + '.' + token)).toEqual({
      text: '[redacted].[redacted]',
      replaced: 2,
    });
  });

  it('finds a signed token exactly where the plain pattern for its shape finds one', () => {
    // The shape as one pattern. It is not used on real text because it reads a long run once
    // per `eyJ` inside it. On these short samples it says what must be replaced.
    const plain = /\beyJ[A-Za-z0-9_-]{6,}[.][A-Za-z0-9_-]{6,}[.][A-Za-z0-9_-]{6,}/g;
    const [head = '', body = '', tail = ''] = (shapes.jwt?.text ?? '').split('.');
    const token = [head, body, tail].join('.');
    for (const sample of [
      token,
      'x-' + token + '-y',
      // Glued to a letter, a digit or an underscore there is no word boundary.
      'word' + token,
      'id_' + token,
      '7' + token,
      // A start that only works further into the first segment.
      'eyJab-' + token,
      'eyJ-' + token,
      // Segments that are too short, or too few.
      ['eyJabc', body, tail].join('.'),
      [head, 'abc', tail].join('.'),
      [head, body, 'abc'].join('.'),
      [head, body].join('.'),
      head,
      // More segments than three, and a token that begins in the second segment.
      [token, 'more', 'segments'].join('.'),
      ['prefix', token].join('.'),
      ['prefix', head, body].join('.'),
      [head, body, tail, head, body, tail, head].join('.'),
      [head, 'abc', head, body, tail].join('.'),
      'first ' + token + ' then ' + token + '. End',
    ])
      expect(scrubKeyShapes(sample).text, sample).toBe(sample.replace(plain, '[redacted]'));
  });

  it('scrubs 200 kB of text built to slow a pattern down in linear time', () => {
    const size = 200_000;
    const fill = (unit: string) => unit.repeat(Math.ceil(size / unit.length));
    const mixed = ['A1b2C3d4', 'x'.repeat(40)].join('/');
    for (const [name, text] of [
      // Long runs of key characters with a word boundary at every step and no digit.
      ['slashes', fill('a/')],
      ['plus signs', fill('+a')],
      // The same with no upper-case letter, and with no lower-case letter.
      ['digits and lower case', fill('a1/')],
      ['upper case only', fill('A/')],
      // Token starts with no dot after them.
      ['token starts', fill('eyJaaaa-')],
      ['token starts with one dot', fill('eyJaaaaaa.bbb-')],
      // Other shapes that start often and never finish.
      ['bearer words', fill('Bearer ')],
      ['key prefixes', fill('sk-')],
      ['armor starts', fill('-----BEGIN PRIVATE KEY----- ')],
      ['url credentials', fill('://a:b')],
      ['hex runs', fill('abcdef0123456789g')],
      ['mixed runs', fill(mixed + ' ')],
    ] as const) {
      const started = performance.now();
      const result = scrubKeyShapes(text);
      // A linear pass takes a few milliseconds. The old patterns took seconds at this size.
      expect(performance.now() - started, name).toBeLessThan(1500);
      expect(result.text.length, name).toBeLessThanOrEqual(text.length + 10);
    }
  }, 120_000);

  it('replaces outside text that the case redaction refuses as a whole', () => {
    const result = redactModelMessages([
      { role: 'user', content: [untrusted('x'.repeat(20_001)), untrusted('')] },
    ]);
    expect(result.messages).toEqual([{ role: 'user', content: '[redacted]\n' }]);
    expect(result.redactions).toBe(1);
  });
});

describe('source-aware audit redaction', () => {
  it('redacts nonempty short literals, headers and complete query credentials', () => {
    const longSecret = 'v'.repeat(400);
    const source = [
      'const password = "q";',
      'const token = process.env.TOKEN || "r";',
      'PASSWORD=s',
      '  secret: t',
      'const authorization = "Bearer u";',
      'const cookie = "v=w";',
      'const password = `x`;',
      'secret = """y"""',
      'https://example.test/login?token=z',
      `https://example.test/login?authorization=${longSecret}`,
      `redis://:${longSecret}@example.test/0`,
    ];
    for (const line of source) {
      const result = redactSourceForAudit(line);
      expect(result.text, line).toContain('[redacted]');
      expect(result.text, line).not.toContain(longSecret);
      expect(redactSourceForAudit(result.text).text, line).toBe(result.text);
    }
    expect(redactSourceForAudit('{"password":"abc"}').text).toBe('{"password":"[redacted]"}');
    expect(redactSourceForAudit('token: string;').text).toBe('token: string;');
  });

  it('preserves readable TypeScript, SQL and YAML code above 20,000 characters while scrubbing secrets', () => {
    const jwt = shapes.jwt?.text ?? '';
    const dbPass = 'Sup3rS3cretDbPass!';
    const slackHook = 'https://hooks.slack.com/services/' + 'T00000000/B00000000/SecretToken123456';
    const discordHook = shapes.discord?.text ?? '';
    const pem = shapes.pem?.text ?? '';
    const stripeKey = shapes.stripe?.text ?? '';
    const hardcodedPass = 'hunter2-prod-value';
    const querySecret = 'tok_live_9876543210';
    const padding = 'export function safeHelper(x: number): number { return x + 1; }\n'.repeat(400);
    expect(padding.length).toBeGreaterThan(20_000);

    const source = [
      padding,
      'export async function handler(req: Request) {',
      '  const envKey = process.env.API_KEY;',
      '  const denoKey = Deno.env.get("STRIPE_SECRET");',
      `  const password = "${hardcodedPass}";`,
      `  const jwtToken = "${jwt}";`,
      `  const stripe = "${stripeKey}";`,
      `  const dbUrl = "postgresql://postgres:${dbPass}@db.internal:5432/prod";`,
      `  const slack = "${slackHook}";`,
      `  const discord = "${discordHook}";`,
      `  const signed = "https://files.example.test/export?token=${querySecret}&fmt=pdf";`,
      '  const pem = `' + pem + '`;',
      '  const label = "Enter your password";',
      '  const route = "/api/webhooks/stripe";',
      '  return { envKey, denoKey, label, route };',
      '}',
      'DB_PASSWORD=unquoted_env_secret_value',
      'PUBLIC_NAME=acme',
    ].join('\n');

    const redacted = redactSourceForAudit(source);
    expect(redacted.replaced).toBeGreaterThanOrEqual(8);
    // Code structure and safe references remain readable for security review.
    expect(redacted.text).toContain('export async function handler(req: Request) {');
    expect(redacted.text).toContain('const envKey = process.env.API_KEY;');
    expect(redacted.text).toContain('const denoKey = Deno.env.get("STRIPE_SECRET");');
    expect(redacted.text).toContain('const label = "Enter your password";');
    expect(redacted.text).toContain('const route = "/api/webhooks/stripe";');
    expect(redacted.text).toContain('PUBLIC_NAME=acme');
    expect(redacted.text).toContain('postgresql://postgres:[redacted]@db.internal:5432/prod');
    expect(redacted.text).toContain('const password = "[redacted]";');
    expect(redacted.text).toContain('DB_PASSWORD=[redacted]');
    // Zero secret material survives.
    for (const leaked of [
      jwt,
      dbPass,
      'SecretToken123456',
      shapes.discord?.secret ?? '',
      'fixture-body-not-a-key',
      stripeKey,
      hardcodedPass,
      querySecret,
      'unquoted_env_secret_value',
    ]) {
      expect(redacted.text).not.toContain(leaked);
    }
    // Idempotent on second pass.
    expect(redactSourceForAudit(redacted.text).text).toBe(redacted.text);
  });

  it('routes untrustedSource parts through source-aware redaction in redactModelMessages', () => {
    const code =
      'export const auth = { token: "secret-token-value-123", apiKey: "my-secret-api-val", ok: true };';
    const caseRes = redactModelMessages([{ role: 'user', content: [untrusted(code)] }]);
    const srcRes = redactModelMessages([{ role: 'user', content: [untrustedSource(code)] }]);
    // Case redaction withholds structured code; source redaction preserves code while hiding secret.
    expect(caseRes.messages[0]?.content).not.toContain('export const auth');
    expect(srcRes.messages[0]?.content).toContain('export const auth');
    expect(srcRes.messages[0]?.content).not.toContain('secret-token-value-123');
    expect(srcRes.messages[0]?.content).not.toContain('my-secret-api-val');
    expect(srcRes.messages[0]?.content).toContain('[redacted]');
    expect(srcRes.redactions).toBeGreaterThanOrEqual(2);
  });

  it('redacts unquoted .env secrets in numbered packets, unified diffs, typed TS, mixed quotes, ${} values, and >256-char strings', () => {
    const longSecret = 'super-secret-value-'.repeat(20);
    expect(longSecret.length).toBeGreaterThan(256);
    const lines = [
      '42\tDB_PASSWORD=unquoted_env_secret_value',
      '43\t  export API_KEY = unquoted_exported_secret # comment',
      '+DB_PASSWORD=added_diff_env_secret',
      '-STRIPE_WEBHOOK_SECRET=removed_diff_env_secret',
      ' CLIENT_SECRET=context_diff_env_secret',
      'const password: string = "hunter2-prod-value";',
      "readonly apiKey?: string | null = 'typed-optional-secret';",
      'private token!: Record<string, string> = "typed-generic-secret";',
      'function connect(host: string, dbPassword: string = "param-default-secret") { return host; }',
      'const secret = "don\'t-leak-this-secret";',
      "const token = 'can\"t-leak-this-token';",
      'const apiKey = "real-secret-${tail}-prod";',
      `const signingSecret = "${longSecret}";`,
      // Safe placeholders and non-secret typed declarations stay readable:
      'const templateSecret = "${DB_PASSWORD}";',
      'const workflowSecret = "${{ secrets.STRIPE_KEY }}";',
      'const displayName: string = "acme dashboard";',
    ];
    const source = lines.join('\n');
    const result = redactSourceForAudit(source);

    for (const leaked of [
      'unquoted_env_secret_value',
      'unquoted_exported_secret',
      'added_diff_env_secret',
      'removed_diff_env_secret',
      'context_diff_env_secret',
      'hunter2-prod-value',
      'typed-optional-secret',
      'typed-generic-secret',
      'param-default-secret',
      "don't-leak-this-secret",
      'can"t-leak-this-token',
      'real-secret-${tail}-prod',
      longSecret,
    ]) {
      expect(result.text, leaked).not.toContain(leaked);
    }
    expect(result.replaced).toBeGreaterThanOrEqual(13);
    expect(result.text).toContain('42\tDB_PASSWORD=[redacted]');
    expect(result.text).toContain('+DB_PASSWORD=[redacted]');
    expect(result.text).toContain('-STRIPE_WEBHOOK_SECRET=[redacted]');
    expect(result.text).toContain('const password: string = "[redacted]";');
    expect(result.text).toContain('const templateSecret = "${DB_PASSWORD}";');
    expect(result.text).toContain('const workflowSecret = "${{ secrets.STRIPE_KEY }}";');
    expect(result.text).toContain('const displayName: string = "acme dashboard";');
    // Idempotent on second pass.
    expect(redactSourceForAudit(result.text).text).toBe(result.text);
  });

  it('runs in linear time on 200 kB adversarial assignment lines', () => {
    const adversarial = [
      'a'.repeat(200_000),
      'password='.repeat(20_000),
      'const key: "'.repeat(15_000),
      ': "' + 'a'.repeat(199_990),
      'password: "' + '\\"'.repeat(50_000) + '"',
    ];
    for (const input of adversarial) {
      const started = performance.now();
      redactSourceForAudit(input);
      expect(performance.now() - started).toBeLessThan(1500);
    }
  });

  it('closes Round 2 redaction bypasses across YAML, lowercase env, JWEs, 0x keys, base64url, PEMs, OpenRouter keys, auth headers, partial markers and multiline literals', () => {
    const openrouterPunct = ['sk', 'or', 'v1', 'AbCdEf123456!#$%^+=-_XYZ'].join('-');
    const jweWrapped = [
      'eyJhbGciOiJSU0EtT0FFUCJ9',
      'ZW5jcnlwdGVkS2V5VmFsdWU',
      'aW5pdFZlY3RvcjEy',
      'Y2lwaGVyVGV4dEJvZHkxMjM',
      'YXV0aFRhZ1ZhbHVlMTI',
    ].join('.');
    const jweDirect = [
      'eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0',
      '',
      'aW5pdFZlY3RvcjEy',
      'Y2lwaGVyVGV4dEJvZHkxMjM',
      'YXV0aFRhZ1ZhbHVlMTI',
    ].join('.');
    const ethKey = '0x' + 'a1b2c3d4'.repeat(8);
    const b64url = 'aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7_bC9-dE';
    const sbSecret = 'sb_' + 'secret_' + 'AbCdEf0123456789_xyz';
    const ageKey = 'AGE-SECRET-KEY-1' + 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2';
    const pgpHead = '-----BEGIN PGP PRIVATE ' + 'KEY BLOCK-----';
    const pgpTail = '-----END PGP PRIVATE ' + 'KEY BLOCK-----';
    const truncPemHead = '-----BEGIN EC PRIVATE ' + 'KEY-----';

    const source = [
      // Partial [redacted] inside a real secret must NOT skip assignment/query redaction.
      `const db_password = "realPrefix_${hex(32)}";`,
      'const link = "https://example.test/x?password=realQueryPrefix_[redacted]";',
      // OpenRouter key with uppercase + punctuation.
      `const orKey = "${openrouterPunct}";`,
      // Case-insensitive bearer/basic headers.
      'const h1 = "bearer AbCdEf0123456789-token";',
      'const h2 = "basic dXNlcjpwYXNzd29yZDEyMzQ=";',
      // Empty-username Redis URL credentials.
      'const redis = "redis://:prodRedisPass99@cache.internal:6379/0";',
      'const rediss = "rediss://:tlsRedisPass88@cache.internal:6380/0";',
      // 5-part wrapped & direct JWEs.
      `const wrapped = "${jweWrapped}";`,
      `const direct = "${jweDirect}";`,
      // 0x-prefixed 64-hex private key and base64url + provider keys.
      `const signer = "${ethKey}";`,
      `const rawTok = "${b64url}";`,
      `const supa = "${sbSecret}";`,
      `const age = "${ageKey}";`,
      // Expanded SECRET_KEY_NAME + suffixed env vars.
      'const SECRET_KEY = "top-secret-key-val";',
      'const AWS_SECRET_ACCESS_KEY = "aws-secret-access-val";',
      'const SIGNING_KEY = "hmac-signing-val-123";',
      'const PASSPHRASE = "my-vault-passphrase";',
      'const DATABASE_URL = "postgresql://host.internal:5432/prod?sslmode=require";',
      'const REDIS_URL = "redis://cache.internal:6379";',
      'const API_KEY_LIVE = "live-api-key-val-99";',
      'const PASSWORD_PROD = "prod-password-val-99";',
      // Unquoted YAML and lowercase .env/.ini.
      '  password: unquoted_yaml_password_val',
      '  jwt_secret: unquoted_yaml_jwt_val',
      '  api_key: unquoted_yaml_api_val # inline comment',
      '  - secret_key: list_yaml_secret_val',
      'db_password=lowercase_env_secret_val',
      'MY_CUSTOM_KEY=custom_suffixed_key_val',
      // Fallback expressions & equality checks.
      'const apiKey = process.env.API_KEY || "fallback-secret-val";',
      "const token = env.TOKEN ?? 'nullish-fallback-val';",
      'if (password === "hardcoded-eq-secret") { allow(); }',
      // Unclosed quote to EOL.
      'const secret = "unclosed_secret_to_eol',
      // Multiline template literal, triple-quoted literal and YAML block scalar.
      'const jwt_secret = `',
      'multiline-template-line-1',
      'multiline-template-line-2',
      '`;',
      'api_key = """',
      'triple-quoted-secret-line',
      '"""',
      'private_key: |',
      '  yaml-block-secret-1',
      '  yaml-block-secret-2',
      'safe_setting: visible_value',
      // PGP private key block.
      pgpHead,
      'pgp-secret-body-line',
      pgpTail,
      // Safe code expressions & non-secret keys remain readable.
      'export interface Cfg { password: string; token?: string | null; }',
      'const obj = { password: req.body.password, asset_key: "repo:demo/app", key_file: "/run/secrets/key" };',
      // Truncated PEM ending at EOF without END armor.
      truncPemHead,
      'shortbase64body',
    ].join('\n');

    const result = redactSourceForAudit(source);
    for (const leaked of [
      'realPrefix_',
      'realQueryPrefix_',
      openrouterPunct,
      'AbCdEf123456!#$%^+=-_XYZ',
      'AbCdEf0123456789-token',
      'dXNlcjpwYXNzd29yZDEyMzQ=',
      'prodRedisPass99',
      'tlsRedisPass88',
      'Y2lwaGVyVGV4dEJvZHkxMjM',
      'YXV0aFRhZ1ZhbHVlMTI',
      ethKey,
      b64url,
      sbSecret,
      ageKey,
      'top-secret-key-val',
      'aws-secret-access-val',
      'hmac-signing-val-123',
      'my-vault-passphrase',
      'postgresql://host.internal:5432/prod?sslmode=require',
      'redis://cache.internal:6379',
      'live-api-key-val-99',
      'prod-password-val-99',
      'unquoted_yaml_password_val',
      'unquoted_yaml_jwt_val',
      'unquoted_yaml_api_val',
      'list_yaml_secret_val',
      'lowercase_env_secret_val',
      'custom_suffixed_key_val',
      'fallback-secret-val',
      'nullish-fallback-val',
      'hardcoded-eq-secret',
      'unclosed_secret_to_eol',
      'multiline-template-line-1',
      'multiline-template-line-2',
      'triple-quoted-secret-line',
      'yaml-block-secret-1',
      'yaml-block-secret-2',
      'pgp-secret-body-line',
      'shortbase64body',
    ]) {
      expect(result.text, leaked).not.toContain(leaked);
    }
    // Line count is strictly preserved across multiline constructs and truncated PEMs.
    expect(result.text.split('\n')).toHaveLength(source.split('\n').length);
    // Safe syntax and non-secret values stay readable.
    expect(result.text).toContain('safe_setting: visible_value');
    expect(result.text).toContain('password: string;');
    expect(result.text).toContain('password: req.body.password,');
    expect(result.text).toContain('asset_key: "repo:demo/app"');
    expect(result.text).toContain('key_file: "/run/secrets/key"');
    expect(result.text).toContain('# inline comment');
    // Idempotent on second pass.
    expect(redactSourceForAudit(result.text).text).toBe(result.text);
  });

  it('redacts variable-length Gemini keys with trailing hyphens and gemini_key / ollama_key assignments', () => {
    const geminiShort = 'AIza' + 'SyA0123456789abcdef0123456789-';
    const geminiLong = 'AIza' + 'SyB0123456789abcdefghijklmnopqrstuvwxyz0123456789-_';
    const scrubbed = scrubKeyShapes(`keys: ${geminiShort} and ${geminiLong}`);
    expect(scrubbed.text).toBe('keys: [redacted] and [redacted]');
    expect(scrubbed.replaced).toBe(2);

    const src = [
      `const gemini_key = "${geminiShort}";`,
      'const ollama_key = "ollama-bearer-token-987654";',
      'GEMINI_KEY=plain_unquoted_gemini_val',
      'OLLAMA_KEY=plain_unquoted_ollama_val',
    ].join('\n');
    const redacted = redactSourceForAudit(src);
    for (const leaked of [
      geminiShort,
      'ollama-bearer-token-987654',
      'plain_unquoted_gemini_val',
      'plain_unquoted_ollama_val',
    ]) {
      expect(redacted.text, leaked).not.toContain(leaked);
    }
    expect(redacted.replaced).toBeGreaterThanOrEqual(4);
  });
});

describe('credential clause redaction', () => {
  it('redacts short credential clauses without dropping surrounding reproduction text', () => {
    const cases = [
      [['Use', 'Bearer', 'shortpin', 'to reproduce the issue.'].join(' '), 'shortpin'],
      [['The', 'password is', 'violetgarden.'].join(' '), 'violetgarden'],
      [['password was', 'violetgarden;', 'rotate it'].join(' '), 'violetgarden'],
      [['password:', 'violetgarden'].join(' '), 'violetgarden'],
      [['const password = ', '"', 'abc', '";'].join(''), 'abc'],
      [['Authorization:', 'Bearer', 'x'].join(' '), 'x'],
    ] as const;
    for (const [input, secret] of cases) {
      const result = redactCredentialClauses(input);
      expect(result, input).not.toContain(secret);
      expect(result, input).toContain('[redacted]');
      expect(redactCredentialClauses(result), input).toBe(result);
    }
    expect(redactCredentialClauses(cases[0][0])).toBe(
      'Use Bearer [redacted] to reproduce the issue.'
    );
    expect(redactCredentialClauses(cases[4][0])).toBe('const password = "[redacted]";');
  });

  it('preserves safe prose, URLs, placeholders and source expressions', () => {
    const safe = [
      ['password', 'is', 'required'].join(' '),
      ['password', 'is', 'not reused'].join(' '),
      ['password reset is required'].join(' '),
      ['Bearer', 'token'].join(' '),
      ['Bearer', 'tokens'].join(' '),
      'https://example.test/api/users',
      'Use https://example.test/api/users?next=/admin',
      'https://example.test/api/users?token=abc',
      ['const password = ', 'process.env.PASSWORD;'].join(''),
      ['const password = ', '"', '${DB_PASSWORD}', '";'].join(''),
      ['const label = ', '"Enter your password";'].join(''),
      ['The', 'password is', 'rotated.'].join(' '),
      ['The', 'token is', 'revoked.'].join(' '),
      'https://example.com/password:abc',
      'https://example.com/api?next=password:abc',
      'const password: abc = getPassword();',
    ];
    for (const sample of safe) expect(redactCredentialClauses(sample), sample).toBe(sample);
  });

  it('redacts complete multiword credentials and preserves following prose', () => {
    const cases = [
      ['The password is violet garden', 'The password is [redacted]'],
      ['The password is violet garden. Rotate it.', 'The password is [redacted]. Rotate it.'],
      ['password: violet garden', 'password: [redacted]'],
      ['password: violet garden, rotate it', 'password: [redacted], rotate it'],
      ['password was violet garden; rotate it', 'password was [redacted]; rotate it'],
      ['See /api/users password: violetgarden', 'See /api/users password: [redacted]'],
      ['The password is violet garden and rotate it.', 'The password is [redacted] and rotate it.'],
      ['Use Bearer violet garden. Rotate it.', 'Use Bearer [redacted]. Rotate it.'],
      [
        'Use Bearer violet garden to reproduce the issue.',
        'Use Bearer [redacted] to reproduce the issue.',
      ],
    ] as const;
    for (const [input, expected] of cases) {
      const result = redactCredentialClauses(input);
      expect(result, input).toBe(expected);
      expect(result, input).not.toContain('violet');
      expect(result, input).not.toContain('garden');
      expect(redactCredentialClauses(result), input).toBe(result);
    }
  });
});
