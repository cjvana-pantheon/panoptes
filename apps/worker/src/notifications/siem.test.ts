import { describe, expect, it } from 'vitest';
import {
  AlertFlapSuppressor,
  SinkCircuitBreaker,
  computeExponentialBackoffMs,
  deliverToSink,
} from './dispatch.js';
import {
  OPSGENIE_EU_ALERTS_URL,
  OPSGENIE_US_ALERTS_URL,
  buildOpsgenieAlertPayload,
  mapOpsgeniePriority,
  sendOpsgenieNotification,
} from './opsgenie.js';
import {
  OCSF_FINDINGS_CATEGORY_UID,
  OCSF_SCHEMA_VERSION,
  OCSF_SECURITY_FINDING_CLASS_UID,
  PANOPTES_SYSLOG_SD_ID,
  buildSiemHttpEnvelope,
  buildSplunkHecPayload,
  escapeCefExtensionValue,
  escapeCefHeaderField,
  escapeSyslogSdValue,
  formatCefEvent,
  formatOcsfSecurityFinding,
  formatSyslogRfc5424,
  sendSiemNotification,
} from './siem.js';
import {
  buildTeamsAdaptiveCardPayload,
  escapeTeamsAdaptiveText,
  sendTeamsNotification,
} from './teams.js';
import type { SinkDeliveryRecord, SinkMessage } from './types.js';
import {
  buildWebhookSignatureHeaders,
  sendGenericWebhookNotification,
  signWebhookPayload,
  signWebhookPayloadV1,
  verifyWebhookSignature,
} from './webhook.js';

const NOW = new Date('2026-12-10T14:00:00.000Z');
const PUBLIC_RESOLVE = () => Promise.resolve(['93.184.216.34']);
const bodyText = (init?: RequestInit): string => (typeof init?.body === 'string' ? init.body : '');

const BASE_MESSAGE: SinkMessage = {
  subjectKind: 'finding',
  subjectId: '11111111-1111-4111-8111-111111111111',
  noticeId: '22222222-2222-4222-8222-222222222222',
  topic: 'finding',
  severity: 'critical',
  title: 'Public S3 bucket exposes customer backups',
  summary: 'Bucket northwind-backups allows unauthenticated public list and read access.',
  dedupKey: 'panoptes:finding:11111111-1111-4111-8111-111111111111:finding',
  deepLink: 'https://desk.example.com/findings/11111111-1111-4111-8111-111111111111',
  occurredAt: NOW,
};

describe('OCSF 1.3.0 Security Finding formatter', () => {
  it('emits a valid OCSF 1.3.0 Security Finding (class_uid 2001) across severities and lifecycle actions', () => {
    const ocsf = formatOcsfSecurityFinding(BASE_MESSAGE, {
      loggedAt: new Date('2026-12-10T14:00:05.000Z'),
      cloudProvider: 'AWS',
      accountUid: '123456789012',
      resourceUid: 'arn:aws:s3:::northwind-backups',
      resourceType: 'aws_s3_bucket',
    });

    expect(ocsf.class_uid).toBe(OCSF_SECURITY_FINDING_CLASS_UID);
    expect(ocsf.class_name).toBe('Security Finding');
    expect(ocsf.category_uid).toBe(OCSF_FINDINGS_CATEGORY_UID);
    expect(ocsf.category_name).toBe('Findings');
    expect(ocsf.activity_id).toBe(1);
    expect(ocsf.activity_name).toBe('Create');
    expect(ocsf.type_uid).toBe(200101);
    expect(ocsf.type_name).toBe('Security Finding: Create');
    expect(ocsf.severity_id).toBe(5);
    expect(ocsf.severity).toBe('Critical');
    expect(ocsf.state_id).toBe(1);
    expect(ocsf.state).toBe('New');
    expect(ocsf.time).toBe(NOW.getTime());
    expect(ocsf.time_dt).toBe(NOW.toISOString());
    expect(ocsf.metadata).toMatchObject({
      version: OCSF_SCHEMA_VERSION,
      product: {
        name: 'Panoptes',
        vendor_name: 'Panoptes',
        feature: { name: 'finding' },
      },
      uid: BASE_MESSAGE.noticeId,
      correlation_uid: BASE_MESSAGE.dedupKey,
    });
    expect(ocsf.finding_info).toMatchObject({
      uid: BASE_MESSAGE.subjectId,
      title: BASE_MESSAGE.title,
      desc: BASE_MESSAGE.summary,
      product_uid: 'panoptes',
      src_url: BASE_MESSAGE.deepLink,
      types: ['finding', 'finding'],
      analytic: { name: 'panoptes.finding', type_id: 1, type: 'Rule' },
    });
    expect(ocsf.resources).toEqual([
      { uid: 'arn:aws:s3:::northwind-backups', type: 'aws_s3_bucket' },
    ]);
    expect(ocsf.cloud).toEqual({
      provider: 'AWS',
      account: { uid: '123456789012' },
    });

    // Resolve lifecycle maps to activity_id 3 (Close) and type_uid 200103.
    const resolved = formatOcsfSecurityFinding({ ...BASE_MESSAGE, action: 'resolve' });
    expect(resolved.activity_id).toBe(3);
    expect(resolved.activity_name).toBe('Close');
    expect(resolved.type_uid).toBe(200103);
    expect(resolved.state_id).toBe(4);
    expect(resolved.state).toBe('Resolved');

    // Verify all 5 severity levels map to OCSF severity_id 1..5.
    const expectedSeverities = [
      ['info', 1, 'Informational'],
      ['low', 2, 'Low'],
      ['medium', 3, 'Medium'],
      ['high', 4, 'High'],
      ['critical', 5, 'Critical'],
    ] as const;
    for (const [sev, id, label] of expectedSeverities) {
      const formatted = formatOcsfSecurityFinding({ ...BASE_MESSAGE, severity: sev });
      expect(formatted.severity_id).toBe(id);
      expect(formatted.severity).toBe(label);
    }
  });

  it('redacts credentials, tokens, PEM blocks, and unsafe deep links from OCSF output', () => {
    const leaky: SinkMessage = {
      ...BASE_MESSAGE,
      title: 'Leaked key AKIAIOSFODNN7EXAMPLE and Bearer superSecretToken123456',
      summary:
        'Found password=hunter2-secret api_key=sk-proj-abcdefghijklmnop123456 ' +
        'postgres://admin:topsecret@db.internal:5432/prod ' +
        '-----BEGIN PRIVATE KEY-----MIIEvQIBADANBg-----END PRIVATE KEY-----',
      deepLink: 'javascript:alert(1)',
    };
    const serialized = JSON.stringify(formatOcsfSecurityFinding(leaky));
    expect(serialized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(serialized).not.toContain('superSecretToken123456');
    expect(serialized).not.toContain('hunter2-secret');
    expect(serialized).not.toContain('sk-proj-abcdefghijklmnop123456');
    expect(serialized).not.toContain('topsecret');
    expect(serialized).not.toContain('MIIEvQIBADANBg');
    expect(serialized).not.toContain('javascript:');
    expect(serialized).toContain('[REDACTED]');
  });
});

describe('ArcSight CEF formatter and injection escaping', () => {
  it('escapes pipes, backslashes, equals signs, and newlines to prevent CEF log injection', () => {
    expect(escapeCefHeaderField('Alert | with \\ backslash\r\nand newline')).toBe(
      'Alert \\| with \\\\ backslash and newline'
    );
    expect(escapeCefExtensionValue('key=val\\dir\r\nCEF:0|Evil|Spoof|1|1|Injected|10|')).toBe(
      'key\\=val\\\\dir\\nCEF:0|Evil|Spoof|1|1|Injected|10|'
    );

    const malicious: SinkMessage = {
      ...BASE_MESSAGE,
      title: 'IAM|Escalation\\Admin\r\nCEF:0|Evil|Fake|1.0|99|Spoofed|10|msg=pwned',
      summary:
        'role=admin\\prod\nCEF:0|Attacker|Forged|1|1|Fake|10|act=allow\rpassword=mySecret999',
      dedupKey: 'panoptes:case:abc=123\\def\nfake=1',
    };
    const cef = formatCefEvent(malicious);

    // Must remain strictly single-line with zero raw CR or LF characters.
    expect(cef.startsWith('CEF:0|Panoptes|Panoptes|1.0.0|')).toBe(true);
    expect(cef).not.toContain('\n');
    expect(cef).not.toContain('\r');
    expect(cef).not.toContain('mySecret999');

    // Parse the 7 CEF header fields + extension using proper backslash-aware unescaped pipe splitting.
    const fields: string[] = [];
    let current = '';
    for (let i = 0; i < cef.length; i += 1) {
      const ch = cef[i]!;
      if (fields.length < 7) {
        if (ch === '\\' && i + 1 < cef.length) {
          current += ch + cef[i + 1]!;
          i += 1;
          continue;
        }
        if (ch === '|') {
          fields.push(current);
          current = '';
          continue;
        }
      }
      current += ch;
    }
    fields.push(current);

    expect(fields).toHaveLength(8);
    expect(fields[0]).toBe('CEF:0');
    expect(fields[1]).toBe('Panoptes');
    expect(fields[2]).toBe('Panoptes');
    expect(fields[5]).toContain('IAM\\|Escalation\\\\Admin');
    expect(fields[5]).toContain('CEF:0\\|Evil\\|Fake');
    expect(fields[6]).toBe('10');
    expect(fields[7]).toContain('msg=role\\=admin\\\\prod\\nCEF:0');
    expect(fields[7]).toContain('externalId=panoptes:case:abc\\=123\\\\def\\nfake\\=1');
  });
});

describe('RFC 5424 Syslog formatter and CRLF injection prevention', () => {
  it('emits valid RFC 5424 messages with [panoptes@32473 ...] structured data and strips CRLF', () => {
    const malicious: SinkMessage = {
      ...BASE_MESSAGE,
      severity: 'high',
      topic: 'case_opened\r\n<134>1',
      title: 'Suspicious login\r\n<14>1 2026-12-10T14:00:00Z forged host',
      summary: 'Token ghp_1234567890abcdefghij1234567890 used\x00with "quotes"] and \\slash',
      dedupKey: 'panoptes:case:"evil"]\\key\r\nnext',
    };
    const line = formatSyslogRfc5424(malicious, {
      facility: 10,
      hostname: 'desk-01.example.com\r\nfake',
      appName: 'panoptes\tworker',
      procId: '42\n99',
    });

    // Facility 10 * 8 + high(3) = 83
    expect(line.startsWith('<83>1 2026-12-10T14:00:00.000Z ')).toBe(true);
    expect(line).toContain(`[${PANOPTES_SYSLOG_SD_ID} `);
    expect(line).toContain('dedupKey="panoptes:case:\\"evil\\"\\]\\\\key next"');
    expect(line).not.toContain('\r');
    expect(line).not.toContain('\n');
    expect(line).not.toContain('\0');
    expect(line).not.toContain('ghp_1234567890abcdefghij1234567890');
    expect(line).toContain('[REDACTED]');

    // Verify RFC 5424 SD-VALUE escaping helper directly.
    expect(escapeSyslogSdValue('a\\b"c]d\r\ne')).toBe('a\\\\b\\"c\\]d e');
  });
});

describe('Splunk HEC and generic SIEM HTTP transport', () => {
  it('builds Splunk HEC envelopes for OCSF, CEF, and Syslog and delivers over SSRF-hardened HTTPS', async () => {
    const hec = buildSplunkHecPayload(BASE_MESSAGE, {
      host: 'panoptes-prod',
      index: 'security_alerts',
      source: 'panoptes',
    });
    expect(hec.host).toBe('panoptes-prod');
    expect(hec.index).toBe('security_alerts');
    expect(hec.sourcetype).toBe('panoptes:ocsf');
    expect(hec.time).toBe(NOW.getTime() / 1000);
    expect(typeof hec.event).toBe('object');

    const cefEnv = buildSiemHttpEnvelope(BASE_MESSAGE, 'cef');
    expect(cefEnv.contentType).toBe('text/plain; charset=utf-8');
    expect(cefEnv.body.startsWith('CEF:0|Panoptes|Panoptes|')).toBe(true);

    const syslogEnv = buildSiemHttpEnvelope(BASE_MESSAGE, 'syslog');
    expect(syslogEnv.contentType).toBe('text/plain; charset=utf-8');
    expect(syslogEnv.body).toContain(`[${PANOPTES_SYSLOG_SD_ID} `);

    let seenAuth = '';
    let seenBody = '';
    const hecRes = await sendSiemNotification(
      'hec-token-fixture-0123456789abcdef',
      {
        url: 'https://splunk.example.com/services/collector/event',
        format: 'splunk_hec',
        index: 'secops',
      },
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        webhookAllowedHosts: ['splunk.example.com'],
        fetcher: (_url, init) => {
          seenAuth = new Headers(init?.headers).get('authorization') ?? '';
          seenBody = bodyText(init);
          return Promise.resolve(Response.json({ text: 'Success', code: 0 }, { status: 200 }));
        },
      }
    );
    expect(hecRes).toMatchObject({
      status: 'sent',
      httpStatus: 200,
      externalRef: 'siem:splunk_hec:200',
    });
    expect(seenAuth).toBe('Splunk hec-token-fixture-0123456789abcdef');
    expect(JSON.parse(seenBody)).toMatchObject({
      index: 'secops',
      sourcetype: 'panoptes:ocsf',
      event: { class_uid: 2001 },
    });

    // HMAC-authenticated OCSF SIEM delivery must verify cleanly via verifyWebhookSignature.
    const hmacSecret = 'siem-hmac-signing-secret-fixture-01';
    let capturedHeaders = new Headers();
    let capturedPayload = '';
    const hmacRes = await sendSiemNotification(
      hmacSecret,
      {
        url: 'https://siem.example.com/ocsf',
        format: 'ocsf',
        auth_scheme: 'hmac',
      },
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (_url, init) => {
          capturedHeaders = new Headers(init?.headers);
          capturedPayload = bodyText(init);
          return Promise.resolve(new Response('ok', { status: 202 }));
        },
      }
    );
    expect(hmacRes).toMatchObject({ status: 'sent', httpStatus: 202 });
    expect(
      verifyWebhookSignature({
        payload: capturedPayload,
        timestamp: capturedHeaders.get('x-panoptes-timestamp') ?? '',
        signature: capturedHeaders.get('x-panoptes-signature') ?? '',
        secret: hmacSecret,
        toleranceSeconds: 300,
        now: NOW,
      })
    ).toBe(true);
  });

  it('rejects SSRF targets (loopback, metadata, private IPv4/IPv6, HTTP, redirects) for SIEM sink', async () => {
    const token = 'hec-token-fixture-0123456789abcdef';
    const ssrfUrls = [
      'http://splunk.example.com/services/collector',
      'https://127.0.0.1/services/collector',
      'https://169.254.169.254/latest/meta-data',
      'https://[::1]/services/collector',
      'https://localhost/services/collector',
    ];
    for (const url of ssrfUrls) {
      const res = await sendSiemNotification(
        token,
        { url, format: 'splunk_hec' },
        BASE_MESSAGE,
        NOW,
        { resolve: PUBLIC_RESOLVE }
      );
      expect(res.status, url).toBe('failed');
      expect(res.retryable, url).toBe(false);
    }

    for (const privateIp of [
      '127.0.0.1',
      '169.254.169.254',
      '10.0.0.5',
      '::ffff:169.254.169.254',
    ]) {
      const res = await sendSiemNotification(
        token,
        { url: 'https://splunk.example.com/services/collector', format: 'splunk_hec' },
        BASE_MESSAGE,
        NOW,
        { resolve: () => Promise.resolve([privateIp]) }
      );
      expect(res, privateIp).toMatchObject({ status: 'failed', errorClass: 'private_ip' });
    }

    const redirected = await sendSiemNotification(
      token,
      { url: 'https://splunk.example.com/services/collector', format: 'splunk_hec' },
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: () =>
          Promise.resolve(
            new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } })
          ),
      }
    );
    expect(redirected).toMatchObject({ status: 'failed', errorClass: 'redirect_refused' });
  });
});

describe('Microsoft Teams Adaptive Card v1.4 sink', () => {
  it('builds escaped Adaptive Card v1.4 payloads and blocks HTML/Markdown injection', () => {
    expect(escapeTeamsAdaptiveText('<img src=x onerror=alert(1)> [click](https://evil.test)')).toBe(
      '&lt;img src=x onerror=alert\\(1\\)&gt; \\[click\\]\\(https://evil.test\\)'
    );

    const payload = buildTeamsAdaptiveCardPayload({
      ...BASE_MESSAGE,
      title: 'Suspicious <script>alert(1)</script> [phish](https://evil.test)',
      summary: 'Detected **injected** `markdown` and <a href="x">html</a>',
    });
    const attachments = payload.attachments as Array<{
      content: {
        type: string;
        version: string;
        body: Array<{ items?: Array<{ text?: string }>; text?: string }>;
        actions?: Array<{ type: string; title: string; url: string }>;
      };
    }>;
    const card = attachments[0]!.content;
    const headerText = card.body[0]?.items?.[0]?.text ?? '';
    const summaryText = card.body[1]?.text ?? '';
    expect(card.type).toBe('AdaptiveCard');
    expect(card.version).toBe('1.4');
    expect(headerText).toContain('[CRITICAL]');
    expect(headerText).toContain('&lt;script&gt;alert\\(1\\)&lt;/script&gt;');
    expect(headerText).toContain('\\[phish\\]\\(https://evil.test\\)');
    expect(headerText).not.toContain('<script>');
    expect(summaryText).toContain('\\*\\*injected\\*\\*');
    expect(summaryText).toContain('\\`markdown\\`');
    expect(summaryText).toContain('&lt;a href="x"&gt;html&lt;/a&gt;');
    expect(summaryText).not.toContain('<a href=');
    expect(card.actions).toEqual([
      {
        type: 'Action.OpenUrl',
        title: 'Open evidence in Panoptes',
        url: BASE_MESSAGE.deepLink!,
      },
    ]);

    // Unsafe deep link schemes must be omitted from actions.
    const unsafeLinkCard = buildTeamsAdaptiveCardPayload({
      ...BASE_MESSAGE,
      deepLink: 'javascript:alert(1)',
    });
    expect(JSON.stringify(unsafeLinkCard)).not.toContain('javascript:');
    expect(JSON.stringify(unsafeLinkCard)).not.toContain('Action.OpenUrl');
  });

  it('delivers to allowlisted Teams/Power Automate hosts and rejects SSRF and non-Teams hosts', async () => {
    let postedBody = '';
    const res = await sendTeamsNotification(
      'https://northwind.webhook.office.com/webhookb2/abc/IncomingWebhook/def/ghi',
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (_url, init) => {
          postedBody = bodyText(init);
          return Promise.resolve(new Response('1', { status: 200 }));
        },
      }
    );
    expect(res).toMatchObject({ status: 'sent', httpStatus: 200 });
    expect(postedBody).toContain('application/vnd.microsoft.card.adaptive');

    const logicAppRes = await sendTeamsNotification(
      'https://prod-12.westus.logic.azure.com/workflows/abc123/triggers/manual/paths/invoke',
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: () => Promise.resolve(new Response('', { status: 202 })),
      }
    );
    expect(logicAppRes).toMatchObject({ status: 'sent', httpStatus: 202 });

    // SSRF & host allowlist rejections.
    for (const badUrl of [
      'https://evil.example.com/webhookb2/abc',
      'http://northwind.webhook.office.com/webhookb2/abc',
      'https://127.0.0.1/webhookb2/abc',
      'https://169.254.169.254/latest/meta-data',
      'https://localhost/webhookb2/abc',
    ]) {
      const blocked = await sendTeamsNotification(badUrl, BASE_MESSAGE, NOW, {
        resolve: PUBLIC_RESOLVE,
      });
      expect(blocked.status, badUrl).toBe('failed');
      expect(blocked.retryable, badUrl).toBe(false);
    }

    for (const privateIp of [
      '127.0.0.1',
      '169.254.169.254',
      '10.1.2.3',
      '::1',
      '::ffff:127.0.0.1',
    ]) {
      const blocked = await sendTeamsNotification(
        'https://northwind.webhook.office.com/webhookb2/abc',
        BASE_MESSAGE,
        NOW,
        { resolve: () => Promise.resolve([privateIp]) }
      );
      expect(blocked, privateIp).toMatchObject({ status: 'failed', errorClass: 'private_ip' });
    }
  });
});

describe('Opsgenie Alert API v2 sink', () => {
  it('maps Panoptes severities to P1-P5 and builds deduplicated alias payloads with safe tags', () => {
    expect(mapOpsgeniePriority('critical')).toBe('P1');
    expect(mapOpsgeniePriority('high')).toBe('P2');
    expect(mapOpsgeniePriority('medium')).toBe('P3');
    expect(mapOpsgeniePriority('low')).toBe('P4');
    expect(mapOpsgeniePriority('info')).toBe('P5');

    const payload = buildOpsgenieAlertPayload(BASE_MESSAGE, {
      entity: 'aws-prod-s3',
      tags: ['secops', 'cloud:aws'],
    });
    expect(payload).toMatchObject({
      alias: BASE_MESSAGE.dedupKey,
      priority: 'P1',
      source: 'panoptes',
      entity: 'aws-prod-s3',
    });
    expect(payload.tags).toEqual([
      'panoptes',
      'severity:critical',
      'topic:finding',
      'subject:finding',
      'secops',
      'cloud:aws',
    ]);
  });

  it('delivers US/EU trigger and alias-based resolve requests and rejects private IP SSRF', async () => {
    const seenUrls: string[] = [];
    const seenAuths: string[] = [];
    const seenBodies: Record<string, unknown>[] = [];
    const fetcher: typeof fetch = (input, init) => {
      seenUrls.push(
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      );
      seenAuths.push(new Headers(init?.headers).get('authorization') ?? '');
      seenBodies.push(JSON.parse(bodyText(init)) as Record<string, unknown>);
      return Promise.resolve(
        Response.json(
          { result: 'Request will be processed', requestId: 'og-req-42' },
          { status: 202 }
        )
      );
    };

    const createRes = await sendOpsgenieNotification(
      'opsgenie-api-key-fixture-1234567890',
      { region: 'us', entity: 'northwind-prod' },
      BASE_MESSAGE,
      NOW,
      { resolve: PUBLIC_RESOLVE, fetcher }
    );
    expect(createRes).toMatchObject({ status: 'sent', httpStatus: 202, externalRef: 'og-req-42' });
    expect(seenUrls[0]).toBe(OPSGENIE_US_ALERTS_URL);
    expect(seenAuths[0]).toBe('GenieKey opsgenie-api-key-fixture-1234567890');
    expect(seenBodies[0]).toMatchObject({
      alias: BASE_MESSAGE.dedupKey,
      priority: 'P1',
    });

    const closeRes = await sendOpsgenieNotification(
      'opsgenie-api-key-fixture-1234567890',
      { region: 'eu' },
      { ...BASE_MESSAGE, action: 'resolve' },
      NOW,
      { resolve: PUBLIC_RESOLVE, fetcher }
    );
    expect(closeRes.status).toBe('sent');
    expect(seenUrls[1]).toBe(
      `${OPSGENIE_EU_ALERTS_URL}/${encodeURIComponent(BASE_MESSAGE.dedupKey)}/close?identifierType=alias`
    );

    // Rejects CRLF/header-injection API keys and private DNS resolutions.
    const badKey = await sendOpsgenieNotification(
      'opsgenie-key-12345\r\nX-Injected: true',
      { region: 'us' },
      BASE_MESSAGE,
      NOW,
      { resolve: PUBLIC_RESOLVE }
    );
    expect(badKey).toMatchObject({ status: 'failed', errorClass: 'invalid_secret' });

    for (const privateIp of ['127.0.0.1', '169.254.169.254', '192.168.1.5', '::ffff:10.0.0.1']) {
      const ssrf = await sendOpsgenieNotification(
        'opsgenie-api-key-fixture-1234567890',
        { region: 'us' },
        BASE_MESSAGE,
        NOW,
        { resolve: () => Promise.resolve([privateIp]) }
      );
      expect(ssrf, privateIp).toMatchObject({ status: 'failed', errorClass: 'private_ip' });
    }
  });
});

describe('HMAC-SHA256 webhook signing and verifyWebhookSignature replay guard', () => {
  it('signs v1 + sha256 headers and rejects tampered body, wrong secret, and expired timestamps', async () => {
    const secret = 'panoptes-webhook-signing-secret-001';
    const ts = Math.floor(NOW.getTime() / 1000);
    const payload = JSON.stringify({ event: 'finding', id: 'abc' });

    const headers = buildWebhookSignatureHeaders(secret, ts, payload);
    const sigV1 = signWebhookPayloadV1(secret, ts, payload);
    const sigLegacy = signWebhookPayload(secret, ts, payload);
    expect(headers['x-panoptes-timestamp']).toBe(String(ts));
    expect(headers['x-panoptes-signature']).toBe(sigV1);
    expect(headers['x-panoptes-signature']).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(headers['x-panoptes-signature-256']).toBe(sigLegacy);

    // Valid verification within tolerance window (string and Uint8Array payloads).
    expect(
      verifyWebhookSignature({
        payload,
        timestamp: ts,
        signature: sigV1,
        secret,
        toleranceSeconds: 300,
        now: new Date((ts + 120) * 1000),
      })
    ).toBe(true);
    expect(
      verifyWebhookSignature({
        payload: Buffer.from(payload, 'utf8'),
        timestamp: String(ts),
        signature: `v1=${'0'.repeat(64)}, ${sigV1}`,
        secret,
        toleranceSeconds: 300,
        now: ts + 300,
      })
    ).toBe(true);

    // Tampered body must fail.
    expect(
      verifyWebhookSignature({
        payload: payload + ' ',
        timestamp: ts,
        signature: sigV1,
        secret,
        toleranceSeconds: 300,
        now: ts,
      })
    ).toBe(false);

    // Wrong secret must fail.
    expect(
      verifyWebhookSignature({
        payload,
        timestamp: ts,
        signature: sigV1,
        secret: 'wrong-webhook-signing-secret-000001',
        toleranceSeconds: 300,
        now: ts,
      })
    ).toBe(false);

    // Expired timestamp (replay attack beyond toleranceSeconds) must fail.
    expect(
      verifyWebhookSignature({
        payload,
        timestamp: ts,
        signature: sigV1,
        secret,
        toleranceSeconds: 300,
        now: ts + 301,
      })
    ).toBe(false);

    // Far-future timestamp beyond toleranceSeconds must fail.
    expect(
      verifyWebhookSignature({
        payload,
        timestamp: ts + 600,
        signature: signWebhookPayloadV1(secret, ts + 600, payload),
        secret,
        toleranceSeconds: 300,
        now: ts,
      })
    ).toBe(false);

    // End-to-end generic webhook delivery sends X-Panoptes-Signature: v1=<hex>.
    let wireHeaders = new Headers();
    let wireBody = '';
    const res = await sendGenericWebhookNotification(
      secret,
      { url: 'https://receiver.example.com/hook' },
      BASE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (_url, init) => {
          wireHeaders = new Headers(init?.headers);
          wireBody = bodyText(init);
          return Promise.resolve(new Response('ok', { status: 200 }));
        },
      }
    );
    expect(res.status).toBe('sent');
    expect(wireHeaders.get('x-panoptes-signature')).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(
      verifyWebhookSignature({
        payload: wireBody,
        timestamp: wireHeaders.get('x-panoptes-timestamp') ?? '',
        signature: wireHeaders.get('x-panoptes-signature') ?? '',
        secret,
        toleranceSeconds: 300,
        now: NOW,
      })
    ).toBe(true);
  });
});

describe('Flapping suppression window and per-sink circuit breaker', () => {
  const teamsSink: SinkDeliveryRecord = {
    id: '44444444-4444-4444-8444-444444444444',
    kind: 'teams',
    name: 'SecOps Teams',
    enabled: true,
    minSeverity: 'high',
    topics: ['finding'],
    targetConfig: {},
  };

  const healthyOpsgenieSink: SinkDeliveryRecord = {
    id: '55555555-5555-4555-8555-555555555555',
    kind: 'opsgenie',
    name: 'Primary Opsgenie',
    enabled: true,
    minSeverity: 'high',
    topics: ['finding'],
    targetConfig: { region: 'us' },
  };

  it('suppresses duplicate flapping alerts within cooldown while allowing resolve and post-cooldown sends', async () => {
    const suppressor = new AlertFlapSuppressor({ cooldownMs: 60_000, maxEntries: 16 });
    let outboundCalls = 0;
    const fetcher: typeof fetch = () => {
      outboundCalls += 1;
      return Promise.resolve(new Response('1', { status: 200 }));
    };
    const webhookUrl = 'https://northwind.webhook.office.com/webhookb2/flap-test';

    // First delivery succeeds and starts cooldown.
    const first = await deliverToSink(teamsSink, webhookUrl, BASE_MESSAGE, NOW, {
      resolve: PUBLIC_RESOLVE,
      fetcher,
      flapSuppressor: suppressor,
    });
    expect(first).toMatchObject({ status: 'sent', attempts: 1 });
    expect(outboundCalls).toBe(1);

    // Duplicate trigger 30s later is suppressed with zero outbound HTTP calls.
    const duplicate = await deliverToSink(
      teamsSink,
      webhookUrl,
      BASE_MESSAGE,
      new Date(NOW.getTime() + 30_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher,
        flapSuppressor: suppressor,
      }
    );
    expect(duplicate).toMatchObject({
      status: 'skipped',
      errorClass: 'flap_suppressed',
      retryAfterMs: 30_000,
      attempts: 0,
    });
    expect(outboundCalls).toBe(1);

    // Resolve action for the same dedupKey must NOT be blocked by trigger cooldown.
    const resolved = await deliverToSink(
      teamsSink,
      webhookUrl,
      { ...BASE_MESSAGE, action: 'resolve' },
      new Date(NOW.getTime() + 35_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher,
        flapSuppressor: suppressor,
      }
    );
    expect(resolved).toMatchObject({ status: 'sent', attempts: 1 });
    expect(outboundCalls).toBe(2);

    // Trigger after cooldown expires (60s) is delivered again.
    const afterCooldown = await deliverToSink(
      teamsSink,
      webhookUrl,
      BASE_MESSAGE,
      new Date(NOW.getTime() + 60_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher,
        flapSuppressor: suppressor,
      }
    );
    expect(afterCooldown).toMatchObject({ status: 'sent', attempts: 1 });
    expect(outboundCalls).toBe(3);
  });

  it('transitions circuit breaker closed -> open -> half_open -> closed with exponential backoff and sink isolation', async () => {
    expect(computeExponentialBackoffMs(1, 500, 5_000)).toBe(500);
    expect(computeExponentialBackoffMs(2, 500, 5_000)).toBe(1_000);
    expect(computeExponentialBackoffMs(3, 500, 5_000)).toBe(2_000);
    expect(computeExponentialBackoffMs(5, 500, 5_000)).toBe(5_000);

    const breaker = new SinkCircuitBreaker({
      failureThreshold: 2,
      baseCooldownMs: 30_000,
      maxCooldownMs: 120_000,
      backoffMultiplier: 2,
    });
    const deadWebhookUrl = 'https://northwind.webhook.office.com/webhookb2/dead-endpoint';
    let deadSinkCalls = 0;
    let deadSinkHealthy = false;
    const deadFetcher: typeof fetch = () => {
      deadSinkCalls += 1;
      if (deadSinkHealthy) return Promise.resolve(new Response('1', { status: 200 }));
      return Promise.resolve(new Response('down', { status: 503 }));
    };

    const t0 = NOW.getTime();
    // 1st failure: stays closed.
    const f1 = await deliverToSink(teamsSink, deadWebhookUrl, BASE_MESSAGE, new Date(t0), {
      resolve: PUBLIC_RESOLVE,
      fetcher: deadFetcher,
      maxAttempts: 1,
      sleep: () => Promise.resolve(),
      circuitBreaker: breaker,
    });
    expect(f1.status).toBe('failed');
    expect(breaker.getState(teamsSink.id, t0).state).toBe('closed');

    // 2nd consecutive failure: trips circuit open for 30s.
    const f2 = await deliverToSink(teamsSink, deadWebhookUrl, BASE_MESSAGE, new Date(t0 + 1_000), {
      resolve: PUBLIC_RESOLVE,
      fetcher: deadFetcher,
      maxAttempts: 1,
      sleep: () => Promise.resolve(),
      circuitBreaker: breaker,
    });
    expect(f2.status).toBe('failed');
    expect(breaker.getState(teamsSink.id, t0 + 1_000)).toMatchObject({
      state: 'open',
      tripCount: 1,
      openUntilMs: t0 + 31_000,
    });
    expect(deadSinkCalls).toBe(2);

    // While open, dead sink fails fast with zero outbound calls.
    const skippedOpen = await deliverToSink(
      teamsSink,
      deadWebhookUrl,
      BASE_MESSAGE,
      new Date(t0 + 10_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: deadFetcher,
        circuitBreaker: breaker,
      }
    );
    expect(skippedOpen).toMatchObject({
      status: 'skipped',
      errorClass: 'circuit_open',
      retryAfterMs: 21_000,
      attempts: 0,
    });
    expect(deadSinkCalls).toBe(2);

    // Other healthy sinks remain completely unaffected while dead sink circuit is open!
    const healthyRes = await deliverToSink(
      healthyOpsgenieSink,
      'opsgenie-api-key-fixture-1234567890',
      BASE_MESSAGE,
      new Date(t0 + 10_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: () =>
          Promise.resolve(Response.json({ requestId: 'og-healthy-1' }, { status: 202 })),
        circuitBreaker: breaker,
      }
    );
    expect(healthyRes).toMatchObject({ status: 'sent', externalRef: 'og-healthy-1' });
    expect(breaker.getState(healthyOpsgenieSink.id, t0 + 10_000).state).toBe('closed');

    // After 30s cooldown, circuit enters half_open; failed probe doubles cooldown to 60s.
    expect(breaker.getState(teamsSink.id, t0 + 31_000).state).toBe('half_open');
    const failedProbe = await deliverToSink(
      teamsSink,
      deadWebhookUrl,
      BASE_MESSAGE,
      new Date(t0 + 31_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: deadFetcher,
        maxAttempts: 3, // half-open probe must attempt only once
        sleep: () => Promise.resolve(),
        circuitBreaker: breaker,
      }
    );
    expect(failedProbe).toMatchObject({ status: 'failed', attempts: 1 });
    expect(deadSinkCalls).toBe(3);
    expect(breaker.getState(teamsSink.id, t0 + 31_000)).toMatchObject({
      state: 'open',
      tripCount: 2,
      openUntilMs: t0 + 91_000, // 31_000 + 60_000 doubled cooldown
    });

    // After 60s doubled cooldown, endpoint recovers -> half_open probe succeeds -> circuit closes!
    deadSinkHealthy = true;
    const recovered = await deliverToSink(
      teamsSink,
      deadWebhookUrl,
      BASE_MESSAGE,
      new Date(t0 + 91_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: deadFetcher,
        circuitBreaker: breaker,
      }
    );
    expect(recovered).toMatchObject({ status: 'sent', httpStatus: 200, attempts: 1 });
    expect(breaker.getState(teamsSink.id, t0 + 91_000)).toMatchObject({
      state: 'closed',
      consecutiveFailures: 0,
      tripCount: 0,
      openUntilMs: null,
    });

    // deliverToSink also dispatches `siem` sinks cleanly end-to-end.
    const siemSink: SinkDeliveryRecord = {
      id: '66666666-6666-4666-8666-666666666666',
      kind: 'siem',
      name: 'Splunk HEC',
      enabled: true,
      minSeverity: 'medium',
      topics: ['finding'],
      targetConfig: {
        url: 'https://splunk.example.com/services/collector/event',
        format: 'splunk_hec',
      },
    };
    const siemRes = await deliverToSink(
      siemSink,
      'hec-token-fixture-0123456789abcdef',
      BASE_MESSAGE,
      new Date(t0 + 92_000),
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: () =>
          Promise.resolve(Response.json({ text: 'Success', code: 0 }, { status: 200 })),
        circuitBreaker: breaker,
      }
    );
    expect(siemRes).toMatchObject({
      status: 'sent',
      externalRef: 'siem:splunk_hec:200',
      attempts: 1,
    });
  });
});
