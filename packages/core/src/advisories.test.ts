import { describe, expect, it } from 'vitest';
import {
  type AdvisorySettings,
  DEFAULT_ADVISORY_SETTINGS,
  type PublicAdvisoryDraftInput,
  buildPublicAdvisoryMarkdown,
  isSafePublicReference,
  validatePublicAdvisoryDraft,
} from './index.js';

const CVE = 'CVE-2026-90001';
const draft: PublicAdvisoryDraftInput = {
  publishedDate: '2026-12-23',
  slug: 'kernel-cve-2026-90001',
  status: 'under_review',
  cves: [CVE],
  title: `${CVE}: Linux kernel TLS memory corruption`,
  affects: 'Linux kernel 6.6-6.12',
  customerAction: 'None',
  description: `${CVE} is under review across managed hosting nodes.`,
  whatIsIt: 'A kernel memory issue affecting TLS sockets.',
  areSystemsAffected: 'Under review for applicability and impact.',
  whatWeDid: 'Engineering is validating host image builds and container syscall filters.',
  whatToDo: 'No action is needed.',
  references: [],
};
const check = (
  change: Partial<PublicAdvisoryDraftInput> = {},
  settings: Partial<AdvisorySettings> = {}
) => {
  const input = { ...draft, ...change };
  const all = { ...DEFAULT_ADVISORY_SETTINGS, ...settings };
  return validatePublicAdvisoryDraft({
    slug: input.slug,
    title: input.title,
    cves: input.cves,
    ...(input.advisories === undefined ? {} : { advisories: input.advisories }),
    markdown: buildPublicAdvisoryMarkdown(input, all.headings),
    references: input.references,
    settings: all,
  });
};
const says = (text: string, settings: Partial<AdvisorySettings> = {}) =>
  check({ whatIsIt: `See ${text} for details.` }, settings);
const LINE = 14;

describe('public advisory drafts', () => {
  it('builds public tracker markdown safely and blocks internal ticket IDs, IPs, emails, and internal hostnames', () => {
    const affects = 'Linux kernel 6.6-6.12\ninjected: true';
    // YAML frontmatter must keep newlines collapsed inside quoted scalars (no injected YAML keys).
    expect(buildPublicAdvisoryMarkdown({ ...draft, affects })).not.toContain('\ninjected: true');
    expect(check({ affects })).toEqual({ passed: true, warnings: [] });

    const leaky = validatePublicAdvisoryDraft({
      slug: draft.slug,
      title: 'Kernel advisory',
      cves: [CVE],
      markdown: 'Tracked in SEC-12345 on node.prod.internal (10.0.1.5), contact ops@example.com.',
      references: ['javascript:alert(1)'],
    });
    expect(leaky.passed).toBe(false);
    expect(leaky.warnings).toEqual([
      `Title must include the identifier ${CVE}.`,
      'Required heading 1 of 4 is missing.',
      'Required heading 2 of 4 is missing.',
      'Required heading 3 of 4 is missing.',
      'Required heading 4 of 4 is missing.',
      'A reference is not a public https:// URL or a Markdown link to one.',
      'Internal ticket identifier on line 1.',
      'Internal host name on line 1.',
      'Private, loopback, link-local or IPv6 address on line 1.',
      'Email address on line 1.',
    ]);
  });

  const leaks: Readonly<Record<string, readonly string[]>> = {
    'Private, loopback, link-local or IPv6 address': [
      'fd12:3456:789a::1',
      'fe80::1ff:fe23:4567:890a',
      'fd00:ec2::254',
      '[fd12:3456::1]:8443',
      '2600:1f18:abcd:1:2:3:4:5',
      '::1',
      '::ffff:10.0.1.5',
      '169.254.169.254',
      '100.64.3.7',
      '100.127.255.1',
      '127.0.0.1:8200',
      '10.0.1.5',
      '10.0.0.0/8',
      '10.0.1.x',
      '172.16.0.1',
      '172.31.9.9',
      '192.168.4.20',
      'ip=10.0.1.5',
      '10[.]0[.]1[.]5',
      '10(dot)0(dot)1(dot)5',
      '10\\.0\\.1\\.5',
      '10&#46;0&#46;1&#46;5',
      '**10**.0.1.5',
      '_10.0.1.5_',
      '__10.0.1.5__',
      '__10__.0.1.5',
      '`_10.0.1.5_`',
      'host_10.0.1.5',
      'host10.0.1.5',
      '10.0.1.5_a',
      '\\t10.0.1.5',
      '10.0\u0001.1.5',
      '_fd12:3456::1_',
      '__fe80::1__',
      'fdab:cafe::beef',
      'fdab::cafe',
      'dead:beef::',
    ],
    'Internal host name': [
      'node.prod.internal',
      'NODE.PROD.INTERNAL',
      'db_1.internal',
      'db1[.]prod[.]internal',
      'db01.prod.corp.example.internal.',
      'vault.corp',
      'vault.intranet',
      'db01.prod.corp.example.com',
      'wiki.intranet.example.com',
      'api.default.svc',
      'api.default.svc.cluster.local',
      'app-01.us-central1-a.c.acme-prod',
      'redis.service.consul',
      'router.home.arpa',
      'host.lan',
      'printer.local',
      'ip-10-0-1-5',
      '_db01.prod.internal_',
      '__db01.prod.internal__',
      '__db01__.prod.internal',
      '_vault.corp_',
      '_ip-10-0-1-5_',
    ],
    'Internal ticket identifier': [
      'SEC-100',
      'sec-100',
      'SEC 100',
      'SEC#100',
      'SEC_100',
      'SEC\\-100',
      'SEC\u2011100',
      'ENG-1042',
      'OPS-77',
      'PLAT-12',
      'CASE-9',
      'P1-SEC-100',
      '_ENG-1042_',
      '__ENG__-1042',
      '__SEC__-100',
      'Hosts\\tSEC-100',
      'Hosts\\nENG-1042',
      'Hosts\u200bSEC-100',
      'Hosts\u0085SEC-100',
      'SE\u200bC-100',
      ...['\u034f', '\u17b4', '\u2065', '\u2800', '\u3164', '\ufe0f', '\u{e0080}'].map(
        (hidden) => `SE${hidden}C-100`
      ),
      'https://tracker.example.com/browse/ENG-1042',
      'https://tracker.example.com/browse/%45NG-1042',
    ],
    'Email address': [
      'ops@example.com',
      'jane.smith (at) example.com',
      'jane.smith[@]example[.]com',
      'svc-app@acme-prod.iam.gserviceaccount.com',
      '_ops@example.com_',
      '__ops@example.com__',
    ],
    'Cloud resource path': [
      '//compute.googleapis.com/projects/acme-prod/zones/z/instances/app-01',
      'Seen on //storage.googleapis.com/projects/_/buckets/acme-logs today',
      'projects/acme-prod/locations/us-central1',
      '_projects/acme-prod/zones/us-central1-a/instances/app_',
      '_arn:aws:iam::123456789012:role/admin_',
      'arn:aws:iam::123456789012:role/admin',
      '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/app',
    ],
    'Link to a host that is not public': [
      'https://localhost:8080/admin',
      'https://wiki/page',
      '[the wiki](http://wiki/page)',
      '_https://wiki/page_',
      'https://[fd12::1]/x',
      'https://167772421/',
      'https://acme.atlassian.net/browse/x',
      'https://acme.slack.com/archives/C0123/p1',
      'gs://acme-prod-logs/x',
      'hxxps://vault[.]corp/x',
    ],
    'Possible secret or credential': [
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['ghp', 'a1b2c3d4e5f6g7h8i9j0'].join('_'),
      ['-----BEGIN', 'PRIVATE KEY-----'].join(' '),
      ['Bearer', 'abcdef0123456789abcdef'].join(' '),
      'password: hunter2hunter2',
      'api_key="0123456789abcdef"',
      'db_password: hunter2hunter2',
      `_${['AKIA', 'IOSFODNN7EXAMPLE'].join('')}_`,
      `__${['ghp', 'a1b2c3d4e5f6g7h8i9j0'].join('_')}__`,
    ],
    'HTML tag or script link': [
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
      '&lt;script&gt;',
      '<!-- note -->',
      '[docs](javascript:alert(1))',
      '[docs]( data:text/html;base64,PHNjcmlwdD4=)',
    ],
  };
  for (const [warning, examples] of Object.entries(leaks)) {
    it(`warns about: ${warning.toLowerCase()}`, () => {
      for (const example of examples) {
        const { passed, warnings } = says(example);
        expect(passed, example).toBe(false);
        expect(warnings, example).toContain(`${warning} on line ${LINE}.`);
        // A warning is stored and shown as trusted text, so it must not repeat the draft.
        expect(warnings.join(' '), example).not.toContain(example);
      }
    });
  }

  it('passes ordinary advisory text', () => {
    for (const text of [
      'Windows build 10.0.19045.3803',
      'PAN-OS v10.1.2.3',
      'version 6.12.40',
      'config.local.php',
      'settings.local.json',
      '~/.local/bin',
      'the .local domain',
      'host.docker.internal',
      'metadata.google.internal',
      'localhost',
      'git clone git@github.com:acme/tool.git',
      'lodash@4.17.21',
      'pkg@1.2.3-beta.rc',
      '@acme/tool',
      'CVE-2026-90002 and GHSA-35jh-r3h4-6jhm',
      'CWE-787, RFC-1918, UTF-8, SHA-256 and AES-128-GCM',
      'USN-1234-1, DSA-5000-1, RHSA-2026:1234 and MS17-010',
      'RUSTSEC-2026-0001',
      'cos-125-19216-104-126 or COS-125',
      'at risk 500 hosts',
      '2026-12-23 12:30:45',
      'std::vector and Foo::Bar',
      'aa:bb:cc:dd:ee:ff',
      '2001:db8::1',
      'basic authentication and bearer tokens',
      'the token: a short string',
      'affected data: none',
      'versions <6.12 and >6.6',
      'https://nvd.nist.gov/vuln/detail/CVE-2026-90002',
      '[the notes](https://docs.example.com/projects/kernel/notes)',
      '100% of 50%25 of hosts',
      '_every_ host and __no__ customer',
      'the net_rx_action function in tls_sw.c',
      '__init__.py and pkg._internal',
      'C:\\temp\\notes.txt',
    ]) {
      expect(says(text), text).toEqual({ passed: true, warnings: [] });
    }
  });

  it('catches internal text after any separator in every front matter field', () => {
    const separators = ['\t', '\f', '\v', '\b', '\u0001', '\u001f', '\u0085', '\r\n', '\t\t'];
    const internal = [
      '10.0.1.5',
      '192.168.4.20',
      'SEC-100',
      'ENG-1042',
      'vault.corp',
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
    ];
    for (const field of ['title', 'affects', 'customerAction', 'description'] as const) {
      for (const separator of separators) {
        const at = `${field} after ${JSON.stringify(separator)}`;
        for (const text of internal) {
          const change = { [field]: `${CVE} on hosts${separator}${text}${separator}and more` };
          expect(check(change).passed, `${at}: ${text}`).toBe(false);
        }
        const markdown = buildPublicAdvisoryMarkdown({ ...draft, [field]: `a${separator}b` });
        expect(markdown, at).toContain(': "a b"');
      }
    }
    // A lone surrogate is written as an escape too.
    expect(check({ affects: '\ud80010.0.1.5' }).passed).toBe(false);
  });

  it('lets an administrator allow exact text, except a secret', () => {
    const contact = {
      allowed_text: ['security@example.com', 'PAN-OS 10.1.2.3', 'TICKET-5', 'SEC-3'],
    };
    for (const text of ['security@example.com', 'PAN-OS 10.1.2.3', 'ticket-5']) {
      expect(says(text).passed, text).toBe(false);
      expect(says(text, contact).passed, text).toBe(true);
    }
    expect(says('_security@example.com_', contact).passed).toBe(true);
    expect(says('_probe.corp').passed).toBe(false);
    expect(says('_probe.corp', { allowed_text: ['_probe.corp'] }).passed).toBe(true);
    // Only where it stands alone: a longer value that contains it is still caught.
    for (const text of [
      'ops_security@example.com',
      'ops-security@example.com',
      'ops+security@example.com',
      'security@example.com.internal',
      'TICKET-55',
      'APP-SEC-3',
    ]) {
      expect(says(text, contact).passed, text).toBe(false);
    }
    expect(says('SEC-100', { allowed_text: ['SEC'] }).passed).toBe(false);
    const host = { allowed_text: ['status.example.internal'] };
    expect(says('https://status.example.internal/x').passed).toBe(false);
    expect(says('https://status.example.internal/x', host).passed).toBe(true);
    const secret = ['ghp', 'a1b2c3d4e5f6g7h8i9j0'].join('_');
    expect(says(secret, { allowed_text: [secret] }).passed).toBe(false);
  });

  it('checks the ticket prefixes and host patterns an administrator added', () => {
    const settings = {
      ticket_prefixes: ['LEDGER'],
      host_patterns: ['db-*', '*.northwind.example'],
    };
    for (const text of [
      'ledger_12',
      'Ledger-12',
      'LEDGER 120',
      'db-primary-01',
      '_db-primary-01_',
      'app.northwind.example',
    ]) {
      expect(says(text).passed, text).toBe(true);
      expect(says(text, settings).passed, text).toBe(false);
    }
    expect(says('https://app.northwind.example/x', settings).passed).toBe(false);
    expect(check({ slug: 'ledger-12-outage' }).passed).toBe(true);
    expect(check({ slug: 'ledger-12-outage' }, settings).warnings).toEqual([
      'The slug holds an internal ticket identifier.',
    ]);
  });

  it('checks the slug and needs an identifier in the title', () => {
    expect(check({ slug: 'sec-100-acme-outage' }).warnings).toEqual([
      'The slug holds an internal ticket identifier.',
    ]);
    expect(check({ cves: [], title: 'A note' }).warnings).toEqual([
      'Name at least one CVE or GHSA identifier.',
    ]);
    expect(check({ cves: ['CVE-2026-9000'] }).warnings).toEqual([
      'Title must include the identifier CVE-2026-9000.',
    ]);
    const ghsa = 'GHSA-35jh-r3h4-6jhm';
    const byGhsa = { cves: [], advisories: [ghsa] };
    expect(check({ ...byGhsa, title: 'A note' }).passed).toBe(false);
    expect(check({ ...byGhsa, title: `${ghsa}: update` })).toEqual({ passed: true, warnings: [] });
    expect(buildPublicAdvisoryMarkdown({ ...draft, ...byGhsa })).toContain(
      `(https://github.com/advisories/${ghsa})`
    );
  });

  it('asks for every identifier in the title only while they fit there', () => {
    const cves = Array.from({ length: 25 }, (_, index) => `CVE-2026-${91000 + index}`);
    const five = cves.slice(0, 5);
    expect(check({ cves: five, title: five.join(', ') })).toEqual({ passed: true, warnings: [] });
    expect(check({ cves: five, title: five.slice(1).join(', ') }).warnings).toEqual([
      `Title must include the identifier ${cves[0]}.`,
    ]);
    expect(check({ cves, title: `${cves[3]} and 24 more` })).toEqual({
      passed: true,
      warnings: [],
    });
    expect(check({ cves, title: 'Kernel updates' }).warnings).toEqual([
      'Title must include at least one of the identifiers.',
    ]);
  });

  it('builds and checks the configured headings', () => {
    const headings = {
      ...DEFAULT_ADVISORY_SETTINGS.headings,
      are_systems_affected: 'Is Northwind Ledger affected?',
      what_we_did: 'What Northwind Ledger has done',
    };
    const markdown = buildPublicAdvisoryMarkdown(draft, headings);
    expect(markdown.match(/^## .*/gm)).toEqual([
      '## What is the vulnerability?',
      '## Is Northwind Ledger affected?',
      '## What Northwind Ledger has done',
      '## What you need to do',
      '## References',
    ]);
    expect(check({}, { headings }).passed).toBe(true);
    const { slug, title, cves } = draft;
    expect(validatePublicAdvisoryDraft({ slug, title, cves, markdown }).warnings).toEqual([
      'Required heading 2 of 4 is missing.',
      'Required heading 3 of 4 is missing.',
    ]);
  });

  it('accepts only public https references', () => {
    for (const reference of [
      'https://example.com/advisory',
      '[Vendor notes](https://docs.example.com/notes)',
      ' https://nvd.nist.gov/vuln/detail/CVE-2026-90001 ',
    ]) {
      expect(isSafePublicReference(reference), reference).toBe(true);
    }
    for (const reference of [
      '',
      'http://example.com/',
      'https://user:pass@example.com/',
      'https://example.com/\nhttps://example.com/',
      'https://[fd12::1]/x',
      'https://[::1]/',
      'https://127.0.0.1/',
      'https://8.8.8.8/',
      'https://169.254.169.254/latest',
      'https://167772421/',
      'https://0x0a000105/',
      'https://localhost/',
      'https://wiki/page',
      'https://vault.corp/x',
      'https://host.internal./',
      'https://acme.atlassian.net/browse/ENG-1',
      'javascript:alert(1)',
    ]) {
      expect(isSafePublicReference(reference), reference).toBe(false);
    }
  });

  it('checks the longest hostile fields quickly', () => {
    const fields = [
      'a.',
      'a',
      'a-',
      'a@',
      'a@b.',
      '10.',
      'fe80:',
      'SEC ',
      '&#46;',
      '[',
      '<a ',
      '%41',
      'token:',
      '_',
      '_a ',
      '_a',
      '_a_ ',
      '_ ',
      '\\t',
    ];
    for (const piece of fields) {
      const text = piece.repeat(Math.floor(8000 / piece.length));
      const started = performance.now();
      check({ whatIsIt: text, areSystemsAffected: text, whatWeDid: text, whatToDo: text });
      expect(performance.now() - started, piece).toBeLessThan(500);
    }
  });
});
