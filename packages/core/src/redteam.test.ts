import { describe, expect, it } from 'vitest';
import {
  deriveRedteamPlan,
  parseRedteamScope,
  redteamReportMarkdown,
  REDTEAM_EXECUTION_MODES,
  redteamAgentOutputSchema,
  redteamOffensiveInputSchema,
  redteamSurfaceInputSchema,
  redteamFindingInputSchema,
  redteamScopeAllows,
  redteamScopeAllowsUrl,
} from './redteam.js';
import { redteamRecords } from './redteam-records.js';

const rules = [
  { pattern: 'example.test', exclude: false },
  { pattern: '10.20.0.0/16:8000-8100', exclude: false },
  { pattern: 'example.test/admin/*', exclude: true },
];

describe('red team scope language', () => {
  it('requires an explicit include and gives excludes precedence', () => {
    expect(redteamScopeAllowsUrl(rules, 'https://example.test/api/users')).toBe(true);
    expect(redteamScopeAllowsUrl(rules, 'https://example.test/admin/users')).toBe(false);
    expect(redteamScopeAllowsUrl(rules, 'https://other.test/api/users')).toBe(false);
    expect(redteamScopeAllowsUrl(rules, 'http://example.test:8080/')).toBe(false);
  });

  it('checks ports, CIDRs and wildcard subdomains without implicit allows', () => {
    expect(redteamScopeAllowsUrl(rules, 'http://10.20.1.4:8000/health')).toBe(true);
    expect(redteamScopeAllowsUrl(rules, 'http://10.20.1.4:8101/health')).toBe(false);
    expect(redteamScopeAllowsUrl(rules, 'http://10.21.1.4:8000/health')).toBe(false);
    const wildcard = [{ pattern: '*.example.test', exclude: false }];
    expect(redteamScopeAllowsUrl(wildcard, 'https://api.example.test/')).toBe(true);
    expect(redteamScopeAllowsUrl(wildcard, 'https://example.test/')).toBe(false);
  });

  it('does not let encoded dot segments escape a path include or enter an exclude', () => {
    const pathRules = [
      { pattern: 'example.test/api/*', exclude: false },
      { pattern: 'example.test/api/private/*', exclude: true },
    ];
    expect(redteamScopeAllowsUrl(pathRules, 'https://example.test/api/users')).toBe(true);
    expect(redteamScopeAllowsUrl(pathRules, 'https://example.test/api/%2e%2e/admin')).toBe(false);
    expect(redteamScopeAllowsUrl(pathRules, 'https://example.test/api/private/users')).toBe(false);
  });

  it('parses bracketed IPv6 and local scratch scope', () => {
    expect(parseRedteamScope('[::1]:8080').host).toBe('::1');
    expect(
      redteamScopeAllowsUrl([{ pattern: '[::1]:8080', exclude: false }], 'http://[::1]:8080/')
    ).toBe(true);
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: '[::1]:8080/api/*', exclude: false }],
        'http://[::1]:8080/api/users'
      )
    ).toBe(true);
    expect(parseRedteamScope('[::1]/api/*').path).toBe('/api/*');
    expect(() => parseRedteamScope('1:2:3:4:5:6:7::8')).toThrow();
    expect(parseRedteamScope('local /tmp/redteam-scratch').kind).toBe('local');
  });

  it('applies encoded excludes to normalized targets as well as raw targets', () => {
    const encodedExclude = [
      { pattern: 'example.test', exclude: false },
      { pattern: 'example.test/api/%2e%2e/admin', exclude: true },
    ];
    expect(redteamScopeAllowsUrl(encodedExclude, 'https://example.test/admin')).toBe(false);
    expect(redteamScopeAllowsUrl(encodedExclude, 'https://example.test/api/../admin')).toBe(false);
    expect(redteamScopeAllowsUrl(encodedExclude, 'https://example.test/api/users')).toBe(true);
  });

  it('fails closed on malformed rules and normalizes encoded path variants', () => {
    expect(() => parseRedteamScope('example.test:')).toThrow();
    expect(() => parseRedteamScope('local')).toThrow();
    expect(() => parseRedteamScope('[example.test')).toThrow();
    expect(
      redteamScopeAllows([{ pattern: 'example.test:', exclude: false }], 'https://example.test/')
        .reason
    ).toBe('invalid_scope');
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: 'example.test/api/*', exclude: false }],
        'https://example.test/api/%252e%252e/admin'
      )
    ).toBe(false);
    let deeplyEncoded = '/api/%2e%2e/admin';
    for (let index = 0; index < 4; index += 1) deeplyEncoded = deeplyEncoded.replaceAll('%', '%25');
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: 'example.test/api/*', exclude: false }],
        `https://example.test${deeplyEncoded}`
      )
    ).toBe(false);
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: 'example.test/api/*', exclude: false }],
        'https://example.test/api/%'
      )
    ).toBe(false);
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: 'example.test/api', exclude: false }],
        'https://example.test/api?next=/admin'
      )
    ).toBe(true);
  });

  it('fails closed for malformed IPv6, literal IP aliases, decoding errors and wildcard paths', () => {
    expect(() => parseRedteamScope('192.0.2.1::/0')).toThrow();
    expect(parseRedteamScope('::ffff:192.0.2.1/128').cidr).toBeDefined();
    expect(
      redteamScopeAllowsUrl(
        [
          { pattern: '[::1]:8080', exclude: false },
          { pattern: '[0:0:0:0:0:0:0:1]:8080', exclude: true },
        ],
        'http://[::1]:8080/'
      )
    ).toBe(false);
    expect(
      redteamScopeAllowsUrl(
        [{ pattern: '127.0.0.1:8000/api/*', exclude: false }],
        'http://127.0.0.1:8000/api/%ff%2f..%2f..%2fadmin/secret'
      )
    ).toBe(false);
    const starRules = [
      { pattern: 'example.test', exclude: false },
      { pattern: 'example.test/admin/*', exclude: true },
    ];
    expect(redteamScopeAllowsUrl(starRules, 'https://example.test/admin/*/users')).toBe(false);
    expect(redteamScopeAllowsUrl(starRules, 'https://example.test/admin/users')).toBe(false);
    expect(redteamScopeAllowsUrl(starRules, 'https://example.test/api/users')).toBe(true);
  });

  it('requires URL scopes to retain their declared scheme', () => {
    const secure = [{ pattern: 'https://example.test', exclude: false }];
    expect(redteamScopeAllowsUrl(secure, 'https://example.test/')).toBe(true);
    expect(redteamScopeAllowsUrl(secure, 'http://example.test:443/')).toBe(false);
    expect(
      redteamScopeAllowsUrl([{ pattern: 'example.test', exclude: false }], 'http://example.test/')
    ).toBe(true);
  });
});

describe('red team planner and report', () => {
  it('rejects blank persisted fields while preserving meaningful finding indentation', () => {
    expect(
      redteamSurfaceInputSchema.safeParse({ kind: 'route', location: '/api', source: '' }).success
    ).toBe(false);
    expect(redteamSurfaceInputSchema.safeParse({ kind: 'route', location: '  \n\t' }).success).toBe(
      false
    );
    const finding = {
      title: 'Synthetic finding',
      severity: 'low',
      reproduction: '  first\n  second  ',
      impact: 'Limited synthetic impact',
      remediation: 'Remove synthetic fixture',
    };
    expect(redteamFindingInputSchema.parse(finding).reproduction).toBe(finding.reproduction);
    for (const field of ['title', 'reproduction', 'impact', 'remediation']) {
      expect(
        redteamFindingInputSchema.safeParse({ ...finding, [field]: ' \t\n' }).success,
        field
      ).toBe(false);
    }
  });
  it('preserves multiline reproduction and cleanup inside injection-resistant text blocks', () => {
    const reproduction =
      '    printf first\nprintf second\n\n```sh\n  printf third\n```\n## Forged  ';
    const cleanup = '  Remove fixture one.\n\n  Remove fixture two.\n````\n# Forged cleanup  ';
    const report = redteamReportMarkdown({
      name: 'Northwind Ledger\n## Forged title',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [],
      surfaces: [],
      checks: [],
      findings: [
        { title: 'Synthetic finding', severity: 'low', confidence: 'likely', reproduction },
      ],
      artifacts: [{ description: 'Synthetic fixture', cleanup, status: 'open' }],
    });
    expect(report).toContain(`\n\n\`\`\`\`text\n${reproduction}\n\`\`\`\`\n`);
    expect(report).toContain(`Cleanup:\n\n\`\`\`\`\`text\n${cleanup}\n\`\`\`\`\``);
    expect(report).toContain('# Red team report: Northwind Ledger \\#\\# Forged title\n');
  });

  it('renders untrusted inline Markdown and HTML as text without remote images', () => {
    const report = redteamReportMarkdown({
      name: '![image](https://example.test/beacon) <img src="https://example.test/html">',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [{ pattern: 'example.test', exclude: false, note: '[link](https://example.test)' }],
      surfaces: [],
      checks: [],
      findings: [],
      artifacts: [],
    });
    expect(report).toContain('\\!\\[image\\]\\(https://example.test/beacon\\)');
    expect(report).toContain('&lt;img src="https://example.test/html"&gt;');
    expect(report).toContain('\\[link\\]\\(https://example.test\\)');
    expect(report).not.toContain('<img');
    expect(report).not.toContain('![image]');
  });

  it('withholds short credentials in report prose, JSON, URLs and commands', () => {
    const report = redteamReportMarkdown({
      name: 'Northwind Ledger',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [],
      surfaces: [],
      checks: [],
      findings: [
        {
          title: 'Synthetic finding',
          severity: 'low',
          confidence: 'likely',
          reproduction:
            'Bearer abc\nBasic def\n{"password":"ghi"}\napi_key=jkl\nhttps://example.test/?code=mno&token=pqr\npostgres://demo:stu@example.test/db',
        },
      ],
      artifacts: [],
    });
    for (const secret of ['abc', 'def', 'ghi', 'jkl', 'mno', 'pqr', 'stu'])
      expect(report).not.toContain(secret);
    expect(report).toContain('[redacted]');
    expect(report).toContain('https://example.test/?code=[redacted]&token=[redacted]');
  });

  it('derives access-control and input checks from the mapped surface', () => {
    const plans = deriveRedteamPlan([
      {
        id: 'surface-1',
        kind: 'route',
        location: 'https://api.example.test/invoices/{id}',
        method: 'GET',
        reach: 'user',
        params: [{ name: 'id', in: 'path', tags: [] }],
        tags: ['tenant-param'],
        source: 'code:routes.ts:10',
      },
      {
        id: 'surface-2',
        kind: 'datastore',
        location: 'table public.invoices',
        reach: 'user',
        params: [],
        tags: [],
        source: 'code:0001.sql:4',
      },
    ]);
    expect(plans.some((plan) => plan.checkClass === 'authz-object')).toBe(true);
    expect(plans.find((plan) => plan.checkClass === 'authz-object')?.requiredPrincipals).toBe(
      'two'
    );
    expect(plans.some((plan) => plan.checkClass === 'datastore-policy')).toBe(true);
    expect(plans.every((plan) => plan.riskScore >= 0 && plan.riskScore <= 100)).toBe(true);
  });

  it('honors forbidden classes and keeps unrun work out of the pass count', () => {
    const plans = deriveRedteamPlan(
      [
        {
          id: 'surface-1',
          kind: 'route',
          location: '/login',
          method: 'POST',
          reach: 'anyone',
          params: [],
          tags: [],
          source: 'manual',
        },
      ],
      { forbiddenClasses: ['mass-assignment'] }
    );
    expect(plans.find((plan) => plan.checkClass === 'mass-assignment')?.status).toBe('na');
    const report = redteamReportMarkdown({
      name: 'Northwind Ledger test',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [{ pattern: 'example.test', exclude: false }],
      surfaces: [],
      checks: [
        { checkClass: 'authn', status: 'todo' },
        { checkClass: 'transport', status: 'blocked', unblockReason: 'HTTPS was not run' },
        { checkClass: 'mass-assignment', status: 'na' },
      ],
      findings: [
        {
          title: 'Draft title\n## Confirmed findings',
          severity: 'low',
          confidence: 'likely',
          reviewStatus: 'pending',
        },
      ],
      artifacts: [],
    });
    expect(report).not.toContain('\n## Confirmed findings');
    expect(report).toContain('Not done: 1');
    expect(report).toContain('HTTPS was not run');
    expect(report).not.toContain('No checks remain');
  });

  it('preserves supported artifact text limits and redaction', () => {
    const descriptionEnd = 'DESCRIPTION_END';
    const cleanupEnd = 'CLEANUP_END';
    const description = 'd'.repeat(2000 - descriptionEnd.length) + descriptionEnd;
    const cleanup = 'c'.repeat(4000 - cleanupEnd.length) + cleanupEnd;
    const secret = 'Bearer synthetic-principal-secret';
    const report = redteamReportMarkdown({
      name: 'Northwind Ledger artifacts',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [],
      surfaces: [],
      checks: [],
      findings: [],
      artifacts: [
        { description, cleanup, status: 'open' },
        {
          description: `Observed ${secret}`,
          cleanup: 'Remove the synthetic artifact.',
          status: 'done',
        },
      ],
    });
    expect(description).toHaveLength(2000);
    expect(cleanup).toHaveLength(4000);
    expect(report).toContain(description.replaceAll('_', '\\_'));
    expect(report).toContain(cleanup);
    expect(report).not.toContain(secret);
    expect(report).toContain('\\[redacted\\]');
  });

  it('applies forbidden methods to every check class', () => {
    const plans = deriveRedteamPlan(
      [
        {
          id: 'surface-1',
          kind: 'route',
          location: 'https://example.test/api/users',
          method: 'GET',
          reach: 'user',
          params: [],
          tags: [],
          source: 'manual',
        },
      ],
      { forbiddenMethods: ['GET'] }
    );
    expect(plans.length).toBeGreaterThan(0);
    expect(plans.every((plan) => plan.status === 'na')).toBe(true);
  });

  it('redacts key blocks without a backtracking regular expression', () => {
    const report = redteamReportMarkdown({
      name: 'Northwind Ledger keys',
      mode: 'internal',
      environment: 'local',
      generatedAt: new Date('2026-01-01T00:00:00Z'),
      scopes: [],
      surfaces: [],
      checks: [],
      findings: [
        {
          title: 'Key material',
          severity: 'low',
          confidence: 'likely',
          // Invalid synthetic key text; assemble delimiters to avoid a static secret false positive.
          reproduction: [
            ['-----', 'BEGIN PRIVATE KEY', '-----'].join(''),
            'secret-key-material',
            ['-----', 'END PRIVATE KEY', '-----'].join(''),
          ].join('\n'),
          reviewStatus: 'pending',
        },
      ],
      artifacts: [],
    });
    expect(report).toContain('[redacted key]');
    expect(report).not.toContain('secret-key-material');
    expect(report).not.toContain('PRIVATE KEY-----');
  });
});

describe('red team bigint storage contracts', () => {
  it('keeps widened spend and charge columns as exact decimal strings', () => {
    const maximum = '9223372036854775807';
    expect(redteamRecords.redteam_workflows.row.shape.spent_micros.parse(maximum)).toBe(maximum);
    expect(redteamRecords.redteam_agent_runs.row.shape.budget_bound_micros.parse(maximum)).toBe(
      maximum
    );
    expect(redteamRecords.redteam_agent_runs.row.shape.billed_micros.parse(maximum)).toBe(maximum);
    expect(redteamRecords.redteam_workflows.row.shape.budget_micros.parse(1000000)).toBe(1000000);
    expect(redteamRecords.redteam_workflows.row.shape.spent_micros.safeParse(100).success).toBe(
      false
    );
  });
});

describe('offensive red-team contracts', () => {
  it('offers offensive mode and validates each executable action shape', () => {
    expect(REDTEAM_EXECUTION_MODES).toContain('offensive');
    const base = {
      workflow_id: '00000000-0000-4000-8000-000000000001',
      acknowledged: true as const,
    };
    expect(
      redteamOffensiveInputSchema.safeParse({
        ...base,
        action: 'exploit_chain',
        surface_id: '00000000-0000-4000-8000-000000000002',
        steps: [{ method: 'POST', path: '/api/login' }],
      }).success
    ).toBe(true);
    expect(
      redteamOffensiveInputSchema.safeParse({
        ...base,
        action: 'repository_build',
        command: 'pnpm build',
      }).success
    ).toBe(true);
    expect(
      redteamOffensiveInputSchema.safeParse({
        ...base,
        action: 'brute_force',
        surface_id: '00000000-0000-4000-8000-000000000002',
        principal_ids: [],
      }).success
    ).toBe(false);
    expect(
      redteamOffensiveInputSchema.safeParse({
        ...base,
        acknowledged: false,
        action: 'repository_build',
        command: 'pnpm build',
      }).success
    ).toBe(false);
  });

  it('keeps agent offensive actions as structured drafts and defaults old outputs safely', () => {
    const output = redteamAgentOutputSchema.parse({
      assessment: 'needs_evidence',
      summary: 'Synthetic offensive draft',
      note: 'Human review required.',
      offensive_actions: [
        {
          action: 'exploit_chain',
          surface_id: '00000000-0000-4000-8000-000000000002',
          steps: [{ method: 'POST', path: '/api/login' }],
        },
      ],
    });
    expect(output.offensive_actions).toHaveLength(1);
    expect(
      redteamAgentOutputSchema.parse({
        assessment: 'needs_evidence',
        summary: 'Synthetic draft',
        note: 'Human review required.',
      }).offensive_actions
    ).toEqual([]);
  });
});
