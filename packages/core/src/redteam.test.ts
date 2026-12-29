import { describe, expect, it } from 'vitest';
import {
  deriveRedteamPlan,
  parseRedteamScope,
  redteamReportMarkdown,
  redteamScopeAllows,
  redteamScopeAllowsUrl,
} from './redteam.js';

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
});

describe('red team planner and report', () => {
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
          reproduction:
            '-----BEGIN PRIVATE KEY-----\nsecret-key-material\n-----END PRIVATE KEY-----',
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
