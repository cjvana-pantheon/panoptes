import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  type ClassificationRule,
  DEFAULT_INVENTORY_SETTINGS,
  type OsBuildSource,
  VULN_ID_PATTERN,
  classifyResource,
  compareToFixedBuilds,
  formatOsBuild,
  parseOsBuild,
  simulateMaintenanceWindows,
} from './index.js';

const COS = 'Container-Optimized OS from Google';

describe('parseOsBuild', () => {
  it('reads every spelling of one Container-Optimized OS build as the same build', () => {
    const build = { family: 'cos', milestone: 125, tuple: [19216, 104, 126] };
    for (const raw of [
      '125.19216.104.126',
      '125-19216-104-126',
      'cos-125-19216-104-126',
      'COS-125-19216-104-126',
      'cos-125-19216.104.126',
      'cos-stable-125-19216-104-126',
      'cos-arm64-125-19216-104-126',
      'cos-arm64-lts-125-19216-104-126',
      '  125.19216.104.126\n',
    ]) {
      expect(parseOsBuild(raw), raw).toEqual(build);
      expect(parseOsBuild(raw, null), raw).toEqual(build);
      expect(parseOsBuild(raw, ' '), raw).toEqual(build);
      expect(parseOsBuild(raw, COS), raw).toEqual(build);
      expect(parseOsBuild(raw, 'cos-125'), raw).toEqual(build);
    }
  });

  it('reads a bare BUILD_ID only when the OS name gives exactly one milestone', () => {
    const build = { family: 'cos', milestone: 125, tuple: [19216, 104, 126] };
    for (const osName of [
      'Container-Optimized OS 125',
      'Container-Optimized OS from Google 125',
      'cos-125',
      'cos-125-lts',
      'cos-arm64-125',
    ]) {
      expect(parseOsBuild('19216.104.126', osName), osName).toEqual(build);
      expect(parseOsBuild('19216-104-126', osName), osName).toEqual(build);
    }
    for (const osName of [undefined, null, '', COS, 'COS_CONTAINERD', 'cos 121 125', 'cos-125.1']) {
      expect(parseOsBuild('19216.104.126', osName), String(osName)).toBeNull();
    }
  });

  it('refuses a build whose OS name is another OS or another milestone', () => {
    for (const osName of ['Ubuntu 24.04.3 LTS', 'Debian GNU/Linux 12', 'macOS 15', 'cos-121']) {
      expect(parseOsBuild('125.19216.104.126', osName), osName).toBeNull();
      expect(parseOsBuild('cos-125-19216-104-126', osName), osName).toBeNull();
    }
    expect(parseOsBuild('19216.104.126', 'Ubuntu 125')).toBeNull();
  });

  it('does not read releases of other operating systems as builds', () => {
    for (const [raw, osName] of [
      ['24.04.3', 'Ubuntu 24.04.3 LTS'],
      ['12.9', 'Debian GNU/Linux 12'],
      ['9.4', 'Red Hat Enterprise Linux 9.4'],
      ['2023.6.20241121', 'Amazon Linux 2023'],
      ['10.0.17763.6532', 'Windows Server 2019'],
      ['ubuntu-2204-jammy-v20261201', null],
      ['24.04.3', null],
      ['12.9', null],
      ['10.0.17763.6532', null],
      ['10.0.20348.2849', null],
      ['6.12.40', null],
      ['131.0.6778.85', null],
      ['24-2026-12-23', null],
    ] as const) {
      expect(parseOsBuild(raw, osName), raw).toBeNull();
    }
  });

  it('refuses junk, truncated and padded builds', () => {
    for (const raw of [
      '',
      ' ',
      'unknown',
      'cos',
      'cos-125',
      'cos-125-lts',
      '125',
      '125.19216',
      '125.19216.104',
      '125.19216.104.126.1',
      '125..19216.104.126',
      '125.19216.104.',
      '.125.19216.104.126',
      '-125.19216.104.126',
      '125.19216.104.-126',
      '125.19216.104.126-c-pre',
      '125.19216.104.126 extra',
      '125.19216.104.126\n126.1.1.1',
      'v125.19216.104.126',
      'notcos-125-19216-104-126',
      '125.19216.104.1e3',
      '125.19216.104.999999',
      '9'.repeat(400),
      `125.${'9'.repeat(400)}.1.1`,
      '\u0661\u0662\u0665.19216.104.126',
    ]) {
      expect(parseOsBuild(raw), JSON.stringify(raw)).toBeNull();
      expect(parseOsBuild(raw, 'cos-125'), JSON.stringify(raw)).toBeNull();
    }
  });

  it('never throws, and returns only safe whole numbers', async () => {
    await fc.assert(
      fc.property(fc.string(), fc.option(fc.string()), (raw, osName) => {
        const build = parseOsBuild(raw, osName);
        if (build === null) return;
        expect([build.milestone, ...build.tuple].every(Number.isSafeInteger)).toBe(true);
      }),
      { numRuns: 1000 }
    );
  });
});

describe('compareToFixedBuilds', () => {
  const host = (
    build: string | null,
    source: OsBuildSource | null = 'agent',
    osName: string | null = COS
  ) => ({ build, osName, source });

  it('compares within the milestone, number by number', () => {
    const fixed = ['cos-125-19216-104-126'];
    for (const [build, verdict] of [
      ['125.19216.104.126', 'fixed'],
      ['125-19216-104-127', 'fixed'],
      ['125.19216.105.0', 'fixed'],
      ['125.19217.0.0', 'fixed'],
      ['125.19216.104.125', 'vulnerable'],
      ['125.19216.104.99', 'vulnerable'],
      ['125.19216.99.999', 'vulnerable'],
      ['125.19000.999.999', 'vulnerable'],
    ] as const) {
      expect(compareToFixedBuilds(host(build), fixed), build).toBe(verdict);
    }
  });

  it('uses the milestone from the OS name for a bare BUILD_ID', () => {
    const fixed = ['125.19216.104.126'];
    expect(compareToFixedBuilds(host('19216.104.126', 'agent', 'cos-125'), fixed)).toBe('fixed');
    expect(compareToFixedBuilds(host('19216.104.9', 'agent', 'cos-125'), fixed)).toBe('vulnerable');
    expect(compareToFixedBuilds(host('19216.104.126', 'agent', 'cos-121'), fixed)).toBe('unknown');
    expect(compareToFixedBuilds(host('19216.104.126'), fixed)).toBe('unknown');
  });

  it('says unknown for a newer or older milestone with no fix of its own', () => {
    const fixed = ['cos-121-18867-381-45'];
    expect(compareToFixedBuilds(host('125.19216.104.126'), fixed)).toBe('unknown');
    expect(compareToFixedBuilds(host('117.18613.75.26'), fixed)).toBe('unknown');
    const both = [...fixed, 'cos-125-19216-220-10'];
    expect(compareToFixedBuilds(host('125.19216.104.126'), both)).toBe('vulnerable');
    expect(compareToFixedBuilds(host('121.18867.381.45'), both)).toBe('fixed');
  });

  it('says unknown for another OS, no build, no fix, or a build it cannot read', () => {
    const fixed = ['cos-125-19216-104-126'];
    expect(compareToFixedBuilds(host('24.04.3', 'agent', 'Ubuntu 24.04.3 LTS'), fixed)).toBe(
      'unknown'
    );
    expect(compareToFixedBuilds(host('125.19216.104.126', 'agent', 'Ubuntu'), fixed)).toBe(
      'unknown'
    );
    expect(compareToFixedBuilds(host('24.04.3', 'agent', 'Ubuntu'), ['24.04.2'])).toBe('unknown');
    expect(compareToFixedBuilds(host('10.0.20348.1', 'agent', null), ['10.0.17763.9'])).toBe(
      'unknown'
    );
    expect(compareToFixedBuilds(host(null), fixed)).toBe('unknown');
    expect(compareToFixedBuilds(host('junk'), fixed)).toBe('unknown');
    expect(compareToFixedBuilds(host('125.19216.104.126'), [])).toBe('unknown');
    expect(compareToFixedBuilds(host('125.19216.104.126'), ['junk', '19216.104.126'])).toBe(
      'unknown'
    );
  });

  it('accepts only a build the running host reported as proof of a fix', () => {
    const fixed = ['cos-125-19216-104-126'];
    for (const source of ['image', 'label', null] as const) {
      expect(compareToFixedBuilds(host('125.19216.104.126', source), fixed)).toBe('unknown');
      expect(compareToFixedBuilds(host('125.19216.104.125', source), fixed)).toBe('vulnerable');
    }
  });

  it('takes the strictest fix when sources disagree, and no proof from a list it cannot read', () => {
    const two = ['125.19216.104.126', '125.19216.220.10'];
    for (const fixed of [two, [...two].reverse()]) {
      expect(compareToFixedBuilds(host('125.19216.104.126'), fixed)).toBe('vulnerable');
      expect(compareToFixedBuilds(host('125.19216.220.10'), fixed)).toBe('fixed');
    }
    const unread = ['125.19216.104.126', 'cos-125-19216-220-10-c-pre'];
    expect(compareToFixedBuilds(host('125.19216.104.126'), unread)).toBe('unknown');
    expect(compareToFixedBuilds(host('125.19216.104.125'), unread)).toBe('vulnerable');
  });

  it('calls a host fixed only on its own build, at or above every fix, for any input', async () => {
    const number = fc.integer({ min: 0, max: 12 });
    const build = fc.tuple(
      fc.constantFrom(121, 125),
      fc.constantFrom(18867, 19216),
      number,
      number
    );
    const text = fc.tuple(build, fc.constantFrom('.', '-')).map(([parts, by]) => parts.join(by));
    const fixes = fc.array(
      fc.oneof({ weight: 9, arbitrary: text }, { weight: 1, arbitrary: fc.string() }),
      { minLength: 1, maxLength: 3 }
    );
    const source = fc.constantFrom('agent' as const, 'image' as const, 'label' as const, null);
    await fc.assert(
      fc.property(text, source, fixes, (running, from, fixed) => {
        if (compareToFixedBuilds(host(running, from), fixed) !== 'fixed') return;
        const own = parseOsBuild(running)!;
        const parsed = fixed.map((entry) => parseOsBuild(entry)!);
        expect(from).toBe('agent');
        expect(parsed).not.toContain(null);
        const same = parsed.filter((fix) => fix.milestone === own.milestone);
        expect(same.length).toBeGreaterThan(0);
        const order = (tuple: readonly number[]) =>
          tuple.map((part) => String(part).padStart(6, '0')).join('.');
        expect(same.every((fix) => order(own.tuple) >= order(fix.tuple))).toBe(true);
      }),
      { numRuns: 1000 }
    );
  });
});

it('accepts one spelling of a CVE or GHSA id', () => {
  for (const id of ['CVE-2026-9000', 'CVE-2026-90001', 'GHSA-35jh-r3h4-6jhm']) {
    expect(VULN_ID_PATTERN.test(id), id).toBe(true);
  }
  for (const id of [
    '',
    'cve-2026-90001',
    'CVE-2026-900',
    'CVE-26-90001',
    'CVE-2026-90001 ',
    'CVE-2026-90001\n',
    'CVE-2026-90001,CVE-2026-90002',
    `CVE-2026-${'9'.repeat(20)}`,
    'GHSA-35JH-R3H4-6JHM',
    'ghsa-35jh-r3h4-6jhm',
    'GHSA-35jh-r3h4',
    'GHSA-1111-2222-3333',
    'SEC-100',
  ]) {
    expect(VULN_ID_PATTERN.test(id), JSON.stringify(id)).toBe(false);
  }
});

it('models service and CVE coverage gains across maintenance window durations', () => {
  const sim = simulateMaintenanceWindows(
    [
      {
        group_key: 'stateless-api',
        trust_level: 'tl2',
        requires_maintenance_window: false,
        unit_count: 10,
        parallelism_limit: 5,
        unit_duration_minutes: 5,
        prep_overhead_minutes: 0,
        open_patchable_cves: 10,
      },
      {
        group_key: 'vault-nodes',
        trust_level: 'tl1',
        requires_maintenance_window: true,
        unit_count: 3,
        parallelism_limit: 1,
        unit_duration_minutes: 25,
        prep_overhead_minutes: 15,
        open_patchable_cves: 20,
      },
      {
        group_key: 'cache-fleet',
        trust_level: 'tl1',
        requires_maintenance_window: true,
        unit_count: 20,
        parallelism_limit: 2,
        unit_duration_minutes: 20,
        prep_overhead_minutes: 30,
        open_patchable_cves: 70,
      },
    ],
    [60, 120, 300]
  );
  expect(sim[0]).toMatchObject({
    window_minutes: 60,
    services_fit: 1,
    patchable_cves_cleared: 10,
  });
  expect(sim[1]).toMatchObject({
    window_minutes: 120,
    services_fit: 2,
    patchable_cves_cleared: 30,
  });
  expect(sim[2]).toMatchObject({
    window_minutes: 300,
    services_fit: 3,
    patchable_cves_cleared: 100,
    cve_coverage_pct: 100,
  });
});

it('reports no percentage, not 100, when there is nothing to measure', () => {
  const nothing = {
    service_coverage_pct: null,
    critical_tier_coverage_pct: null,
    cve_coverage_pct: null,
  };
  expect(simulateMaintenanceWindows([], [60])[0]).toMatchObject({ total_services: 0, ...nothing });
  const api = {
    group_key: 'api',
    trust_level: 'tl4',
    requires_maintenance_window: true,
    unit_count: 1,
    parallelism_limit: 1,
    unit_duration_minutes: 90,
    prep_overhead_minutes: 0,
    open_patchable_cves: 0,
  } as const;
  expect(simulateMaintenanceWindows([api], [60])[0]).toMatchObject({
    ...nothing,
    service_coverage_pct: 0,
  });
});

it('writes a build back in the one spelling it reads', () => {
  for (const raw of ['cos-125-19216-104-126', '125-19216-104-126', '125.19216.104.126']) {
    expect(formatOsBuild(parseOsBuild(raw)!), raw).toBe('125.19216.104.126');
  }
  expect(formatOsBuild(parseOsBuild('19216.104.126', 'cos-125')!)).toBe('125.19216.104.126');
});

describe('classifyResource', () => {
  const facts = {
    project: 'acme-prod',
    name: 'edge-01',
    uid: '//compute.example.com/instances/edge-01',
    labels: {},
  };
  const rule = (fields: Partial<ClassificationRule>): ClassificationRule => ({
    name: 'rule',
    priority: 100,
    enabled: true,
    match_project: null,
    match_name: null,
    match_uid: null,
    match_label_key: null,
    match_label_value: null,
    trust_level: null,
    owner_team: null,
    environment: null,
    resource_group: null,
    excluded: false,
    ...fields,
  });
  const unknown = {
    trust_level: null,
    trust_level_source: 'default',
    owner_team: null,
    environment: null,
    resource_group: null,
    excluded: false,
  };

  it('invents nothing for a resource nobody described', () => {
    expect(classifyResource(facts, [])).toEqual(unknown);
    const junk = { 'trust-level': 'high', env: 'moon', owner: ' ', team: '' };
    expect(classifyResource({ ...facts, labels: junk }, [])).toEqual(unknown);
  });

  it('reads labels, then what the project says, one key at a time', () => {
    const labels = { trust_level: 'TL2', env: 'Prod', 'goog-k8s-cluster-name': 'edge' };
    const projectLabels = { 'trust-level': 'tl4', environment: 'staging', owner: 'platform-eng' };
    expect(classifyResource({ ...facts, labels, projectLabels }, [])).toEqual({
      trust_level: 'tl2',
      trust_level_source: 'label',
      owner_team: 'platform-eng',
      environment: 'production',
      resource_group: 'edge',
      excluded: false,
    });
    expect(classifyResource({ ...facts, projectLabels }, [])).toMatchObject({
      trust_level: 'tl4',
      environment: 'staging',
    });
  });

  it('knows the usual spellings of an environment, and never lets a label mean sandbox', () => {
    for (const [value, environment] of [
      ['prod', 'production'],
      ['non-production', 'development'],
      ['stage', 'staging'],
      ['shared', 'shared'],
      ['sandbox', null],
      ['constructor', null],
      ['__proto__', null],
    ] as const) {
      const labels = { environment: value };
      expect(classifyResource({ ...facts, labels }, []).environment, value).toBe(environment);
    }
  });

  it('takes key names and value meanings from the settings', () => {
    const settings = {
      ...DEFAULT_INVENTORY_SETTINGS,
      owner_keys: ['cost-owner'],
      environment_keys: ['stage-name'],
      environment_values: { live: 'production' } as const,
    };
    const labels = { owner: 'x', 'cost-owner': 'edge-team', env: 'dev', 'stage-name': 'LIVE' };
    expect(classifyResource({ ...facts, labels }, [], settings)).toMatchObject({
      owner_team: 'edge-team',
      environment: 'production',
    });
  });

  it('lets the first enabled match by priority decide, and labels fill the gaps', () => {
    const labels = { owner: 'platform-eng', 'trust-level': 'tl5' };
    const rules = [
      rule({ name: 'late', priority: 30, match_name: 'edge-*', excluded: true }),
      rule({ name: 'off', priority: 1, match_name: 'edge-*', trust_level: 'tl4', enabled: false }),
      rule({ name: 'first', priority: 20, match_name: 'EDGE-??', trust_level: 'tl1' }),
    ];
    expect(classifyResource({ ...facts, labels }, rules)).toEqual({
      ...unknown,
      trust_level: 'tl1',
      trust_level_source: 'rule',
      owner_team: 'platform-eng',
    });
    const lab = rule({ match_project: 'acme-*', environment: 'sandbox', excluded: true });
    expect(classifyResource(facts, [lab])).toEqual({
      ...unknown,
      environment: 'sandbox',
      excluded: true,
    });
  });

  it('needs every pattern of a rule to match', () => {
    const matches = (fields: Partial<ClassificationRule>, labels: Record<string, string> = {}) =>
      classifyResource({ ...facts, labels, projectLabels: { tier: 'gold' } }, [
        rule({ ...fields, trust_level: 'tl1' }),
      ]).trust_level === 'tl1';
    expect(matches({ match_project: 'acme-prod', match_uid: '*/instances/edge-*' })).toBe(true);
    expect(matches({ match_project: 'acme-dev', match_uid: '*/instances/edge-*' })).toBe(false);
    expect(matches({ match_label_key: 'tier', match_label_value: 'g*' })).toBe(true);
    expect(matches({ match_label_key: 'tier', match_label_value: 'g*' }, { tier: 'lead' })).toBe(
      false
    );
    expect(matches({ match_label_key: 'toString', match_label_value: '*o*' })).toBe(false);
    expect(matches({})).toBe(false);
  });
});
