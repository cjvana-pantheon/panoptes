import { describe, expect, it } from 'vitest';
import {
  BUILTIN_SIEM_RULES,
  compileSiemRule,
  detectSiemFormat,
  evaluateSiemRules,
  matchSiemIocs,
  applySiemIocMatches,
  parseSiemBatch,
  parseSiemLine,
  type SiemParserFormat,
} from './siem.js';

const START = Date.parse('2026-12-28T12:00:00.000Z');
const RULES = BUILTIN_SIEM_RULES.map(compileSiemRule);

interface Flow {
  from: string;
  to: string;
  sp?: number;
  dp?: number;
  bytes?: number;
  at?: number;
  refused?: boolean;
}
const iso = (at = 0) => new Date(START + at * 1000).toISOString();
const gcp = ({ from, to, sp = 45_000, dp = 22, bytes = 900, at }: Flow) => ({
  insertId: 'synthetic-entry',
  logName: 'projects/northwind-ledger/logs/compute.googleapis.com%2Fvpc_flows',
  resource: { type: 'gce_subnetwork', labels: { subnetwork_name: 'ledger' } },
  timestamp: iso((at ?? 0) + 30),
  jsonPayload: {
    connection: { src_ip: from, dest_ip: to, src_port: sp, dest_port: dp, protocol: 6 },
    bytes_sent: String(bytes),
    packets_sent: '9',
    reporter: 'SRC',
    start_time: iso(at),
    end_time: iso((at ?? 0) + 5),
    src_instance: { project_id: 'northwind-ledger', vm_name: 'ledger-a', zone: 'us-west1-a' },
    dest_instance: { project_id: 'northwind-ledger', vm_name: 'ledger-b', zone: 'us-west1-a' },
  },
});
const aws = ({ from, to, sp = 45_000, dp = 22, bytes = 900, at = 0, refused }: Flow) =>
  `2 000000000000 eni-0a1b2c3d4e5f60718 ${from} ${to} ${sp} ${dp} 6 9 ${bytes} ` +
  `${START / 1000 + at} ${START / 1000 + at + 5} ${refused ? 'REJECT' : 'ACCEPT'} OK`;
const event = (record: unknown, format?: SiemParserFormat) => {
  const line = typeof record === 'string' ? record : JSON.stringify(record);
  const parsed = parseSiemLine(line, format ? { formatHint: format } : {});
  if (!parsed.ok) throw new Error(parsed.reason);
  return parsed.event;
};
const hits = (records: unknown[]) => {
  const parsed = parseSiemBatch(
    records.map((r) => (typeof r === 'string' ? r : JSON.stringify(r)))
  );
  expect(parsed.rejected).toEqual([]);
  return [...new Set(evaluateSiemRules(parsed.events, RULES).map((match) => match.rule_key))];
};
const times = <T>(n: number, make: (i: number) => T) =>
  Array.from({ length: n }, (_, i) => make(i));

describe('network flow logs', () => {
  it('reads a Google Cloud flow', () => {
    expect(detectSiemFormat(JSON.stringify(gcp({ from: '10.0.0.4', to: '10.0.0.9' })))).toBe(
      'network_flow'
    );
    expect(event(gcp({ from: '10.0.0.4', to: '10.0.0.9' }))).toMatchObject({
      observed_at: iso(),
      source_type: 'network_flow',
      source_name: 'gcp_vpc_flow',
      action: 'connection',
      outcome: 'success',
      severity: 'info',
      host: 'ledger-b',
      target: '10.0.0.9:22',
      src_ip: '10.0.0.4',
      dest_ip: '10.0.0.9',
      tags: ['network_flow', 'gcp_vpc_flow', 'flow_internal'],
      attrs: {
        src_port: 45_000,
        dest_port: 22,
        protocol: 'tcp',
        bytes_to_server: 900,
        src_host: 'ledger-a',
      },
    });
  });

  it('reads the default AWS line and the same fields as JSON', () => {
    const line = aws({ from: '10.0.0.4', to: '10.0.0.9', refused: true });
    const expected = {
      observed_at: iso(),
      source_name: 'aws_vpc_flow',
      action: 'connection_refused',
      outcome: 'blocked',
      target: '10.0.0.9:22',
      attrs: { dest_port: 22, bytes_to_server: 900 },
    };
    expect(detectSiemFormat(line)).toBe('network_flow');
    expect(event(line)).toMatchObject(expected);
    const json = {
      srcaddr: '10.0.0.4',
      dstaddr: '10.0.0.9',
      srcport: 45_000,
      dstport: 22,
      protocol: 6,
      bytes: 900,
      start: START / 1000,
      action: 'REJECT',
    };
    expect(detectSiemFormat(JSON.stringify(json))).toBe('network_flow');
    expect(event(json)).toMatchObject(expected);
  });

  it('reads a Google Cloud firewall log and keeps the direction it gives', () => {
    const entry = (direction: string, disposition: string) => ({
      logName: 'projects/northwind-ledger/logs/compute.googleapis.com%2Ffirewall',
      timestamp: iso(),
      jsonPayload: {
        connection: {
          src_ip: '203.0.113.9',
          dest_ip: '10.0.0.9',
          src_port: 3306,
          dest_port: 11_500,
          protocol: 6,
        },
        disposition,
        instance: { vm_name: 'ledger-b' },
        remote_instance: { vm_name: 'ledger-a' },
        rule_details: { direction, reference: 'network:ledger/firewall:demo' },
      },
    });
    expect(event(entry('INGRESS', 'DENIED'))).toMatchObject({
      source_name: 'gcp_firewall',
      outcome: 'blocked',
      src_ip: '203.0.113.9',
      dest_ip: '10.0.0.9',
      host: 'ledger-b',
      attrs: { src_port: 3306, dest_port: 11_500, src_host: 'ledger-a' },
    });
    expect(event(entry('INGRESS', 'INTERCEPTED'))).toMatchObject({
      source_name: 'gcp_firewall',
      outcome: 'success',
      src_ip: '203.0.113.9',
      host: 'ledger-b',
    });
    const outgoing = event(entry('EGRESS', 'ALLOWED'));
    expect(outgoing).toMatchObject({
      outcome: 'success',
      host: 'ledger-a',
      attrs: { src_host: 'ledger-b' },
    });
  });

  it('counts a dropped flow as refused, and trusts the direction Google names', () => {
    const dropped = gcp({ from: '203.0.113.9', to: '10.0.0.9' });
    Object.assign(dropped.jsonPayload, { disposition: 'DROPPED', drop_reason: 'FIREWALL_DENY' });
    expect(event(dropped)).toMatchObject({
      source_name: 'gcp_vpc_flow',
      outcome: 'blocked',
      src_ip: '203.0.113.9',
    });
    const known = gcp({ from: '10.0.0.4', to: '10.0.0.9', sp: 9200, dp: 40_000 });
    Object.assign(known.jsonPayload, { connection_direction: 'EGRESS' });
    expect(event(known)).toMatchObject({ src_ip: '10.0.0.4', attrs: { dest_port: 40_000 } });
  });

  it.each<[string, number, number, boolean]>([
    ['an answer from a well-known port', 22, 45_000, true],
    ['an answer from a database port', 5432, 20_641, true],
    ['an answer from a custom port', 11_500, 51_000, true],
    ['a request to a well-known port', 45_000, 443, false],
    ['a request from a low client port behind NAT', 2300, 5432, false],
    ['a request to a custom port', 51_000, 11_500, false],
    ['two custom ports, where nothing says who answers', 11_500, 12_500, false],
    ['two client ports', 51_000, 45_000, false],
    ['no ports, such as ping', 0, 0, false],
  ])('puts the client first for %s', (_name, sp, dp, isReply) => {
    const flow = event(gcp({ from: '10.0.0.9', to: '10.0.0.4', sp, dp, bytes: 7 }));
    expect([flow.src_ip, flow.dest_ip]).toEqual(
      isReply ? ['10.0.0.4', '10.0.0.9'] : ['10.0.0.9', '10.0.0.4']
    );
    expect(flow.attrs).toMatchObject(
      isReply
        ? { dest_port: sp, src_port: dp, bytes_to_client: 7 }
        : { dest_port: dp, src_port: sp, bytes_to_server: 7 }
    );
  });

  it.each([
    ['10.0.0.4', '192.168.1.9', 'flow_internal'],
    ['203.0.113.9', '10.0.0.9', 'flow_from_outside'],
    ['10.0.0.4', '203.0.113.9', 'flow_to_outside'],
    ['2001:db8::7', 'fd00::9', 'flow_from_outside'],
    ['203.0.113.9', '198.51.100.7', undefined],
  ])('says where %s to %s goes', (from, to, tag) => {
    const { tags } = event(gcp({ from, to }));
    expect(tags.filter((t) => t.startsWith('flow_'))).toEqual(tag ? [tag] : []);
  });

  it('brackets an IPv6 target', () => {
    expect(event(gcp({ from: 'fd00::4', to: 'fd00::9', dp: 443 })).target).toBe('[fd00::9]:443');
  });

  it('reads an AWS line from a NAT gateway, which has no interface', () => {
    const line = aws({ from: '10.0.0.4', to: '203.0.113.9', dp: 443 });
    expect(event(line.replace(/eni-[0-9a-f]+/, '-'))).toMatchObject({
      source_type: 'network_flow',
      target: '203.0.113.9:443',
    });
  });

  it('takes an unusable default name or time without throwing', () => {
    const line = aws({ from: '10.0.0.4', to: '10.0.0.9' });
    for (const defaultSourceName of ['', '\n\t', 'a'.repeat(200)]) {
      const parsed = parseSiemLine(line, { defaultSourceName });
      expect(parsed.ok && parsed.event.source_name).toMatch(/^(?:aws_vpc_flow|a{120})$/);
    }
    const untimed = JSON.stringify({ srcaddr: '10.0.0.4', dstaddr: '10.0.0.9' });
    expect(parseSiemLine(untimed, { defaultTimestamp: 'not-a-date' }).ok).toBe(false);
  });

  it('refuses an interval without traffic instead of inventing an event', () => {
    for (const status of ['NODATA', 'SKIPDATA']) {
      const line = `2 000000000000 eni-0a1b2c3d4e5f60718 - - - - - - - 1766923200 1766923260 - ${status}`;
      expect(parseSiemLine(line)).toEqual({
        ok: false,
        reason: 'This flow log interval has no traffic.',
      });
    }
  });

  it('returns a result for hostile records and never throws', () => {
    const values = [
      null,
      {},
      [],
      [1],
      '',
      ' ',
      -1,
      1e300,
      '9'.repeat(400),
      'a\nb',
      '10.0.0.4, 10.0.0.5',
      '9999-12-31T23:59:59Z',
      '-271821-04-20',
      { toString: 1 },
      JSON.parse('{"__proto__":{"polluted":1}}') as unknown,
    ];
    for (const value of values) {
      for (const field of ['src_ip', 'dest_ip', 'src_port', 'dest_port', 'protocol']) {
        const record = gcp({ from: '10.0.0.4', to: '10.0.0.9' });
        Object.assign(record.jsonPayload.connection, { [field]: value });
        expect(
          typeof parseSiemLine(JSON.stringify(record), { formatHint: 'network_flow' }).ok
        ).toBe('boolean');
      }
      for (const field of [
        'bytes_sent',
        'start_time',
        'src_instance',
        'connection',
        'disposition',
      ]) {
        const record = gcp({ from: '10.0.0.4', to: '10.0.0.9' });
        Object.assign(record.jsonPayload, { [field]: value });
        expect(
          typeof parseSiemLine(JSON.stringify(record), { formatHint: 'network_flow' }).ok
        ).toBe('boolean');
      }
    }
    for (const line of [
      '{',
      'null',
      '[]',
      '2 2 eni-',
      ' '.repeat(60_000),
      `${'2 '.repeat(20_000)}`,
    ]) {
      expect(parseSiemLine(line, { formatHint: 'network_flow' }).ok).toBe(false);
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('opens an alert for an allowed flow to a listed address, not for a refused one from it', () => {
    const now = new Date(START);
    const ioc = {
      id: '00000000-0000-4000-8000-000000000001',
      ioc_type: 'ip' as const,
      ioc_value: '203.0.113.9',
      severity: 'high' as const,
      confidence: 90,
      source: 'demo',
      description: null,
      tags: [],
      active: true,
      expires_at: null,
    };
    const tagged = (record: unknown) => {
      const events = [event(record)];
      return applySiemIocMatches(events, matchSiemIocs(events, [ioc], now))[0]!.tags;
    };
    expect(tagged(gcp({ from: '10.0.0.4', to: '203.0.113.9' }))).toContain('ioc_hit');
    expect(tagged(aws({ from: '203.0.113.9', to: '10.0.0.4' }))).toContain('ioc_hit');
    expect(tagged(aws({ from: '203.0.113.9', to: '10.0.0.4', refused: true }))).toContain(
      'ioc_hit_inbound'
    );
  });
});

describe('one internal host that reaches the same port on many others', () => {
  const sweep = (n: number, over: Partial<Flow> = {}, step = 5) =>
    times(n, (i) => gcp({ from: '10.0.0.4', to: `10.0.1.${i}`, at: i * step, ...over }));

  it.each<[string, unknown[]]>([
    ['SSH', sweep(20)],
    ['a monitoring agent', sweep(25, { dp: 9100 })],
    ['an exporter on another port in the range', sweep(25, { dp: 9650 })],
    ['a kubelet', sweep(25, { dp: 10_250 })],
    [
      'only the answers',
      times(20, (i) => gcp({ from: `10.0.1.${i}`, to: '10.0.0.4', sp: 22, dp: 45_000 })),
    ],
    [
      'refused attempts',
      times(20, (i) => aws({ from: '10.0.0.4', to: `10.0.1.${i}`, refused: true })),
    ],
    ['AWS flows', times(20, (i) => aws({ from: '10.0.0.4', to: `10.0.1.${i}`, dp: 445 }))],
    ['IPv6', times(20, (i) => gcp({ from: 'fd00::4', to: `fd00::1:${i}` }))],
  ])('matches %s', (_name, records) => {
    expect(hits(records)).toEqual(['siem:internal_port_sweep']);
  });

  it.each<[string, unknown[]]>([
    ['19 hosts', sweep(19)],
    ['20 hosts over an hour', sweep(20, {}, 180)],
    ['one host many times', times(60, (i) => gcp({ from: '10.0.0.4', to: '10.0.1.1', at: i }))],
    ['web traffic to many hosts', sweep(60, { dp: 443 })],
    ['an application port', sweep(60, { dp: 8080 })],
    ['a database port, which pools use', sweep(60, { dp: 5432 })],
    ['a port just above the range', sweep(60, { dp: 10_000 })],
    ['a port just below the range', sweep(60, { dp: 9099 })],
    [
      'a few hosts on each of many ports',
      times(60, (i) =>
        gcp({ from: '10.0.0.4', to: `10.0.1.${i}`, dp: [22, 445, 9100, 9200][i % 4]! })
      ),
    ],
    ['many hosts that reach one', times(60, (i) => gcp({ from: `10.0.1.${i}`, to: '10.0.0.4' }))],
    [
      'one server that answers many clients',
      times(60, (i) => gcp({ from: '10.0.0.4', to: `10.0.1.${i}`, sp: 9100, dp: 45_000 })),
    ],
    [
      'many hosts on the internet',
      times(60, (i) => gcp({ from: '10.0.0.4', to: `203.0.113.${i}` })),
    ],
    [
      'a scan from the internet',
      times(60, (i) => aws({ from: '203.0.113.9', to: `10.0.1.${i}`, refused: true })),
    ],
  ])('leaves out %s', (_name, records) => {
    expect(hits(records)).toEqual([]);
  });
});

describe('one outside address that gets data from many databases', () => {
  const databases = 'siem:outside_client_reads_many_databases';
  const ports = 'siem:outside_client_reads_many_ports';
  const pull = (n: number, over: Partial<Flow> = {}, step = 30) =>
    times(n, (i) =>
      gcp({
        from: `10.0.1.${i}`,
        to: '203.0.113.9',
        sp: 5432,
        dp: 45_000,
        bytes: 50_000,
        at: i * step,
        ...over,
      })
    );
  const ownPorts = (n: number, over: Partial<Flow> = {}, step = 30) =>
    times(n, (i) => pull(n, { sp: 11_000 + i, ...over }, step)[i]);

  it.each<[string, unknown[], string]>([
    ['PostgreSQL', pull(5), databases],
    ['MySQL', pull(5, { sp: 3306 }), databases],
    ['a cache', pull(6, { sp: 6379 }), databases],
    ['exactly 10,000 bytes', pull(5, { bytes: 10_000 }), databases],
    [
      'AWS flows',
      times(5, (i) =>
        aws({ from: `10.0.1.${i}`, to: '203.0.113.9', sp: 5432, dp: 45_000, bytes: 50_000 })
      ),
      databases,
    ],
    [
      'IPv6',
      times(5, (i) =>
        gcp({ from: `fd00::${i + 1}`, to: '2001:db8::9', sp: 5432, dp: 45_000, bytes: 50_000 })
      ),
      databases,
    ],
    ['databases on ports of their own', ownPorts(10), ports],
    [
      'ten ports of one server',
      times(10, (i) =>
        gcp({ from: '10.0.1.1', to: '203.0.113.9', sp: 11_000 + i, dp: 45_000, bytes: 50_000 })
      ),
      ports,
    ],
    ['many ports over 50 minutes', ownPorts(11, {}, 300), ports],
    [
      'many low ports',
      ownPorts(10).map((_, i) =>
        gcp({ from: `10.0.1.${i}`, to: '203.0.113.9', sp: 500 + i, dp: 45_000, bytes: 50_000 })
      ),
      ports,
    ],
    [
      'AWS flows from many ports',
      times(12, (i) =>
        aws({ from: `10.0.1.${i}`, to: '203.0.113.9', sp: 12_000 + i, dp: 45_000, bytes: 50_000 })
      ),
      ports,
    ],
  ])('matches %s', (_name, records, rule) => {
    expect(hits(records)).toEqual([rule]);
  });

  it.each<[string, unknown[]]>([
    ['four databases', pull(4)],
    ['nine ports', ownPorts(9)],
    [
      'one database many times',
      times(40, (i) =>
        gcp({ from: '10.0.1.1', to: '203.0.113.9', sp: 5432, dp: 45_000 + i, bytes: 50_000 })
      ),
    ],
    [
      'small answers, as a scanner gets',
      [...pull(40, { bytes: 400 }), ...ownPorts(40, { bytes: 400 })],
    ],
    ['web pages', pull(40, { sp: 443 })],
    ['web pages on another port', pull(40, { sp: 8443 })],
    ['SSH sessions', pull(40, { sp: 22 })],
    ['SSH on a custom port of many servers', pull(200, { sp: 2022 }, 10)],
    ['five databases over five hours', pull(5, {}, 3600)],
    ['ten ports over ten hours', ownPorts(10, {}, 3600)],
    ['an internal client', [...pull(40, { to: '10.0.9.9' }), ...ownPorts(40, { to: '10.0.9.9' })]],
    ['a Google load balancer', ownPorts(40, { to: '35.191.4.9' })],
    [
      'uploads to the servers',
      times(40, (i) => gcp({ from: '203.0.113.9', to: `10.0.1.${i}`, dp: 5432, bytes: 50_000 })),
    ],
    [
      'servers that call an outside service',
      times(40, (i) =>
        gcp({ from: `10.0.1.${i}`, to: '203.0.113.9', sp: 45_000, dp: 6514, bytes: 50_000 })
      ),
    ],
    [
      'many outside clients, one database each',
      times(40, (i) =>
        gcp({ from: `10.0.1.${i}`, to: `203.0.113.${i}`, sp: 5432, dp: 45_000, bytes: 50_000 })
      ),
    ],
  ])('leaves out %s', (_name, records) => {
    expect(hits(records)).toEqual([]);
  });
});
