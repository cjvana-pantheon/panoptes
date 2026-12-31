// How the AWS and Azure collectors store and judge inbound rules. The posture scan reads the same
// `ingress_rules` shape again (apps/scanner/src/posture/cloud-cspm.ts), so the two must agree on
// which ports are sensitive and which sources are public.

export interface IngressRule {
  readonly protocol: string;
  /** Address ranges, Azure service tags and the IDs of AWS prefix lists. */
  readonly source_ranges: readonly string[];
  /** Single ports or ranges such as `20-25`. Empty for a protocol that has no ports. */
  readonly ports: readonly string[];
}

export const EVERY_PORT = '0-65535';

/** SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch and SQL Server. */
const SENSITIVE_PORTS = [22, 3389, 5432, 3306, 6379, 27017, 9200, 1433];
const PUBLIC_SOURCES = new Set(['0.0.0.0/0', '::/0', '*', 'internet', 'any']);

/** Whether a port or range such as `20-25` covers a port. One that can't be read counts as if. */
function covers(range: string, port: number): boolean {
  const [from = NaN, to = from] = range.split('-').map(Number);
  return !(port < from || port > to);
}

const isPublic = (source: string) => PUBLIC_SOURCES.has(source.trim().toLowerCase());
/** A list of address ranges that AWS keeps elsewhere. It may hold every address. */
const isPrefixList = (source: string) => source.startsWith('pl-');

/** What the rules, taken together, open to the internet, and what they may open. */
export function judgeIngress(rules: readonly IngressRule[]) {
  const from = (matches: (source: string) => boolean) =>
    rules.filter((rule) => rule.source_ranges.some(matches));
  const sensitive = (rule: IngressRule) =>
    rule.ports.some((range) => SENSITIVE_PORTS.some((port) => covers(range, port)));
  const open = from(isPublic);
  const unresolved = from(isPrefixList);
  return {
    openWorld: open.length > 0,
    sensitivePort: open.some(sensitive),
    unresolvedWorld: unresolved.length > 0,
    unresolvedPort: unresolved.some(sensitive),
  };
}
