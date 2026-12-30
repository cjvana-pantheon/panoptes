// The one navigation data file. The sidebar, the tabs inside an area, Find a page, the page
// header tag and the route check all read `areas`. A tab's address is its name alone, so every
// address the desk served before the areas still opens the same screen.
import {
  type Icon,
  ChartBar,
  Code,
  GearSix,
  Graph,
  ListNumbers,
  ShieldCheck,
  Siren,
} from '@phosphor-icons/react';

export type Entry = { name: string; title: string; admin?: boolean };
export type Area = { key: string; title: string; icon: Icon; tabs: Entry[] };
export const areas: Area[] = [
  {
    key: 'rundown',
    title: 'Rundown',
    icon: ListNumbers,
    tabs: [
      { name: '', title: 'Rundown' },
      { name: 'work', title: 'My work' },
      { name: 'inbox', title: 'Inbox' },
      { name: 'search', title: 'Search' },
      { name: 'overview', title: 'Trends' },
    ],
  },
  {
    key: 'inventory',
    title: 'Inventory',
    icon: Graph,
    tabs: [
      { name: 'services', title: 'Services' },
      { name: 'workspaces', title: 'Workspaces' },
      { name: 'assets', title: 'Assets' },
      { name: 'repositories', title: 'Repositories & scans' },
      { name: 'domains', title: 'Domains & hosts' },
      { name: 'images', title: 'Images' },
      { name: 'cloud-posture', title: 'Cloud & K8s posture' },
      { name: 'fleet', title: 'Fleet inventory' },
      { name: 'attack-paths', title: 'Attack paths' },
      { name: 'identities', title: 'Identities' },
    ],
  },
  {
    key: 'code',
    title: 'Code',
    icon: Code,
    tabs: [
      { name: 'findings', title: 'Findings' },
      { name: 'intake', title: 'CI reports' },
      { name: 'releases', title: 'Release checks' },
      { name: 'pulls', title: 'Pull requests' },
      { name: 'advisories', title: 'Advisories & supply' },
      { name: 'exploitability', title: 'Exploitability' },
      { name: 'ticketing', title: 'Jira ticketing' },
      { name: 'licenses', title: 'Licenses' },
      { name: 'deep-audit', title: 'Deep audit' },
      { name: 'pentests', title: 'Pentests & retests' },
    ],
  },
  {
    key: 'detection',
    title: 'Detection',
    icon: Siren,
    tabs: [
      { name: 'alerts', title: 'Alerts' },
      { name: 'cases', title: 'Cases' },
      { name: 'investigations', title: 'Investigations' },
      { name: 'events', title: 'Events' },
      { name: 'hunts', title: 'Hunts' },
      { name: 'detections', title: 'Detections' },
      { name: 'lists', title: 'Reference lists' },
      { name: 'playbooks', title: 'Playbooks' },
      { name: 'response', title: 'Response' },
      { name: 'threat-model', title: 'MITRE & threat model' },
    ],
  },
  {
    key: 'posture',
    title: 'Posture',
    icon: ShieldCheck,
    tabs: [
      { name: 'controls', title: 'Control evidence' },
      { name: 'governance', title: 'Governance' },
      { name: 'ai-posture', title: 'AI posture' },
      { name: 'access-data', title: 'Access & data' },
      { name: 'hosted-drift', title: 'Hosted drift & sources' },
      { name: 'pqc', title: 'PQC readiness' },
    ],
  },
  {
    key: 'reports',
    title: 'Reports',
    icon: ChartBar,
    tabs: [{ name: 'reports', title: 'Reports' }],
  },
  {
    key: 'settings',
    title: 'Settings',
    icon: GearSix,
    tabs: [
      { name: 'providers', title: 'Integrations' },
      { name: 'models', title: 'Models & budget' },
      { name: 'people', title: 'Team access', admin: true },
      { name: 'tokens', title: 'API tokens', admin: true },
      { name: 'audit', title: 'Audit log', admin: true },
      { name: 'jobs', title: 'Jobs' },
    ],
  },
];
export const items = areas.flatMap((area) => area.tabs);
/** The address of a tab: its name alone. */
export const tabPath = (tab: Pick<Entry, 'name'>) => '/' + tab.name;
/** The areas a role may open. A tab the role may not open is left out, and so is an empty area. */
export function visible(list: Area[], admin: boolean): Area[] {
  return list
    .map((area) => {
      const tabs = area.tabs.filter((tab) => admin || !tab.admin);
      return tabs.length === area.tabs.length ? area : { ...area, tabs };
    })
    .filter((area) => area.tabs.length);
}
export const menu = (admin: boolean) => visible(areas, admin);
/** The area that holds a screen. The identity page belongs with Identities. */
export function areaOf(name: string): Area | undefined {
  const section = name === 'identity' ? 'identities' : name;
  return areas.find((area) => area.tabs.some((tab) => tab.name === section));
}
// Views that live inside a screen have no tab. Their names still find the screen that holds them.
const aliases: Record<string, string> = {
  '': 'home priorities ranked next act now',
  overview: 'overview chart coverage dashboard activity',
  work: 'queues assignments triage exceptions routing deadlines workflow rules',
  search: 'ask plain language query natural language',
  workspaces: 'inventory components dependencies sbom packages',
  assets: 'catalog inventory resources objects',
  repositories:
    'repos git scanner scans launch discovered branches opengrep gitleaks kingfisher trivy syft osv zizmor actionlint nuclei sbom cbom agent-guard intent-drift auth-parity attack-delta hndl hndl-pqc dogfood',
  domains: 'hosts subdomains tls headers csp surface external',
  images: 'containers docker digests oci layers',
  'cloud-posture':
    'cspm cwpp kspm cloud aws gcp azure kubernetes k8s cis host posture resources edr ebpf runtime kernel sensors tetragon falco auditd osquery process lineage',
  fleet:
    'fleet inventory vm hosts os build patch status affected blast radius classification trust level rescan ingest',
  'attack-paths':
    'chains graph explorer targets toxic combinations ctem blast radius crown jewel attack-delta pr diff',
  findings:
    'issues vulnerabilities triage scanner agent-guard intent-drift auth-parity attack-delta hndl pqc dogfood',
  intake: 'imports receipts sarif opengrep cyclonedx sbom dogfood',
  releases: 'deployments policy baseline',
  pulls: 'pr pull requests diff review attack-delta',
  advisories: 'cve kev epss intel supply chain registry sbom export',
  exploitability:
    'cve review rating p0 p1 p2 p3 kev lower severity rationale advisory draft approval redaction',
  ticketing:
    'jira tickets sync policy field mapping severity squad preview approve live exception duplicate marker',
  licenses: 'open source license policy spdx copyleft gpl agpl waiver ignore rules compliance',
  'deep-audit': 'cloudflare audit skill budgeted llm code review',
  pentests:
    'ptaas pentest audit findings burp zap nuclei trivy csv markdown sla retest attestation dogfood panoptes-ptaas-dogfood-v1',
  services: 'catalog owners criticality',
  controls:
    'compliance framework nist soc2 iso27001 owasp asvs owasp llm cis cnsa2 pqc sla evidence export',
  'ai-posture':
    'llm models endpoints ai tools switches mcp guardrails owasp llm agent-guard intent-drift ide hooks',
  'access-data': 'ciem dspm permissions rls pii financial credentials auth-parity',
  'hosted-drift': 'baselines drift csp headers branch protection catalog sources',
  pqc: 'post quantum cryptography cnsa 2.0 fips 203 204 205 ml-kem ml-dsa cbom tls x25519mlkem768 hndl hndl-pqc mosca harvest now decrypt later',
  providers:
    'github stripe netlify supabase cloudflare feeds dependabot dependency alerts aws gcp azure gitlab vercel okta auth0 google workspace sentry datadog sinks discord slack pagerduty linear jira webhook authentik authelia pomerium iap tailscale oauth2-proxy oidc sso gateway',
  models:
    'openrouter anthropic claude openai gemini ollama llamacpp llama.cpp llama-server litellm gateway ai budget spend auto pinned cap ledger zdr local provider drafts',
  'threat-model':
    'mitre attack detection coverage matrix blind spots stride purple team tabletop ctem blast radius llm mcp guardrails',
  cases: 'incidents timeline',
  investigations:
    'codex chatgpt claude anthropic openrouter openai gemini ollama llamacpp llama.cpp llama-server litellm gateway drafts usage limits provider',
  tokens: 'credentials permissions',
  people:
    'users accounts sign in authentik authelia pomerium iap tailscale oauth2-proxy oidc sso gateway access',
  events:
    'search filters saved views siem logs ocsf cef syslog cloudtrail waf k8s_audit iocs threat intel correlation sigma attack stories partitions rollups',
  inbox: 'notifications discord delivery',
  governance: 'access review',
  response: 'approvals proposals',
};
/** Read-only map of search aliases per route slug for command palette filtering. */
export const routeAliases: Readonly<Record<string, string>> = aliases;
export function searchMenu(admin: boolean, query: string) {
  const words = query.trim().toLowerCase().split(/\s+/);
  return menu(admin)
    .map((area) => ({
      ...area,
      tabs: area.tabs.filter((tab) => {
        // An unqualified alert search still opens the incident queue.
        if (tab.name === 'providers' && /^alerts?$/i.test(query.trim())) return false;
        const terms = (tab.title + ' ' + (aliases[tab.name] ?? '')).toLowerCase();
        return words.every((word) => terms.includes(word));
      }),
    }))
    .filter((area) => area.tabs.length);
}
const details = new Set(['findings', 'cases', 'response', 'hunts']);
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
/** Views inside a screen that a notice links to, so they need an address of their own. */
const views: Record<string, true> = { 'cloud-posture/runtime': true };
export function resolveRoute(path: string, admin: boolean) {
  const [name = '', id, ...extra] = path.split('/').filter(Boolean);
  const section = name === 'identity' ? 'identities' : name;
  const current = items.find((item) => item.name === section);
  const view = id && views[`${name}/${id}`] ? id : null;
  if (!current || extra.length || (id && !view && (!details.has(name) || !uuid.test(id))))
    return {
      name: 'missing',
      title: 'Page not found',
      section: '',
      area: '',
      id: null,
      view: null,
    };
  if (!admin && current.admin)
    return {
      name: 'denied',
      title: 'Administrator access required',
      section: '',
      area: '',
      id: null,
      view: null,
    };
  return {
    name,
    title: current.title,
    section: current.name,
    area: areaOf(current.name)?.key ?? '',
    id: view ? null : (id?.toLowerCase() ?? null),
    view,
  };
}
