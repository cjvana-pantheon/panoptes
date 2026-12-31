import { describe, it, expect } from 'vitest';
import {
  areas,
  areaOf,
  items,
  menu,
  resolveRoute,
  searchMenu,
  tabPath,
  visible,
} from './routes.js';

// Every address the desk served before the seven areas, with the area that now holds it.
const earlier: [path: string, area: string, admin?: true][] = [
  ['/work', 'rundown'],
  ['/inbox', 'rundown'],
  ['/reports', 'reports'],
  ['/services', 'inventory'],
  ['/workspaces', 'inventory'],
  ['/findings', 'code'],
  ['/releases', 'code'],
  ['/intake', 'code'],
  ['/providers', 'settings'],
  ['/alerts', 'detection'],
  ['/cases', 'detection'],
  ['/investigations', 'detection'],
  ['/playbooks', 'detection'],
  ['/response', 'detection'],
  ['/events', 'detection'],
  ['/hunts', 'detection'],
  ['/detections', 'detection'],
  ['/lists', 'detection'],
  ['/identities', 'inventory'],
  ['/controls', 'posture'],
  ['/governance', 'posture'],
  ['/people', 'settings', true],
  ['/tokens', 'settings', true],
  ['/audit', 'settings', true],
  ['/jobs', 'settings'],
];

describe('page directory', () => {
  it('groups every destination into seven areas, each with an icon and at least one tab', () => {
    expect(areas.map((area) => area.title)).toEqual([
      'Rundown',
      'Inventory',
      'Code',
      'Detection',
      'Posture',
      'Reports',
      'Settings',
    ]);
    expect(new Set(areas.map((area) => area.key)).size).toBe(areas.length);
    for (const area of areas) {
      expect(area.icon).toBeTruthy();
      expect(area.tabs.length).toBeGreaterThan(0);
    }
    expect(items).toEqual(areas.flatMap((area) => area.tabs));
  });
  it('lists the tabs of each area in reading order', () => {
    const titles = (key: string) =>
      areas.find((area) => area.key === key)?.tabs.map((t) => t.title);
    expect(titles('rundown')).toEqual(['Rundown', 'My work', 'Inbox', 'Search', 'Trends']);
    expect(titles('inventory')).toEqual([
      'Services',
      'Workspaces',
      'Assets',
      'Repositories & scans',
      'Domains & hosts',
      'Images',
      'Cloud & K8s posture',
      'Fleet inventory',
      'Attack paths',
      'Identities',
    ]);
    expect(titles('code')).toEqual([
      'Findings',
      'CI reports',
      'Release checks',
      'Pull requests',
      'Advisories & supply',
      'Exploitability',
      'Jira ticketing',
      'Licenses',
      'Deep audit',
      'Pentests & retests',
    ]);
    expect(titles('detection')).toEqual([
      'Alerts',
      'Cases',
      'Investigations',
      'Events',
      'Hunts',
      'Detections',
      'Reference lists',
      'Playbooks',
      'Response',
      'MITRE & threat model',
    ]);
    expect(titles('posture')).toEqual([
      'Control evidence',
      'Governance',
      'AI posture',
      'Access & data',
      'Hosted drift & sources',
      'PQC readiness',
    ]);
    expect(titles('reports')).toEqual(['Reports']);
    expect(titles('settings')).toEqual([
      'Integrations',
      'Models & budget',
      'Team access',
      'API tokens',
      'Audit log',
      'Jobs',
    ]);
  });
  it('keeps one route per destination and honors role restrictions even for direct links', () => {
    expect(new Set(items.map((i) => i.name)).size).toBe(items.length);
    for (const admin of [false, true]) {
      const shown = menu(admin).flatMap((area) => area.tabs);
      for (const item of items) {
        const allowed = !!admin || !item.admin;
        expect(shown.includes(item)).toBe(allowed);
        expect(resolveRoute(tabPath(item), admin).name).toBe(allowed ? item.name : 'denied');
      }
    }
    expect(resolveRoute('/identity', false)).toMatchObject({
      section: 'identities',
      area: 'inventory',
    });
  });
  it('opens the rundown at the root and keeps the earlier overview at its own address', () => {
    expect(resolveRoute('/', false)).toMatchObject({ name: '', title: 'Rundown', area: 'rundown' });
    expect(resolveRoute('/overview', false)).toMatchObject({
      name: 'overview',
      title: 'Trends',
      area: 'rundown',
    });
  });
  it('resolves every earlier address to the same screen inside its new area', () => {
    for (const [path, area, admin] of earlier) {
      const name = path.slice(1);
      expect(resolveRoute(path, true)).toMatchObject({ name, section: name, area });
      expect(resolveRoute(path, false).name).toBe(admin ? 'denied' : name);
      expect(areaOf(name)?.key).toBe(area);
    }
    // Every earlier destination remains mapped to its area alongside the new parity screens.
    expect(items.length).toBeGreaterThanOrEqual(earlier.length + 2);
  });
  it('hides restricted tabs from members and an area whose tabs are all hidden', () => {
    const settings = menu(false).find((area) => area.key === 'settings');
    expect(settings?.tabs.map((t) => t.title)).toEqual(['Integrations', 'Models & budget', 'Jobs']);
    expect(menu(true).find((area) => area.key === 'settings')?.tabs).toHaveLength(6);
    const [open, restricted] = areas;
    if (!open || !restricted) throw new Error('two areas are needed');
    const locked = { ...restricted, tabs: restricted.tabs.map((t) => ({ ...t, admin: true })) };
    expect(visible([open, locked], false)).toEqual([open]);
    expect(visible([open, locked], true)).toEqual([open, locked]);
  });
  it('builds each tab address from its name alone', () => {
    for (const item of items) expect(tabPath(item)).toBe('/' + item.name);
    expect(menu(false).map((area) => tabPath(area.tabs[0] ?? { name: 'none' }))).toEqual([
      '/',
      '/services',
      '/findings',
      '/alerts',
      '/controls',
      '/reports',
      '/providers',
    ]);
  });
  it('matches aliases and words without exposing hidden pages', () => {
    const names = (q: string, admin = false) =>
      searchMenu(admin, q).flatMap((area) => area.tabs.map((i) => i.name));
    expect(names('   CHATgPt  ')).toEqual(['investigations']);
    expect(names('OpenGrep')).toContain('intake');
    expect(names('OpenGrep')).toContain('repositories');
    for (const admin of [false, true]) {
      for (const query of ['Dependabot', 'dependency alerts', 'github alerts', 'Netlify']) {
        expect(names(query, admin)).toEqual(['providers']);
      }
      expect(names('Alerts', admin)).toEqual(['alerts']);
      expect(names('alert', admin)).toEqual(['alerts']);
    }
    expect(names('codex')).toEqual(['investigations']);
    expect(names('   sbom  ')).toContain('workspaces');
    expect(names('   sbom  ')).toContain('repositories');
    expect(names('team access')).toEqual([]);
    expect(names('team access', true)).toEqual(['people']);
    expect(names('missing result')).toEqual([]);
    expect(names('overview')).toEqual(['overview']);
    expect(names('trends')).toEqual(['overview']);
    expect(names('rundown')).toEqual(['']);
    expect(names('saved views')).toEqual(['events']);
    expect(names('workflow rules')).toEqual(['work']);
    expect(names('openrouter')).toEqual(['investigations', 'models']);
    expect(names('ollama')).toEqual(['investigations', 'models']);
    expect(names('llamacpp')).toEqual(['investigations', 'models']);
    expect(names('llama-server')).toEqual(['investigations', 'models']);
    expect(names('litellm')).toEqual(['investigations', 'models']);
    expect(names('anthropic')).toEqual(['investigations', 'models']);
    expect(names('claude')).toEqual(['investigations', 'models']);
    expect(names('openai')).toEqual(['investigations', 'models']);
    expect(names('gemini')).toEqual(['investigations', 'models']);
    expect(names('drafts')).toEqual(['investigations', 'models']);
    expect(names('provider')).toContain('investigations');
    expect(names('provider')).toContain('models');
    expect(names('pagerduty')).toEqual(['providers']);
    expect(names('graph explorer')).toEqual(['attack-paths']);
    expect(names('ciem')).toEqual(['access-data']);
    expect(names('cloudflare audit')).toEqual(['deep-audit']);
    expect(names('copyleft')).toEqual(['licenses']);
    expect(names('patch status')).toEqual(['fleet']);
    expect(names('lower severity')).toEqual(['exploitability']);
    expect(names('field mapping')).toEqual(['ticketing']);
    expect(names('plain language')).toEqual(['search']);
    expect(names('cspm')).toEqual(['cloud-posture']);
    expect(names('kspm')).toEqual(['cloud-posture']);
    expect(names('x25519mlkem768')).toEqual(['pqc']);
    expect(names('cnsa 2.0')).toEqual(['pqc']);
    expect(names('mitre')).toEqual(['threat-model']);
    expect(names('stride')).toEqual(['threat-model']);
    expect(names('ptaas')).toEqual(['pentests']);
    expect(names('burp')).toEqual(['pentests']);
    expect(resolveRoute('/cloud-posture', false)).toMatchObject({
      name: 'cloud-posture',
      area: 'inventory',
    });
    expect(resolveRoute('/pqc', false)).toMatchObject({
      name: 'pqc',
      area: 'posture',
    });
    expect(resolveRoute('/threat-model', false)).toMatchObject({
      name: 'threat-model',
      area: 'detection',
    });
    expect(resolveRoute('/pentests', false)).toMatchObject({
      name: 'pentests',
      area: 'code',
    });
  });
  it('recognizes detail pages, canonicalizes identifiers and rejects additional segments', () => {
    const id = 'A23BB6DF-70AB-4FA7-B4FC-000000000000';
    for (const name of ['cases', 'findings', 'response', 'hunts']) {
      const path = '/' + name + '/';
      expect(resolveRoute(path + id, false)).toMatchObject({
        name,
        id: id.toLowerCase(),
        section: name,
      });
      expect(resolveRoute(path + 'abc', true).name).toBe('missing');
      expect(resolveRoute(path + id + '/extra', false).name).toBe('missing');
    }
    expect(resolveRoute('/work/' + id, false).name).toBe('missing');
    expect(resolveRoute('/overview/' + id, false).name).toBe('missing');
    expect(resolveRoute('/somewhere-else', true)).toMatchObject({ name: 'missing', area: '' });
  });
  it('gives the runtime detections their own address', () => {
    expect(resolveRoute('/cloud-posture/runtime', false)).toMatchObject({
      name: 'cloud-posture',
      section: 'cloud-posture',
      id: null,
      view: 'runtime',
    });
    for (const path of ['/cloud-posture/other', '/cloud-posture/runtime/extra', '/pqc/runtime'])
      expect(resolveRoute(path, true).name).toBe('missing');
  });
});
