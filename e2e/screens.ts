// Independent contract for what an administrator can reach from the navigation.
// Keep these expectations separate from the site's router and icon module.
import { expect, type Page } from '@playwright/test';

// Seven areas, in sidebar order. Each tab is an address and the title its page shows.
const map = {
  Rundown: {
    '': 'Rundown',
    work: 'My work',
    inbox: 'Inbox',
    search: 'Search',
    overview: 'Trends',
  },
  Inventory: {
    services: 'Services',
    workspaces: 'Workspaces',
    assets: 'Assets',
    repositories: 'Repositories & scans',
    domains: 'Domains & hosts',
    images: 'Images',
    'cloud-posture': 'Cloud & K8s posture',
    fleet: 'Fleet inventory',
    'attack-paths': 'Attack paths',
    identities: 'Identities',
  },
  Code: {
    findings: 'Findings',
    intake: 'CI reports',
    releases: 'Release checks',
    pulls: 'Pull requests',
    advisories: 'Advisories & supply',
    exploitability: 'Exploitability',
    ticketing: 'Jira ticketing',
    licenses: 'Licenses',
    'deep-audit': 'Deep audit',
    pentests: 'Pentests & retests',
  },
  Detection: {
    alerts: 'Alerts',
    cases: 'Cases',
    investigations: 'Investigations',
    events: 'Events',
    hunts: 'Hunts',
    detections: 'Detections',
    lists: 'Reference lists',
    playbooks: 'Playbooks',
    response: 'Response',
    'threat-model': 'MITRE & threat model',
  },
  Posture: {
    controls: 'Control evidence',
    governance: 'Governance',
    'ai-posture': 'AI posture',
    'access-data': 'Access & data',
    'hosted-drift': 'Hosted drift & sources',
    pqc: 'PQC readiness',
  },
  Reports: { reports: 'Reports' },
  Settings: {
    providers: 'Integrations',
    models: 'Models & budget',
    people: 'Team access',
    tokens: 'API tokens',
    audit: 'Audit log',
    jobs: 'Jobs',
  },
} as const;

export const areas = Object.entries(map).map(([title, tabs]) => ({
  title,
  tabs: Object.entries(tabs).map(([name, title]) => ({ name, title })),
}));
export const items = areas.flatMap((area) => area.tabs);
/** The area a page title belongs to. */
export function areaOf(title: string) {
  const area = areas.find((entry) => entry.tabs.some((tab) => tab.title === title));
  if (!area) throw new Error('No area holds ' + title);
  return area;
}

const width = (page: Page) => page.viewportSize()?.width ?? 0;
const wide = (page: Page) => width(page) >= 768;

/** Opens an area the way the frame offers it: the sidebar from 768 px, the menu sheet below. */
export async function openArea(page: Page, title: string) {
  if (wide(page)) {
    await page
      .getByRole('navigation', { name: 'Main', exact: true })
      .getByRole('link', { name: title, exact: true })
      .click();
    return;
  }
  await page.getByRole('button', { name: 'Open menu', exact: true }).click();
  const sheet = page.getByRole('dialog', { name: 'Menu' });
  await sheet.getByRole('link', { name: title, exact: true }).click();
  await expect(sheet).toBeHidden();
}

/** What leads to the page directory: Find a page in the bar, or the menu where the bar has no room. */
export const directoryOpener = (page: Page) =>
  width(page) < 480
    ? page.getByRole('button', { name: 'Open menu', exact: true })
    : page.getByRole('button', { name: /Find a page/ });

/** Opens the page directory with a click or the Enter key. Focus lands in its filter. */
export async function openDirectory(page: Page, how: 'click' | 'Enter' = 'click') {
  const opener = directoryOpener(page);
  if (how === 'click') await opener.click();
  else await opener.press('Enter');
  if (width(page) < 480)
    await page
      .getByRole('dialog', { name: 'Menu' })
      .getByRole('button', { name: 'Find a page', exact: true })
      .click();
  await expect(page.getByLabel('Filter pages')).toBeFocused();
}

/** Opens a page through its area and tab. */
export async function openPage(page: Page, title: string) {
  const area = areaOf(title);
  await openArea(page, area.title);
  if (area.tabs[0]?.title === title) return;
  await page
    .getByRole('tablist', { name: area.title + ' views' })
    .getByRole('tab', { name: title, exact: true })
    .click();
}

/** Asserts the frame marks a page as the current one. */
export async function expectCurrent(page: Page, title: string) {
  const area = areaOf(title);
  if (area.tabs.length > 1)
    await expect(
      page
        .getByRole('tablist', { name: area.title + ' views' })
        .getByRole('tab', { name: title, exact: true })
    ).toHaveAttribute('aria-selected', 'true');
  if (wide(page))
    await expect(
      page
        .getByRole('navigation', { name: 'Main', exact: true })
        .getByRole('link', { name: area.title, exact: true })
    ).toHaveAttribute('aria-current', area.tabs[0]?.title === title ? 'page' : 'true');
}
