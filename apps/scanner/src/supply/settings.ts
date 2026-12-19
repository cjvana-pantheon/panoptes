// The supply check's settings, read once at scanner start: off unless
// PANOPTES_SCANNER_SUPPLY_ENABLED=true, registry URLs (upstream by default; local stand-in for tests),
// age under which a new version is flagged, and optional operator contact for the User-Agent.

import { DEFAULT_REGISTRY_URLS, type RegistryUrls } from './registry.js';

export interface SupplySettings {
  on: boolean;
  urls: RegistryUrls;
  contact: string | undefined;
  newDays: number;
}

type Env = Readonly<Record<string, string | undefined>>;

function value(env: Env, name: string): string | undefined {
  const raw = env[name];
  return raw === undefined || raw === '' ? undefined : raw;
}

function registryUrl(env: Env, name: string, fallback: string): string {
  const raw = value(env, name);
  if (raw === undefined) return fallback;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${name} must be an https URL`);
  }
  const local =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    !parsed.hostname.includes('.');
  if (
    (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && local)) ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new Error(`${name} must be an https URL with no credentials, query or fragment`);
  }
  return (parsed.origin + parsed.pathname).replace(/\/+$/, '');
}

export function readSupplySettings(env: Env): SupplySettings {
  const switched = value(env, 'PANOPTES_SCANNER_SUPPLY_ENABLED') ?? 'false';
  if (switched !== 'true' && switched !== 'false') {
    throw new Error('PANOPTES_SCANNER_SUPPLY_ENABLED must be true or false');
  }
  const daysText = value(env, 'PANOPTES_SCANNER_SUPPLY_NEW_DAYS') ?? '7';
  const days = Number(daysText);
  if (!/^[0-9]{1,2}$/.test(daysText) || days < 1 || days > 90) {
    throw new Error('PANOPTES_SCANNER_SUPPLY_NEW_DAYS must be a whole number of days from 1 to 90');
  }
  const contact = value(env, 'PANOPTES_SCANNER_REGISTRY_CONTACT');
  if (contact !== undefined && !/^[ -~]{1,200}$/.test(contact)) {
    throw new Error('PANOPTES_SCANNER_REGISTRY_CONTACT must be at most 200 printable characters');
  }
  return {
    on: switched === 'true',
    urls: {
      npm: registryUrl(env, 'PANOPTES_SCANNER_NPM_REGISTRY_URL', DEFAULT_REGISTRY_URLS.npm),
      crates: registryUrl(env, 'PANOPTES_SCANNER_CRATES_URL', DEFAULT_REGISTRY_URLS.crates),
      pypi: registryUrl(env, 'PANOPTES_SCANNER_PYPI_URL', DEFAULT_REGISTRY_URLS.pypi),
    },
    contact,
    newDays: days,
  };
}
