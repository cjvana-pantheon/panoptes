import { describe, expect, it } from 'vitest';
import { readSupplySettings } from './settings.js';

describe('readSupplySettings', () => {
  it('reads the defaults: off by default, public registries, seven days', () => {
    expect(readSupplySettings({})).toEqual({
      on: false,
      urls: {
        npm: 'https://registry.npmjs.org',
        crates: 'https://crates.io',
        pypi: 'https://pypi.org',
      },
      contact: undefined,
      newDays: 7,
    });
  });

  it('takes each setting, and an empty value as unset', () => {
    expect(
      readSupplySettings({
        PANOPTES_SCANNER_SUPPLY_ENABLED: 'true',
        PANOPTES_SCANNER_NPM_REGISTRY_URL: 'http://stand-in:8080/npm',
        PANOPTES_SCANNER_CRATES_URL: '',
        PANOPTES_SCANNER_PYPI_URL: 'http://stand-in:8080/pypi',
        PANOPTES_SCANNER_REGISTRY_CONTACT: 'security@example.com',
        PANOPTES_SCANNER_SUPPLY_NEW_DAYS: '3',
      })
    ).toEqual({
      on: true,
      urls: {
        npm: 'http://stand-in:8080/npm',
        crates: 'https://crates.io',
        pypi: 'http://stand-in:8080/pypi',
      },
      contact: 'security@example.com',
      newDays: 3,
    });
  });

  it('refuses a switch, URL, contact, or day count it cannot read', () => {
    expect(() => readSupplySettings({ PANOPTES_SCANNER_SUPPLY_ENABLED: 'maybe' })).toThrow(
      'PANOPTES_SCANNER_SUPPLY_ENABLED must be true or false'
    );
    expect(() => readSupplySettings({ PANOPTES_SCANNER_SUPPLY_NEW_DAYS: '0' })).toThrow(
      'PANOPTES_SCANNER_SUPPLY_NEW_DAYS must be a whole number of days from 1 to 90'
    );
    expect(() =>
      readSupplySettings({ PANOPTES_SCANNER_REGISTRY_CONTACT: 'a'.repeat(201) })
    ).toThrow('PANOPTES_SCANNER_REGISTRY_CONTACT must be at most 200 printable characters');
    expect(() =>
      readSupplySettings({ PANOPTES_SCANNER_NPM_REGISTRY_URL: 'https://user:pass@npm.example' })
    ).toThrow(/PANOPTES_SCANNER_NPM_REGISTRY_URL/);
    expect(() =>
      readSupplySettings({ PANOPTES_SCANNER_CRATES_URL: 'http://crates.example.com' })
    ).toThrow(/PANOPTES_SCANNER_CRATES_URL/);
  });
});
