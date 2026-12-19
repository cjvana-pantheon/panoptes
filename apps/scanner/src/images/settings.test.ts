import { describe, expect, it } from 'vitest';
import { readImageSettings } from './settings.js';

describe('readImageSettings', () => {
  it('is off by default, with linux/amd64 and private addresses disallowed', () => {
    expect(readImageSettings({})).toEqual({
      on: false,
      allowPrivate: false,
      platform: { os: 'linux', architecture: 'amd64' },
    });
  });

  it('takes the switches and the local stand-in', () => {
    expect(
      readImageSettings({
        PANOPTES_SCANNER_IMAGES_ENABLED: 'true',
        PANOPTES_SCANNER_IMAGE_REGISTRY_URL: 'http://stand-in:8080',
        PANOPTES_SCANNER_IMAGE_ALLOW_PRIVATE: '1',
        PANOPTES_SCANNER_IMAGE_PLATFORM: 'linux/arm64',
      })
    ).toEqual({
      on: true,
      override: 'http://stand-in:8080',
      allowPrivate: true,
      platform: { os: 'linux', architecture: 'arm64' },
    });
  });

  it('refuses a value it does not know', () => {
    expect(() => readImageSettings({ PANOPTES_SCANNER_IMAGES_ENABLED: 'yes' })).toThrow(
      'PANOPTES_SCANNER_IMAGES_ENABLED'
    );
    expect(() => readImageSettings({ PANOPTES_SCANNER_IMAGE_REGISTRY_URL: 'ftp://x' })).toThrow(
      'PANOPTES_SCANNER_IMAGE_REGISTRY_URL'
    );
    expect(() => readImageSettings({ PANOPTES_SCANNER_IMAGE_PLATFORM: 'windows/amd64' })).toThrow(
      'PANOPTES_SCANNER_IMAGE_PLATFORM'
    );
  });
});
