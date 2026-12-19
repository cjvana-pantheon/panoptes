// The image scan's settings: off by default unless PANOPTES_SCANNER_IMAGES_ENABLED=true, the platform
// an image index is read for (PANOPTES_SCANNER_IMAGE_PLATFORM, linux/amd64 unless set), and two
// switches only local stand-ins and tests set: PANOPTES_SCANNER_IMAGE_REGISTRY_URL and
// PANOPTES_SCANNER_IMAGE_ALLOW_PRIVATE.

import type { Platform } from './registry.js';

export interface ImageSettings {
  on: boolean;
  override?: string;
  allowPrivate: boolean;
  platform: Platform;
}

const PLATFORMS: ReadonlyMap<string, Platform> = new Map([
  ['linux/amd64', { os: 'linux', architecture: 'amd64' }],
  ['linux/arm64', { os: 'linux', architecture: 'arm64' }],
]);

export function readImageSettings(
  env: Readonly<Record<string, string | undefined>>
): ImageSettings {
  const value = (name: string): string | undefined => {
    const raw = env[name];
    return raw === undefined || raw === '' ? undefined : raw;
  };
  const scan = value('PANOPTES_SCANNER_IMAGES_ENABLED') ?? 'false';
  if (scan !== 'true' && scan !== 'false') {
    throw new Error('PANOPTES_SCANNER_IMAGES_ENABLED must be true or false');
  }
  const url = value('PANOPTES_SCANNER_IMAGE_REGISTRY_URL');
  if (url !== undefined && !/^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(url)) {
    throw new Error(
      'PANOPTES_SCANNER_IMAGE_REGISTRY_URL must be an http or https address with no path'
    );
  }
  const platform = PLATFORMS.get(value('PANOPTES_SCANNER_IMAGE_PLATFORM') ?? 'linux/amd64');
  if (platform === undefined) {
    throw new Error('PANOPTES_SCANNER_IMAGE_PLATFORM must be linux/amd64 or linux/arm64');
  }
  const allowPrivateRaw = value('PANOPTES_SCANNER_IMAGE_ALLOW_PRIVATE');
  return {
    on: scan === 'true',
    ...(url === undefined ? {} : { override: url }),
    allowPrivate: allowPrivateRaw === '1' || allowPrivateRaw === 'true',
    platform,
  };
}
