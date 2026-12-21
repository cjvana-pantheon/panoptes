import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

declare const __PANOPTES_VERSION__: string | undefined;

const FALLBACK_VERSION = '1.0.0';

function readManifestVersion(path: string): string | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (
      parsed &&
      typeof parsed === 'object' &&
      'version' in parsed &&
      typeof parsed.version === 'string' &&
      parsed.version.trim().length > 0
    ) {
      return parsed.version.trim();
    }
  } catch {
    // Missing or unreadable manifest falls through to the next candidate.
  }
  return null;
}

/**
 * Resolves the active Panoptes release version from the build-time define (used
 * in bundled Docker images where package.json is omitted) or the workspace
 * manifests during local tsx/Vitest execution, falling back cleanly if absent.
 */
export function resolvePanoptesVersion(
  baseDir: string = dirname(fileURLToPath(import.meta.url)),
  buildVersion: string | undefined = typeof __PANOPTES_VERSION__ === 'string'
    ? __PANOPTES_VERSION__
    : undefined
): string {
  if (typeof buildVersion === 'string' && buildVersion.trim().length > 0) {
    return buildVersion.trim();
  }
  const candidates = [
    resolve(baseDir, '..', '..', '..', 'package.json'),
    resolve(baseDir, '..', 'package.json'),
    resolve(baseDir, '..', '..', 'package.json'),
  ];
  for (const candidate of candidates) {
    const version = readManifestVersion(candidate);
    if (version !== null) return version;
  }
  return FALLBACK_VERSION;
}

export const PANOPTES_SERVER_NAME = 'panoptes';
export const PANOPTES_VERSION = resolvePanoptesVersion();
