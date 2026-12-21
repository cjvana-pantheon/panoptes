// Panoptes geometric sentinel emblem and configurable installation identity helpers.
// Matches brand/panoptes-mark.svg (64x64 integer grid, chamfered octagon, iris, watchful #ff6b35 pupil)
// and docs/BRAND_GUIDE.md lockup rules.
import type { ReactNode } from 'react';

export const DEFAULT_INSTANCE_NAME = 'Panoptes';
const MAX_INSTANCE_NAME = 48;
const MAX_HOST_LENGTH = 128;

declare const __PANOPTES_INSTANCE_NAME__: string | undefined;

export interface InstallationIdentityInfo {
  readonly instanceName: string;
  readonly customTag: string | null;
  readonly host: string | null;
  readonly publicOrigin: string | null;
  readonly badgeText: string;
  readonly summary: string;
}

/** Normalizes a candidate instance label, falling back cleanly to "Panoptes". */
export function resolveInstanceName(metaContent?: string | null, envName?: string | null): string {
  for (const candidate of [metaContent, envName]) {
    if (typeof candidate !== 'string') continue;
    const cleaned = candidate.replace(/[\r\n\t]+/g, ' ').trim();
    if (cleaned.length > 0) return cleaned.slice(0, MAX_INSTANCE_NAME);
  }
  return DEFAULT_INSTANCE_NAME;
}

/** Resolves a safe host label from <meta name="panoptes-public-origin"> or window.location.host. */
export function resolveInstallationHost(
  metaOrigin?: string | null,
  locationHost?: string | null
): { publicOrigin: string | null; host: string | null } {
  if (typeof metaOrigin === 'string' && metaOrigin.trim() !== '') {
    const parsed = URL.parse(metaOrigin.trim());
    if (
      parsed &&
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.username === '' &&
      parsed.password === '' &&
      parsed.host
    ) {
      const host = parsed.host.toLowerCase().slice(0, MAX_HOST_LENGTH);
      return { publicOrigin: `${parsed.protocol}//${host}`, host };
    }
  }
  if (typeof locationHost === 'string' && locationHost.trim() !== '') {
    const cleaned = locationHost
      .replace(/[\r\n\t\s]+/g, '')
      .toLowerCase()
      .slice(0, MAX_HOST_LENGTH);
    if (cleaned && !cleaned.includes('@') && !cleaned.includes('/') && !cleaned.includes('?')) {
      return { publicOrigin: null, host: cleaned };
    }
  }
  return { publicOrigin: null, host: null };
}

/** Reads the optional instance label from <meta name="panoptes-instance-name"> or build env. */
export function getInstanceName(): string {
  const metaContent =
    typeof document !== 'undefined'
      ? document.head
          ?.querySelector<HTMLMetaElement>('meta[name="panoptes-instance-name"]')
          ?.getAttribute('content')
      : null;
  const envName =
    typeof __PANOPTES_INSTANCE_NAME__ === 'string' ? __PANOPTES_INSTANCE_NAME__ : null;
  return resolveInstanceName(metaContent, envName);
}

/** Returns the secondary context tag when a custom instance label differs from "Panoptes". */
export function customInstanceTag(instanceName: string): string | null {
  const trimmed = instanceName.trim();
  if (!trimmed || trimmed.toLowerCase() === DEFAULT_INSTANCE_NAME.toLowerCase()) return null;
  return trimmed;
}

/** Builds normalized installation identity from meta tags, build env, and browser location. */
export function buildInstallationIdentity(options: {
  metaName?: string | null | undefined;
  envName?: string | null | undefined;
  metaOrigin?: string | null | undefined;
  locationHost?: string | null | undefined;
}): InstallationIdentityInfo {
  const instanceName = resolveInstanceName(options.metaName, options.envName);
  const customTag = customInstanceTag(instanceName);
  const { publicOrigin, host } = resolveInstallationHost(options.metaOrigin, options.locationHost);
  const summary = host ? `${instanceName} (${host})` : instanceName;
  const badgeText =
    customTag && host ? `${customTag} @ ${host}` : (customTag ?? host ?? instanceName);
  return {
    instanceName,
    customTag,
    host,
    publicOrigin,
    badgeText,
    summary,
  };
}

/** Reads the active installation identity (instance name + host) for shell headers and exports. */
export function getInstallationIdentity(): InstallationIdentityInfo {
  const metaName =
    typeof document !== 'undefined'
      ? document.head
          ?.querySelector<HTMLMetaElement>('meta[name="panoptes-instance-name"]')
          ?.getAttribute('content')
      : null;
  const metaOrigin =
    typeof document !== 'undefined'
      ? document.head
          ?.querySelector<HTMLMetaElement>('meta[name="panoptes-public-origin"]')
          ?.getAttribute('content')
      : null;
  const envName =
    typeof __PANOPTES_INSTANCE_NAME__ === 'string' ? __PANOPTES_INSTANCE_NAME__ : null;
  const locationHost = typeof window !== 'undefined' ? window.location.host : null;
  return buildInstallationIdentity({ metaName, envName, metaOrigin, locationHost });
}

/** Persistent shell badge displaying installation name and host to prevent multi-desk mixups. */
export function InstallationIdentityBadge({
  identity,
}: {
  identity?: InstallationIdentityInfo;
}): ReactNode {
  const info = identity ?? getInstallationIdentity();
  return (
    <span
      className="panoptes-install-badge ph-no-capture"
      data-installation-identity="true"
      title={`Signed-in installation: ${info.summary}`}
      aria-label={`Installation ${info.summary}`}
    >
      <span className="panoptes-install-dot" aria-hidden="true" />
      <span className="panoptes-install-text">{info.badgeText}</span>
    </span>
  );
}

/**
 * Inline geometric Panoptes sentinel emblem matching brand/panoptes-mark.svg.
 * Uses currentColor for structural strokes and var(--signal) for the watchful pupil so it adapts
 * cleanly to dark ink, warm paper print, and forced-colors: active high-contrast mode.
 */
export function PanoptesMark({
  size = 20,
  className = '',
  decorative = true,
}: {
  size?: number;
  className?: string;
  decorative?: boolean;
}): ReactNode {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      aria-hidden={decorative ? 'true' : undefined}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : 'Panoptes sentinel mark'}
      className={`panoptes-sentinel-mark shrink-0 ${className}`.trim()}
    >
      <polygon
        points="19,5 45,5 59,19 59,45 45,59 19,59 5,45 5,19"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="miter"
      />
      <line
        x1="32"
        y1="5"
        x2="32"
        y2="12"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinecap="butt"
      />
      <line
        x1="32"
        y1="52"
        x2="32"
        y2="59"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinecap="butt"
      />
      <path
        d="M 12 32 C 18 15 46 15 52 32 C 46 49 18 49 12 32 Z"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="32" r="9.5" stroke="currentColor" strokeWidth="3" />
      <circle cx="32" cy="32" r="4.5" className="panoptes-pupil" fill="var(--signal)" />
    </svg>
  );
}
