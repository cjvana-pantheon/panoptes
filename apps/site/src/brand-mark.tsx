// Panoptes geometric sentinel emblem and configurable instance label helpers.
// Matches brand/panoptes-mark.svg (64x64 integer grid, chamfered octagon, iris, watchful #ff6b35 pupil)
// and docs/BRAND_GUIDE.md lockup rules.
import type { ReactNode } from 'react';

export const DEFAULT_INSTANCE_NAME = 'Panoptes';
const MAX_INSTANCE_NAME = 48;

declare const __PANOPTES_INSTANCE_NAME__: string | undefined;

/** Normalizes a candidate instance label, falling back cleanly to "Panoptes". */
export function resolveInstanceName(metaContent?: string | null, envName?: string | null): string {
  for (const candidate of [metaContent, envName]) {
    if (typeof candidate !== 'string') continue;
    const cleaned = candidate.replace(/[\r\n\t]+/g, ' ').trim();
    if (cleaned.length > 0) return cleaned.slice(0, MAX_INSTANCE_NAME);
  }
  return DEFAULT_INSTANCE_NAME;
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
