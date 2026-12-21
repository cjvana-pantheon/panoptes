// Safe, non-secret installation identity resolver for reports, exports, and desk headers.
// Reads only PANOPTES_INSTANCE_NAME and PANOPTES_PUBLIC_URL (stripping credentials/paths/queries).
import { z } from 'zod';

export const DEFAULT_INSTALLATION_NAME = 'Panoptes';
const MAX_INSTANCE_NAME = 48;

export const installationIdentitySchema = z.object({
  instance_name: z.string(),
  public_origin: z.string().nullable(),
  host: z.string().nullable(),
});

export type InstallationIdentity = z.output<typeof installationIdentitySchema>;

function sanitizeName(raw: string | undefined): string {
  if (typeof raw !== 'string') return DEFAULT_INSTALLATION_NAME;
  const cleaned = raw
    .replace(/[\p{Cc}\p{Cf}]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, MAX_INSTANCE_NAME) : DEFAULT_INSTALLATION_NAME;
}

function sanitizePublicOrigin(raw: string | undefined): {
  public_origin: string | null;
  host: string | null;
} {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return { public_origin: null, host: null };
  }
  const parsed = URL.parse(raw.trim());
  if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
    return { public_origin: null, host: null };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { public_origin: null, host: null };
  }
  const host = parsed.host.toLowerCase();
  if (!host || host.length > 255) {
    return { public_origin: null, host: null };
  }
  return {
    public_origin: `${parsed.protocol}//${host}`,
    host,
  };
}

/**
 * Resolves safe installation identity metadata from environment settings.
 * Never reads or returns secrets, tokens, credentials, query strings, or database URLs.
 */
export function resolveInstallationIdentity(
  env?: Readonly<Record<string, string | undefined>>
): InstallationIdentity {
  const source = env ?? process.env;
  const instance_name = sanitizeName(source.PANOPTES_INSTANCE_NAME);
  const { public_origin, host } = sanitizePublicOrigin(source.PANOPTES_PUBLIC_URL);
  return { instance_name, public_origin, host };
}

/** Concise ASCII label combining instance name and public host when available. */
export function formatInstallationLabel(identity: InstallationIdentity): string {
  const name = identity.instance_name || DEFAULT_INSTALLATION_NAME;
  if (identity.host) {
    return `${name} (${identity.host})`;
  }
  return name;
}
