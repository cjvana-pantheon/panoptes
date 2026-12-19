// What an image's files say about its operating system and packages: os-release, the dpkg status
// database of Debian and Ubuntu (including distroless status.d) and Alpine's apk installed db.

export interface OsRelease {
  id: string | null;
  versionId: string | null;
}

export interface OsPackage {
  name: string;
  version: string;
  /** The source package (dpkg `Source:`, apk `o:`), the package itself when none is named. */
  source: string;
  sourceVersion: string;
}

export type PackageFamily = 'dpkg' | 'apk';

export function wantedFile(path: string): number {
  if (path === 'etc/os-release' || path === 'usr/lib/os-release') return 64 * 1024;
  if (path === 'var/lib/dpkg/status' || path === 'lib/apk/db/installed') return 64 * 1024 * 1024;
  if (/^var\/lib\/dpkg\/status\.d\/[^/]+$/.test(path) && !path.endsWith('.md5sums')) {
    return 1024 * 1024;
  }
  return 0;
}

export function parseOsRelease(text: string): OsRelease {
  const fields = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const match = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (match === null) continue;
    fields.set(match[1] ?? '', (match[2] ?? '').replace(/^["']|["']$/g, ''));
  }
  return {
    id: fields.get('ID')?.toLowerCase() ?? null,
    versionId: fields.get('VERSION_ID') ?? null,
  };
}

export function osvEcosystemOf(
  os: OsRelease
): { ecosystem: string; family: PackageFamily } | undefined {
  const version = os.versionId;
  if (version === null) return undefined;
  if (os.id === 'debian' && /^\d{1,2}$/.test(version)) {
    return { ecosystem: `Debian:${version}`, family: 'dpkg' };
  }
  if (os.id === 'ubuntu' && /^\d{2}\.\d{2}$/.test(version)) {
    const [year = '', month = ''] = version.split('.');
    const lts = month === '04' && Number(year) % 2 === 0;
    return { ecosystem: `Ubuntu:${version}${lts ? ':LTS' : ''}`, family: 'dpkg' };
  }
  if (os.id === 'alpine') {
    const branch = /^(\d+\.\d+)(?:[._-][A-Za-z0-9._-]+)?$/.exec(version)?.[1];
    if (branch !== undefined) return { ecosystem: `Alpine:v${branch}`, family: 'apk' };
  }
  return undefined;
}

function paragraphs(text: string, separator: RegExp): Map<string, string>[] {
  return text
    .split(separator)
    .map((block) => {
      const fields = new Map<string, string>();
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith(' ') || line.startsWith('\t')) continue;
        const colon = line.indexOf(':');
        if (colon <= 0) continue;
        fields.set(line.slice(0, colon), line.slice(colon + 1).trim());
      }
      return fields;
    })
    .filter((fields) => fields.size > 0);
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,200}$/;
const VERSION = /^[A-Za-z0-9.+~:_-]{1,200}$/;

export function parseDpkgStatus(text: string, requireInstalled: boolean): OsPackage[] {
  const found: OsPackage[] = [];
  for (const fields of paragraphs(text, /\r?\n\r?\n/)) {
    const name = fields.get('Package') ?? '';
    const version = fields.get('Version') ?? '';
    if (!NAME.test(name) || !VERSION.test(version)) continue;
    if (requireInstalled && fields.get('Status') !== 'install ok installed') continue;
    const source = /^([A-Za-z0-9][A-Za-z0-9.+_-]*)(?:\s+\(([^)]+)\))?$/.exec(
      fields.get('Source') ?? ''
    );
    const sourceName = source?.[1] ?? name;
    const sourceVersion = source?.[2] ?? version;
    if (!NAME.test(sourceName) || !VERSION.test(sourceVersion)) continue;
    found.push({ name, version, source: sourceName, sourceVersion });
  }
  return found;
}

export function parseApkInstalled(text: string): OsPackage[] {
  const found: OsPackage[] = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const fields = new Map<string, string>();
    for (const line of block.split(/\r?\n/)) {
      if (line.length > 2 && line[1] === ':') fields.set(line[0] ?? '', line.slice(2));
    }
    const name = fields.get('P') ?? '';
    const version = fields.get('V') ?? '';
    if (!NAME.test(name) || !VERSION.test(version)) continue;
    const origin = fields.get('o') ?? name;
    found.push({
      name,
      version,
      source: NAME.test(origin) ? origin : name,
      sourceVersion: version,
    });
  }
  return found;
}
