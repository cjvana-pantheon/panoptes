// Debian package version ordering, as Debian Policy section 5.6.12 ("Version") defines it.
// Ubuntu uses the same ordering.

const VERSION = /^(?:(\d+):)?([A-Za-z0-9.+~:-]+?)(?:-([A-Za-z0-9.+~]+))?$/;

export interface DpkgVersion {
  epoch: number;
  upstream: string;
  revision: string;
}

export function parseDpkgVersion(text: string): DpkgVersion | undefined {
  if (text.length === 0 || text.length > 200) return undefined;
  const match = VERSION.exec(text);
  if (match === null) return undefined;
  const upstream = match[2] ?? '';
  if (!/^\d/.test(upstream)) return undefined;
  if (match[1] === undefined && upstream.includes(':')) return undefined;
  return { epoch: Number(match[1] ?? '0'), upstream, revision: match[3] ?? '0' };
}

function weight(char: string | undefined): number {
  if (char === undefined) return 0;
  if (char === '~') return -1;
  if (/[A-Za-z]/.test(char)) return char.charCodeAt(0);
  return char.charCodeAt(0) + 256;
}

function comparePart(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    let first = 0;
    while ((i < a.length && !/\d/.test(a[i] ?? '')) || (j < b.length && !/\d/.test(b[j] ?? ''))) {
      const ac = i < a.length && !/\d/.test(a[i] ?? '') ? a[i] : undefined;
      const bc = j < b.length && !/\d/.test(b[j] ?? '') ? b[j] : undefined;
      const diff = weight(ac) - weight(bc);
      if (diff !== 0) return diff < 0 ? -1 : 1;
      if (ac !== undefined) i += 1;
      if (bc !== undefined) j += 1;
    }
    let an = '';
    let bn = '';
    while (i < a.length && /\d/.test(a[i] ?? '')) an += a[i++] ?? '';
    while (j < b.length && /\d/.test(b[j] ?? '')) bn += b[j++] ?? '';
    an = an.replace(/^0+/, '');
    bn = bn.replace(/^0+/, '');
    if (an.length !== bn.length) first = an.length < bn.length ? -1 : 1;
    else if (an !== bn) first = an < bn ? -1 : 1;
    if (first !== 0) return first;
  }
  return 0;
}

export function compareDpkg(a: string, b: string): number | undefined {
  const x = parseDpkgVersion(a);
  const y = parseDpkgVersion(b);
  if (x === undefined || y === undefined) return undefined;
  if (x.epoch !== y.epoch) return x.epoch < y.epoch ? -1 : 1;
  return comparePart(x.upstream, y.upstream) || comparePart(x.revision, y.revision);
}
