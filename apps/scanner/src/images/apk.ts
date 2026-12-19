// Alpine package version ordering, from apk-tools' own documentation (doc/apk-package.5.scd):
//   number{.number}...{letter}{_suffix{number}}...{~hash}{-r#}
// Suffix order: alpha, beta, pre, rc, <no suffix>, cvs, svn, git, hg, p.

const SUFFIX_ORDER = ['alpha', 'beta', 'pre', 'rc', '', 'cvs', 'svn', 'git', 'hg', 'p'];

export interface ApkVersion {
  numbers: string[];
  letter: string | null;
  suffixes: { name: string; number: number }[];
  hash: string | null;
  revision: number;
}

const VERSION =
  /^(\d+(?:\.\d+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~([0-9a-f]+))?(?:-r(\d+))?$/;

export function parseApkVersion(text: string): ApkVersion | undefined {
  if (text.length === 0 || text.length > 200) return undefined;
  const match = VERSION.exec(text);
  if (match === null) return undefined;
  const suffixes = [...(match[3] ?? '').matchAll(/_([a-z]+)(\d*)/g)].map((part) => ({
    name: part[1] ?? '',
    number: part[2] === undefined || part[2] === '' ? 0 : Number(part[2]),
  }));
  return {
    numbers: (match[1] ?? '').split('.'),
    letter: match[2] ?? null,
    suffixes,
    hash: match[4] ?? null,
    revision: match[5] === undefined ? 0 : Number(match[5]),
  };
}

const sign = (n: number): number => (n < 0 ? -1 : n > 0 ? 1 : 0);

function compareNumber(a: string, b: string): number {
  const x = a.replace(/^0+/, '');
  const y = b.replace(/^0+/, '');
  if (x.length !== y.length) return x.length < y.length ? -1 : 1;
  return x === y ? 0 : x < y ? -1 : 1;
}

function compareComponent(a: string, b: string, first: boolean): number {
  if (!first && (a.startsWith('0') || b.startsWith('0'))) {
    const x = a.replace(/0+$/, '');
    const y = b.replace(/0+$/, '');
    return x === y ? 0 : x < y ? -1 : 1;
  }
  return compareNumber(a, b);
}

export function compareApk(a: string, b: string): number | undefined {
  const x = parseApkVersion(a);
  const y = parseApkVersion(b);
  if (x === undefined || y === undefined) return undefined;
  const shared = Math.min(x.numbers.length, y.numbers.length);
  for (let k = 0; k < shared; k += 1) {
    const order = compareComponent(x.numbers[k] ?? '0', y.numbers[k] ?? '0', k === 0);
    if (order !== 0) return order;
  }
  if (x.numbers.length !== y.numbers.length) return x.numbers.length < y.numbers.length ? -1 : 1;
  if (x.letter !== y.letter) {
    if (x.letter === null) return -1;
    if (y.letter === null) return 1;
    return x.letter < y.letter ? -1 : 1;
  }
  const suffixes = Math.max(x.suffixes.length, y.suffixes.length);
  for (let k = 0; k < suffixes; k += 1) {
    const s = x.suffixes[k] ?? { name: '', number: 0 };
    const t = y.suffixes[k] ?? { name: '', number: 0 };
    const order = SUFFIX_ORDER.indexOf(s.name) - SUFFIX_ORDER.indexOf(t.name);
    if (order !== 0) return sign(order);
    if (s.number !== t.number) return s.number < t.number ? -1 : 1;
  }
  if (x.revision !== y.revision) return x.revision < y.revision ? -1 : 1;
  if (x.hash !== y.hash) return undefined;
  return 0;
}
