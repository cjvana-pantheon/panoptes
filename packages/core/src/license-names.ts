// License names: an SPDX expression parser, the aliases registries and people write for SPDX
// identifiers, and the six license tiers. No text is permissive unless every part of it is a known
// permissive name; anything else is `unknown`, or the strictest restricted license it mentions.

export const LICENSE_TIERS = [
  'permissive',
  'weak_copyleft',
  'strong_copyleft',
  'network_copyleft',
  'prohibited',
  'unknown',
] as const;
export type LicenseTier = (typeof LICENSE_TIERS)[number];

export const TIER_RISK_ORDER: Readonly<Record<LicenseTier, number>> = Object.freeze({
  permissive: 0,
  weak_copyleft: 1,
  strong_copyleft: 2,
  unknown: 3,
  network_copyleft: 4,
  prohibited: 5,
});

/**
 * A parsed license: an SPDX id (canonical where an alias or a deprecated form was written), text
 * that names no id, or a combination. Text is '' where nothing was named at all.
 */
export type LicenseNode =
  | {
      readonly kind: 'id';
      readonly id: string;
      readonly exception: string | null;
      /** The id as it was written, before aliases. */
      readonly written: string;
      /** For a LicenseRef here or in the exception, what its document says it stands for. */
      readonly means?: readonly string[];
    }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'and' | 'or'; readonly parts: readonly LicenseNode[] };

export type LicenseLeaf = Extract<LicenseNode, { kind: 'id' | 'text' }>;

const MAX_EXPRESSION_LENGTH = 16_384;
const MAX_TOKENS = 2_048;
const MAX_DEPTH = 64;
/** Restricted names are still looked for in longer text, up to this many characters of it. */
const MAX_PROSE_LENGTH = 65_536;
const SPDX_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/;
const SPDX_REF_RE = /^(?:DocumentRef-[A-Za-z0-9.-]{1,96}:)?LicenseRef-[A-Za-z0-9.+-]{1,160}$/i;

const ids = (text: string): readonly string[] => text.trim().split(/\s+/);

const TIER_IDS: Readonly<Record<Exclude<LicenseTier, 'unknown'>, readonly string[]>> = {
  permissive: ids(`
    0BSD AAL AFL-1.1 AFL-1.2 AFL-2.0 AFL-2.1 AFL-3.0 Apache-1.0 Apache-1.1 Apache-2.0
    Artistic-1.0 Artistic-1.0-cl8 Artistic-1.0-Perl Artistic-2.0 Beerware Bitstream-Vera
    BlueOak-1.0.0 BSD-1-Clause BSD-2-Clause BSD-2-Clause-Darwin BSD-2-Clause-first-lines
    BSD-2-Clause-FreeBSD BSD-2-Clause-NetBSD BSD-2-Clause-Patent BSD-2-Clause-Views BSD-3-Clause
    BSD-3-Clause-acpica BSD-3-Clause-Attribution BSD-3-Clause-Clear BSD-3-Clause-flex
    BSD-3-Clause-HP BSD-3-Clause-LBNL BSD-3-Clause-Modification BSD-3-Clause-No-Nuclear-Warranty
    BSD-3-Clause-Open-MPI BSD-3-Clause-Sun BSD-4-Clause BSD-4-Clause-Shortened BSD-4-Clause-UC
    BSD-4.3RENO BSD-4.3TAHOE BSD-Source-Code BSL-1.0 bzip2-1.0.5
    bzip2-1.0.6 CECILL-B CC0-1.0 CC-BY-1.0 CC-BY-2.0 CC-BY-2.5 CC-BY-3.0 CC-BY-4.0 CNRI-Python curl
    ECL-1.0 ECL-2.0 EFL-1.0 EFL-2.0 Entessa Fair FSFAP FSFUL FSFULLR FTL HPND
    HPND-sell-variant ICU IJG ImageMagick Info-ZIP ISC JasPer-2.0 Libpng libpng-2.0
    libtiff MirOS MIT MIT-0 MIT-advertising MIT-CMU MIT-enna MIT-feh MIT-Modern-Variant
    MIT-open-group MIT-Wu MS-PL MTLL MulanPSL-1.0 MulanPSL-2.0 NAIST-2003 Naumen NCSA Net-SNMP
    NTP NTP-0 OLDAP-2.8 OML OpenSSL PDDL-1.0 PHP-3.0 PHP-3.01 PostgreSQL PSF-2.0 Python-2.0
    Python-2.0.1 Ruby SAX-PD SGI-B-2.0 SMLNJ SSH-OpenSSH SSH-short StandardML-NJ TCL
    TU-Berlin-1.0 TU-Berlin-2.0 Unicode-3.0 Unicode-DFS-2015 Unicode-DFS-2016 Unlicense
    UPL-1.0 W3C W3C-19980720 W3C-20150513 Wsuipa WTFPL X11 Xnet XFree86-1.1 Zend-2.0 Zlib
    zlib-acknowledgement ZPL-1.1 ZPL-2.0 ZPL-2.1`),
  weak_copyleft: ids(`
    APSL-1.0 APSL-1.1 APSL-1.2 APSL-2.0 CC-BY-SA-1.0 CC-BY-SA-2.0 CC-BY-SA-2.5 CC-BY-SA-3.0
    CC-BY-SA-4.0 CDDL-1.0 CDDL-1.1 CDLA-Sharing-1.0 CECILL-C CERN-OHL-W-2.0 CPL-1.0
    CUA-OPL-1.0 EPL-1.0 EPL-2.0 ErlPL-1.1 IPL-1.0 LGPLLR LPL-1.0 LPL-1.02 MPL-1.0 MPL-1.1
    MPL-2.0 MPL-2.0-no-copyleft-exception MS-RL NPL-1.0 NPL-1.1 ODbL-1.0 OFL-1.0 OFL-1.0-RFN
    OFL-1.0-no-RFN OFL-1.1 OFL-1.1-RFN OFL-1.1-no-RFN SISSL SPL-1.0`),
  strong_copyleft: ids(`
    CECILL-1.0 CECILL-1.1 CECILL-2.0 CECILL-2.1 CERN-OHL-S-2.0 EUPL-1.0 EUPL-1.1 EUPL-1.2
    GPL-CC-1.0 OSL-1.0 OSL-1.1 OSL-2.0 OSL-2.1 OSL-3.0 Parity-6.0.0 Parity-7.0.0 QPL-1.0
    Sleepycat Watcom-1.0`),
  network_copyleft: ids('CPAL-1.0 RPL-1.1 RPL-1.5 RPSL-1.0'),
  prohibited: ids(`
    BUSL-1.1 Commons-Clause Elastic-2.0 FSL-1.1-ALv2 FSL-1.1-MIT Hippocratic-2.1 JSON PROPRIETARY
    SSPL-1.0 UNLICENSED`),
};

interface KnownId {
  readonly id: string;
  readonly tier: LicenseTier;
}

const KNOWN_IDS: ReadonlyMap<string, KnownId> = new Map(
  (Object.entries(TIER_IDS) as [LicenseTier, readonly string[]][]).flatMap(([tier, list]) =>
    list.map((id) => [id.toLowerCase(), { id, tier }] as const)
  )
);

const PATTERN_TIERS: readonly (readonly [RegExp, LicenseTier])[] = [
  [
    /^(?:CC-BY-NC(?:-(?:SA|ND))?-\d|PolyForm-|FSL-1\.|BUSL-|SSPL(?:-|$)|Elastic(?:-|$))/i,
    'prohibited',
  ],
  [/^(?:AGPL|CPAL)(?:-|$)/i, 'network_copyleft'],
  [/^(?:GPL|EUPL|OSL|GFDL)(?:-|$)/i, 'strong_copyleft'],
  [/^(?:LGPL|MPL|EPL|CDDL)(?:-|$)/i, 'weak_copyleft'],
];

/** Exceptions that let code under other terms link to, or be generated by, GPL code. */
const LINKING_EXCEPTION_RE =
  /^(?:Classpath-exception-2\.0|GCC-exception-(?:2\.0|3\.1)|Autoconf-exception-(?:2\.0|3\.0)|Bison-exception-2\.2|Libtool-exception|Font-exception-2\.0|Linux-syscall-note|LLVM-exception)$/i;

const GNU_ID_RE =
  /^(AGPL|LGPL|GPL|GFDL)-(\d+(?:\.\d+)*)(?:-((?:no-)?invariants))?(?:-(only|or-later))?(\+)?$/i;

/** GNU ids whose name carries its exception, deprecated by SPDX in favour of WITH. */
const DEPRECATED_GPL_WITH: ReadonlyMap<string, readonly [string, string]> = new Map([
  ['gpl-2.0-with-autoconf-exception', ['GPL-2.0-only', 'Autoconf-exception-2.0']],
  ['gpl-2.0-with-bison-exception', ['GPL-2.0-only', 'Bison-exception-2.2']],
  ['gpl-2.0-with-classpath-exception', ['GPL-2.0-only', 'Classpath-exception-2.0']],
  ['gpl-2.0-with-font-exception', ['GPL-2.0-only', 'Font-exception-2.0']],
  ['gpl-2.0-with-gcc-exception', ['GPL-2.0-only', 'GCC-exception-2.0']],
  ['gpl-3.0-with-autoconf-exception', ['GPL-3.0-only', 'Autoconf-exception-3.0']],
  ['gpl-3.0-with-gcc-exception', ['GPL-3.0-only', 'GCC-exception-3.1']],
]);

const versionOf = (digits: string): string => (digits.includes('.') ? digits : `${digits}.0`);

function idNode(
  id: string,
  written: string,
  exception: string | null = null
): Extract<LicenseNode, { kind: 'id' }> {
  return { kind: 'id', id, exception, written };
}

/**
 * The canonical form of an SPDX id with a tier of its own, or null. A trailing `+` means -or-later
 * for the GNU family; elsewhere it is dropped, because later versions are of the same tier.
 */
function listedId(word: string): string | null {
  const gnu = GNU_ID_RE.exec(word);
  if (gnu !== null) {
    const later = gnu[5] === '+' || gnu[4]?.toLowerCase() === 'or-later';
    const middle = gnu[3] === undefined ? '' : `-${gnu[3].toLowerCase()}`;
    return `${gnu[1]!.toUpperCase()}-${versionOf(gnu[2]!)}${middle}-${later ? 'or-later' : 'only'}`;
  }
  const bare = word.endsWith('+') ? word.slice(0, -1) : word;
  return KNOWN_IDS.get(bare.toLowerCase())?.id ?? null;
}

/** An id of a family this module knows, at a version it doesn't ("MPL-9.0", "CC-BY-NC-2.5"). */
function familyLikeId(word: string): string | null {
  const bare = word.endsWith('+') ? word.slice(0, -1) : word;
  return /\d/.test(bare) && PATTERN_TIERS.some(([pattern]) => pattern.test(bare)) ? bare : null;
}

interface Family {
  readonly id: string;
  /** The words that name it, any one of which is enough; two words must both be present. */
  readonly names: readonly (readonly string[])[];
  readonly words: readonly string[];
  readonly gnu?: true;
}

const FAMILIES: readonly Family[] = [
  {
    id: 'AGPL',
    names: [['agpl'], ['affero', 'public'], ['affero', 'gpl']],
    words: ['gnu', 'affero', 'general', 'public', 'license', 'agpl', 'gpl'],
    gnu: true,
  },
  {
    id: 'LGPL',
    names: [['lgpl'], ['lesser', 'public'], ['library', 'public'], ['lesser', 'gpl']],
    words: ['gnu', 'lesser', 'library', 'general', 'public', 'license', 'lgpl', 'gpl'],
    gnu: true,
  },
  {
    id: 'GPL',
    names: [['gpl'], ['general', 'public']],
    words: ['gnu', 'general', 'public', 'license', 'gpl'],
    gnu: true,
  },
  {
    id: 'MPL',
    names: [['mpl'], ['mozilla', 'public']],
    words: ['mozilla', 'public', 'license', 'mpl'],
  },
  {
    id: 'EPL',
    names: [['epl'], ['eclipse', 'public']],
    words: ['eclipse', 'public', 'license', 'epl'],
  },
  {
    id: 'EUPL',
    names: [['eupl'], ['european', 'union']],
    words: ['european', 'union', 'public', 'license', 'eupl'],
  },
  {
    id: 'CDDL',
    names: [['cddl'], ['development', 'distribution']],
    words: ['common', 'development', 'and', 'distribution', 'license', 'cddl'],
  },
  {
    id: 'OSL',
    names: [['osl'], ['open', 'software']],
    words: ['open', 'software', 'license', 'osl'],
  },
  {
    id: 'SSPL',
    names: [['sspl'], ['server', 'side']],
    words: ['mongodb', 'server', 'side', 'public', 'license', 'sspl'],
  },
  {
    id: 'BUSL',
    names: [['busl'], ['business', 'source']],
    words: ['business', 'source', 'license', 'busl', 'bsl'],
  },
  { id: 'Elastic', names: [['elastic']], words: ['elastic', 'license'] },
  {
    id: 'Apache',
    names: [['apache'], ['asl']],
    words: ['apache', 'software', 'foundation', 'license', 'asl'],
  },
];
const FAMILY_FILLER = new Set([
  'the',
  'v',
  'version',
  'only',
  'or',
  'later',
  'newer',
  'any',
  'inc',
]);
// The names of the AGPL and the LGPL hold the GPL's, so a mention of the GPL itself is one that is
// left when theirs are taken out.
const GPL_RELATIVE_RE =
  /\b(?:affero|lesser|library)(?: (?:or|and) (?:lesser|library))?(?: gnu)?(?: general public| public| gpl)\b/g;
const PLAIN_GPL_RE = /\b(?:gpl|general public)\b/;
/** The version a family has when its name carries none, where only one is in use. */
const ONLY_VERSION: Readonly<Record<string, string>> = {
  Apache: '2.0',
  BUSL: '1.1',
  Elastic: '2.0',
  SSPL: '1.0',
};

/**
 * Reads a name made only of one family's words and one version ("GNU GPL v3 or later", "GPLv2+",
 * "Apache License, Version 2.0"). A family named with no version keeps the bare family as its id.
 */
function familyId(key: string): string | null {
  const spaced = key.replace(/([a-z])v(?=\d)/g, '$1 v');
  const tokens = spaced.match(/[a-z]+|\d+(?:\.\d+)*|\+|>=|[^\sa-z\d+().,:_"'-]/g) ?? [];
  const words = new Set<string>();
  const versions = new Set<string>();
  let later = false;
  for (const token of tokens) {
    if (token === '+' || token === '>=' || token === 'later' || token === 'newer') later = true;
    else if (/^\d/.test(token)) versions.add(versionOf(token.replace(/(\.0)\.0$/, '$1')));
    else words.add(token);
  }
  if (versions.size > 1) return null;
  const family = FAMILIES.find((candidate) =>
    candidate.names.some((name) => name.every((word) => words.has(word)))
  );
  if (family === undefined) return null;
  for (const word of words) {
    if (!family.words.includes(word) && !FAMILY_FILLER.has(word)) return null;
  }
  // "GPLv3, LGPLv3" names two licenses.
  if (
    (family.id === 'AGPL' || family.id === 'LGPL') &&
    PLAIN_GPL_RE.test(tokens.join(' ').replace(GPL_RELATIVE_RE, ' '))
  ) {
    return null;
  }
  const version = [...versions][0] ?? ONLY_VERSION[family.id];
  if (version === undefined) return family.id;
  if (family.gnu) return `${family.id}-${version}-${later ? 'or-later' : 'only'}`;
  const id = `${family.id}-${version}`;
  return listedId(id) ?? familyLikeId(id);
}

const NAME_ALIASES: ReadonlyMap<string, string> = new Map(
  Object.entries({
    'academic free license': 'AFL-3.0',
    'academic free license (afl)': 'AFL-3.0',
    afl: 'AFL-3.0',
    'artistic license': 'Artistic-1.0',
    'artistic license 2.0': 'Artistic-2.0',
    'boost software license 1.0': 'BSL-1.0',
    'boost software license 1.0 (bsl-1.0)': 'BSL-1.0',
    'boost software license': 'BSL-1.0',
    'bsl 1.0': 'BSL-1.0',
    'bsl 1.1': 'BUSL-1.1',
    'bsl-1.1': 'BUSL-1.1',
    bsd: 'BSD-3-Clause',
    'bsd license': 'BSD-3-Clause',
    'bsd-like': 'BSD-3-Clause',
    'bsd-style': 'BSD-3-Clause',
    'new bsd': 'BSD-3-Clause',
    'new bsd license': 'BSD-3-Clause',
    'modified bsd': 'BSD-3-Clause',
    'modified bsd license': 'BSD-3-Clause',
    'revised bsd': 'BSD-3-Clause',
    'revised bsd license': 'BSD-3-Clause',
    'bsd 3-clause': 'BSD-3-Clause',
    'bsd 3 clause': 'BSD-3-Clause',
    'bsd 3-clause license': 'BSD-3-Clause',
    'bsd-3': 'BSD-3-Clause',
    bsd3: 'BSD-3-Clause',
    '3-clause bsd': 'BSD-3-Clause',
    '3-clause bsd license': 'BSD-3-Clause',
    'bsd 2-clause': 'BSD-2-Clause',
    'bsd 2 clause': 'BSD-2-Clause',
    'bsd 2-clause license': 'BSD-2-Clause',
    'bsd-2': 'BSD-2-Clause',
    bsd2: 'BSD-2-Clause',
    '2-clause bsd': 'BSD-2-Clause',
    '2-clause bsd license': 'BSD-2-Clause',
    'simplified bsd': 'BSD-2-Clause',
    'simplified bsd license': 'BSD-2-Clause',
    'freebsd license': 'BSD-2-Clause',
    cc0: 'CC0-1.0',
    'cecill-b free software license agreement (cecill-b)': 'CECILL-B',
    'cecill-c free software license agreement (cecill-c)': 'CECILL-C',
    'cc0 1.0 universal': 'CC0-1.0',
    'commons clause': 'Commons-Clause',
    commercial: 'PROPRIETARY',
    elv2: 'Elastic-2.0',
    'commercial license': 'PROPRIETARY',
    'other/proprietary license': 'PROPRIETARY',
    'proprietary license': 'PROPRIETARY',
    expat: 'MIT',
    'expat license': 'MIT',
    'isc license': 'ISC',
    'isc license (iscl)': 'ISC',
    iscl: 'ISC',
    'mit license': 'MIT',
    'mit license (mit)': 'MIT',
    'mit license (expat)': 'MIT',
    'mit/x11': 'MIT',
    'mit/x11 license': 'MIT',
    'mit/expat': 'MIT',
    'x11/mit': 'MIT',
    'mit no attribution': 'MIT-0',
    'mit no attribution license (mit-0)': 'MIT-0',
    'historical permission notice and disclaimer (hpnd)': 'HPND',
    'php license': 'PHP-3.01',
    psf: 'PSF-2.0',
    psfl: 'PSF-2.0',
    'psf license': 'PSF-2.0',
    'python software foundation license': 'PSF-2.0',
    'python software foundation': 'PSF-2.0',
    'unlicense (unlicense)': 'Unlicense',
    'universal permissive license (upl)': 'UPL-1.0',
    'zlib license': 'Zlib',
    'zlib/libpng': 'Zlib',
    'zlib/libpng license': 'Zlib',
    'zope public license': 'ZPL-2.1',
    'w3c license': 'W3C',
  })
);

const URL_ID_RE =
  /^(?:opensource\.org\/licenses?|spdx\.org\/licenses|choosealicense\.com\/licenses)\/([a-z0-9.+-]+?)(?:\.(?:html?|php|json|txt))?$/;
const URL_ALIASES: readonly (readonly [RegExp, string | ((match: RegExpExecArray) => string)])[] = [
  [/^apache\.org\/licenses(?:\/license-2\.0(?:\.(?:txt|html))?)?$/, 'Apache-2.0'],
  [
    /^gnu\.org\/(?:licenses|copyleft)\/(?:old-licenses\/)?([al]?gpl)(?:-(\d(?:\.\d)?))?(?:\.[a-z]{2})?(?:-standalone)?(?:\.(?:html|txt|md))?$/,
    (match) => (match[2] === undefined ? match[1]! : `${match[1]!}-${match[2]}`),
  ],
  [/^mozilla\.org\/(?:[a-z]{2}-[a-z]{2}\/)?mpl\/2\.0$/, 'MPL-2.0'],
  [/^mozilla\.org\/(?:[a-z]{2}-[a-z]{2}\/)?mpl\/(?:mpl-)?1\.1(?:\.(?:html|txt))?$/, 'MPL-1.1'],
  [/^eclipse\.org\/legal\/epl-(?:2\.0|v20)(?:\/|\.html|\.txt)?$/, 'EPL-2.0'],
  [/^eclipse\.org\/(?:legal|org\/documents)\/epl-v10(?:\.html|\.php)?$/, 'EPL-1.0'],
  [
    /^creativecommons\.org\/licenses\/(by(?:-(?:nc|nd|sa))*)\/(\d\.\d)(?:\/.*)?$/,
    (match) => `CC-${match[1]!.toUpperCase()}-${match[2]!}`,
  ],
  [/^creativecommons\.org\/publicdomain\/zero\/1\.0(?:\/.*)?$/, 'CC0-1.0'],
  [/^mongodb\.com\/(?:legal\/)?licensing\/server-side-public-license$/, 'SSPL-1.0'],
  [/^elastic\.co\/licensing\/elastic-license$/, 'Elastic-2.0'],
  [/^mariadb\.com\/bsl11$/, 'BUSL-1.1'],
  [/^commonsclause\.com$/, 'Commons-Clause'],
  [/^unlicense\.org$/, 'Unlicense'],
];

function idFromUrl(text: string): Extract<LicenseNode, { kind: 'id' }> | null {
  const match = /^(?:https?:\/\/|git\+https:\/\/)(?:www\.)?([^\s?#]+)/i.exec(text);
  if (match === null || /\s/.test(text)) return null;
  const location = match[1]!.toLowerCase().replace(/\/+$/, '');
  const named = URL_ID_RE.exec(location);
  if (named !== null) {
    return licenseNameToId(named[1]!) ?? licenseNameToId(named[1]!.replaceAll('-', ' '));
  }
  for (const [pattern, target] of URL_ALIASES) {
    const hit = pattern.exec(location);
    if (hit === null) continue;
    return licenseNameToId(typeof target === 'string' ? target : target(hit));
  }
  return null;
}

/**
 * The SPDX id a whole name stands for: an id, a deprecated id, a common name ("GPLv3+", "Apache
 * License, Version 2.0", "Expat") or a license URL. Null when any part of the text is not
 * understood.
 */
export function licenseNameToId(name: string): Extract<LicenseNode, { kind: 'id' }> | null {
  const written = name.trim();
  if (written === '' || written.length > 300) return null;
  const lower = written.toLowerCase();
  const withException = DEPRECATED_GPL_WITH.get(lower);
  if (withException !== undefined) return idNode(withException[0], written, withException[1]);
  if (SPDX_IDENT_RE.test(written)) {
    const listed = listedId(written);
    if (listed !== null) return idNode(listed, written);
  }
  const url = idFromUrl(written);
  if (url !== null) return { ...url, written };
  const key = lower
    .replace(/licen[cs]e/g, 'license')
    .replace(/^["'\s]+|["'.\s]+$/g, '')
    .replace(/\s+/g, ' ')
    .replace(/^the /, '');
  const id =
    NAME_ALIASES.get(key) ??
    listedId(key.replace(/ license$/, '')) ??
    familyId(key) ??
    (SPDX_IDENT_RE.test(written) ? familyLikeId(written) : null);
  return id === null ? null : idNode(id, written);
}

/** The words of a name one space apart, however it separates them, and versions with no "v". */
const spaced = (text: string): string =>
  text.replace(/[\s_-]+/g, ' ').replace(/(?<=[a-z]) ?v(?:ersion)? ?(?=\d)/gi, ' ');
const withoutZeros = (name: string): string => name.replace(/(?:\.0)+$/, '');

/** Restricted ids that are also words for something else than a license. */
const PLAIN_WORDS = new Set(['JSON', 'UNLICENSED']);
const IDS_BY_NAME: ReadonlyMap<string, string> = new Map(
  [...KNOWN_IDS.values()].map(({ id }) => [withoutZeros(spaced(id)).toLowerCase(), id])
);
function idsPattern(flags: string, include: (known: KnownId) => boolean): RegExp {
  const names = [...KNOWN_IDS.values()]
    .filter(include)
    .map(({ id }) => withoutZeros(spaced(id)))
    .sort((a, b) => b.length - a.length)
    .map((name) => `${name.replaceAll('.', '\\.')}${/\d$/.test(name) ? '(?:\\.0)*' : ''}`);
  return new RegExp(`(?<![A-Za-z])(?:${names.join('|')})(?![A-Za-z0-9]|\\.\\d)`, flags);
}
// "Fair", "Ruby" and "JSON" are ids and also words, so an id like them counts only as SPDX spells it.
const isWord = ({ id, tier }: KnownId): boolean =>
  !/-\d/.test(id) && (tier === 'permissive' || PLAIN_WORDS.has(id));
const ID_PATTERNS = [idsPattern('gi', (known) => !isWord(known)), idsPattern('g', isWord)];
/** Families restricted at every version, beside the ones PROSE_TIERS knows by name. */
const FAMILY_VERSION_RE =
  /(?<![a-z])(cc by nc(?: (?:sa|nd))?|polyform(?: [a-z]+){1,3}|(?<!\bd )fsl|elastic|cpal|osl|gfdl) (\d+(?:\.\d+)*)/gi;

/** The ids a text spells out anywhere in it, also inside a longer name ("LGPL-3.0-Elastic-2.0"). */
function idsWithin(text: string): string[] {
  const names = spaced(text.slice(0, MAX_PROSE_LENGTH));
  return [
    ...ID_PATTERNS.flatMap((pattern) => names.match(pattern) ?? []).map((name) =>
      IDS_BY_NAME.get(withoutZeros(name).toLowerCase())!
    ),
    ...[...names.matchAll(FAMILY_VERSION_RE)].map(
      (match) => `${match[1]!.replaceAll(' ', '-')}-${versionOf(match[2]!)}`
    ),
  ];
}

// The restricted licenses named somewhere in free text. A lesser or library GPL is removed before
// the GPL is looked for, because its name holds the GPL's. `D-FSL` is a copyleft license of its own.
const LESSER_GPL_RE =
  /\b(?:lesser|library)(?: (?:or|and) (?:lesser|library))? general public licen[cs]e/gi;
const PROSE_TIERS: readonly (readonly [RegExp, LicenseTier])[] = [
  [
    /server side public|commons ?clause|non ?commercial|polyform|(?<![a-z])(?:sspl|elastic (?:licen[cs]e|v?\d)|elv2(?![a-z\d])|business source licen[cs]e|busl(?![a-z])|bsl ?v?1\.1(?!\d)|functional source licen[cs]e|(?<!\bd )fsl(?![a-z])|cc by nc(?![a-z])|proprietary(?![a-z]))/i,
    'prohibited',
  ],
  [/affero|(?<![a-z])agpl/i, 'network_copyleft'],
  [
    /general public licen[cs]e|european union public licen[cs]e|open software licen[cs]e|(?<![a-z])(?:gpl|(?:eupl|cecill)(?![a-z]))/i,
    'strong_copyleft',
  ],
  [
    /mozilla public licen[cs]e|eclipse public licen[cs]e|common development and distribution|(?<![a-z])(?:lgpl|(?:mpl|epl|cddl)(?![a-z]))/i,
    'weak_copyleft',
  ],
];

/** The tier of an id by its list, or by the family it starts with. */
const tierOfKnownId = (id: string): LicenseTier =>
  KNOWN_IDS.get(id.toLowerCase())?.tier ??
  PATTERN_TIERS.find(([pattern]) => pattern.test(id))?.[1] ??
  'unknown';

/** The strictest of the tiers that restrict something, or `unknown` when none does. */
function strictestRestricted(tiers: readonly LicenseTier[]): LicenseTier {
  return tiers
    .filter((tier) => tier !== 'permissive' && tier !== 'unknown')
    .reduce<LicenseTier>(
      (worst, tier) =>
        worst === 'unknown' || TIER_RISK_ORDER[tier] > TIER_RISK_ORDER[worst] ? tier : worst,
      'unknown'
    );
}

/** The strictest restricted license a text names, by its name or its SPDX id; else `unknown`. */
function tierOfProse(text: string): LicenseTier {
  const words = text.slice(0, MAX_PROSE_LENGTH).replace(/[\s_-]+/g, ' ');
  const withoutLesser = words.replace(LESSER_GPL_RE, ' ');
  const named = PROSE_TIERS.find(([pattern, tier]) =>
    pattern.test(tier === 'strong_copyleft' ? withoutLesser : words)
  )?.[1];
  const within = idsWithin(text);
  const tier = strictestRestricted([
    named ?? (withoutLesser === words ? 'unknown' : 'weak_copyleft'),
    ...within.filter((id) => !PLAIN_WORDS.has(id)).map(tierOfKnownId),
  ]);
  // "LGPL-3.0-JSON" may name the JSON license, and the LGPL alone could let it pass. With no other
  // license in the name it stays unknown, which asks for a review.
  const ambiguous = !/\s/.test(text.trim()) && within.some((id) => PLAIN_WORDS.has(id));
  return tier !== 'unknown' && ambiguous ? 'prohibited' : tier;
}

/** The tier of an id. One no list has ("LGPL-3.0-AGPL-3.0") is read for every license it names. */
const tierOfId = (id: string): LicenseTier =>
  KNOWN_IDS.get(id.toLowerCase())?.tier ??
  strictestRestricted([tierOfKnownId(id), tierOfProse(id)]);

const MENTION_RE = new RegExp(
  `(?<![a-z])(?:${[
    '(?<AGPL>agpl|affero(?: gnu)?(?: general)?(?: public| gpl)|affero)',
    '(?<LGPL>lgpl|(?:lesser|library)(?: (?:or|and) (?:lesser|library))?(?: gnu)?(?: general)?(?: public| gpl))',
    '(?<GPL>gpl|general public)',
    '(?<EUPL>eupl|european union public)',
    '(?<MPL>mpl|mozilla public)',
    '(?<EPL>epl|eclipse public)',
    '(?<CDDL>cddl|common development and distribution)',
    '(?<OSL>osl|open software license)',
    '(?<SSPL>sspl|server side public)',
    '(?<BUSL>busl|business source license|bsl(?= ?v?1\\.1(?!\\d)))',
    '(?<Elastic>elastic(?= license| v? ?\\d)|el(?= v2(?![a-z0-9])))',
    '(?<Apache>apache(?= license| software license| v? ?\\d))',
  ].join('|')})(?![a-z])`,
  'g'
);
const AFTER_MENTION = new Set(['license', 'software', 'and', ...FAMILY_FILLER]);

/**
 * The licenses free text names, for a deny list: every family with each version written after it,
 * and every SPDX id it spells out. The text may only mention one in passing, so nothing is ever
 * allowed on the strength of this.
 */
export function licensesMentioned(text: string): Extract<LicenseNode, { kind: 'id' }>[] {
  const read = text.slice(0, MAX_PROSE_LENGTH);
  const found = new Map<string, Extract<LicenseNode, { kind: 'id' }>>();
  const add = (id: string): void => {
    const node = licenseNameToId(id) ?? idNode(id, id);
    found.set(node.id, node);
  };
  for (const id of idsWithin(read)) add(id);
  const words = read
    .toLowerCase()
    .replace(/(affero|lesser)gpl/g, '$1 gpl')
    .replace(/([a-z])v(?=\d)/g, '$1 v')
    .replace(/licen[cs]e/g, 'license')
    .replace(/[^a-z0-9.]+/g, ' ');
  for (const match of words.matchAll(MENTION_RE)) {
    const family = Object.entries(match.groups!).find(([, name]) => name !== undefined)![0];
    const end = match.index + match[0].length;
    const versions: string[] = [];
    for (const word of words.slice(end, end + 60).match(/[a-z]+|\d+(?:\.\d+)*/g) ?? []) {
      if (/^\d/.test(word)) versions.push(versionOf(word));
      else if (!AFTER_MENTION.has(word)) break;
    }
    if (versions.length === 0) add(family);
    for (const version of versions) add(`${family}-${version}`);
  }
  return [...found.values()];
}

/** SPDX exceptions only grant permission and are named so. Any other WITH clause may restrict. */
function onlyPermits(clause: string): boolean {
  return (
    /^[A-Z][A-Z0-9]*(?:-[A-Z]+)*-(?:exception(?:-[0-9.]+)?|note)$/i.test(clause) &&
    tierOfProse(clause) === 'unknown'
  );
}

/** SPDX exceptions with the GPL in their name, which only relax the license they are added to. */
const GPL_NAMED_EXCEPTION_RE =
  /^(?:GPL-3\.0-(?:389-ds-base|interface|linking|linking-source)-exception|GPL-CC-1\.0|Qt-GPL-exception-1\.0|i2p-gpl-java-exception)$/i;

/** Classifies a single SPDX license identifier and its optional WITH exception into a tier. */
export function classifySpdxId(id: string, exception: string | null = null): LicenseTier {
  const clean = id.trim();
  const clause = exception?.trim() ?? null;
  // A LicenseRef is the document's own text. Its name can show it is restricted, and never that it
  // is the standard permissive text.
  const tier = SPDX_REF_RE.test(clean)
    ? tierOfMeaning(clean.replace(/^(?:DocumentRef-[^:]*:)?LicenseRef-/i, ''))
    : tierOfId(clean.endsWith('+') ? clean.slice(0, -1) : clean);
  if (clause === null) return tier;
  if (tier === 'strong_copyleft' && LINKING_EXCEPTION_RE.test(clause)) return 'weak_copyleft';
  const restricted = tier !== 'permissive' && tier !== 'unknown';
  if (onlyPermits(clause) || (restricted && GPL_NAMED_EXCEPTION_RE.test(clause))) return tier;
  return strictestRestricted([tier, tierOfMeaning(clause)]);
}

/** What words beside an id prove about a license: that it is restricted, or nothing. */
function tierOfMeaning(text: string): LicenseTier {
  const named = licenseNameToId(text);
  const tier = named === null ? tierOfProse(text) : classifySpdxId(named.id, named.exception);
  return tier === 'permissive' ? 'unknown' : tier;
}

export function tierOfLeaf(leaf: LicenseLeaf): LicenseTier {
  if (leaf.kind === 'text') return tierOfProse(leaf.text);
  const tier = classifySpdxId(leaf.id, leaf.exception);
  return leaf.means === undefined
    ? tier
    : strictestRestricted([tier, ...leaf.means.map(tierOfMeaning)]);
}

/**
 * The licenses a leaf names beside its own id: those its text mentions, those a LicenseRef's name or
 * definition does, and those in a made-up id ("GPL-3.0-linking-exception") or WITH clause.
 */
export function licensesNamedIn(leaf: LicenseLeaf): Extract<LicenseNode, { kind: 'id' }>[] {
  if (leaf.kind === 'text') return licensesMentioned(leaf.text);
  const at = leaf.id.search(/LicenseRef-/i);
  const reference = at === -1 ? '' : leaf.id.slice(at + 'LicenseRef-'.length);
  const texts = [
    ...(reference !== '' ? [reference] : listedId(leaf.id) === null ? [leaf.id] : []),
    ...(leaf.means ?? []),
    ...(leaf.exception !== null && !onlyPermits(leaf.exception) ? [leaf.exception] : []),
  ];
  return texts.flatMap((text) => {
    const named = licenseNameToId(text);
    return named !== null && (listedId(named.id) !== null || isUnversionedFamily(named.id))
      ? [named]
      : licensesMentioned(text);
  });
}

/** Gives each LicenseRef of a license or its WITH clause what its document says, by lower-case id. */
export function withMeanings(
  node: LicenseNode,
  meanings: ReadonlyMap<string, readonly string[]>
): LicenseNode {
  if (node.kind === 'text') return node;
  if (node.kind === 'id') {
    const means = [node.id, node.exception ?? ''].flatMap(
      (name) => meanings.get(name.toLowerCase()) ?? []
    );
    return means.length === 0 ? node : { ...node, means };
  }
  return { ...node, parts: node.parts.map((part) => withMeanings(part, meanings)) };
}

type Token =
  | { readonly kind: 'lparen' | 'rparen' | 'and' | 'with' }
  | { readonly kind: 'or'; readonly lower: boolean }
  | { readonly kind: 'ident'; readonly value: string };

function tokenize(raw: string): Token[] | null {
  if (raw.length > MAX_EXPRESSION_LENGTH) return null;
  const tokens: Token[] = [];
  for (const word of raw.match(/[()]|[^\s()]+/g) ?? []) {
    if (tokens.length >= MAX_TOKENS) return null;
    const upper = word.toUpperCase();
    if (word === '(') tokens.push({ kind: 'lparen' });
    else if (word === ')') tokens.push({ kind: 'rparen' });
    else if (upper === 'AND') tokens.push({ kind: 'and' });
    else if (upper === 'OR') tokens.push({ kind: 'or', lower: word !== 'OR' });
    else if (upper === 'WITH') tokens.push({ kind: 'with' });
    else if (SPDX_IDENT_RE.test(word) || SPDX_REF_RE.test(word))
      tokens.push({ kind: 'ident', value: word });
    else return null;
  }
  return tokens.length > 0 ? tokens : null;
}

const EXCEPTION_ALIASES: ReadonlyMap<string, string> = new Map([
  ['classpath-exception', 'Classpath-exception-2.0'],
  ['commonsclause', 'Commons-Clause'],
]);

/**
 * Parses an SPDX 2.x license expression: `WITH` binds tightest, then `AND`, then `OR`, with
 * parentheses. Aliased and deprecated ids come back canonical. Null for malformed, empty,
 * over-long or over-nested input, and for a lowercase `or` between names that are not SPDX ids,
 * because prose ("version 3 or later") uses the word for something else.
 */
export function parseSpdxExpression(raw: string): LicenseNode | null {
  const tokens = namesNoLicense(raw) ? null : tokenize(raw);
  if (tokens === null) return null;
  let pos = 0;
  let exact = true;

  const parsePrimary = (depth: number): LicenseNode | null => {
    const token = tokens[pos];
    if (depth > MAX_DEPTH || token === undefined) return null;
    pos += 1;
    if (token.kind === 'lparen') {
      const inner = parseOr(depth + 1);
      if (inner === null || tokens[pos]?.kind !== 'rparen') return null;
      pos += 1;
      return inner;
    }
    if (token.kind !== 'ident') return null;
    if (listedId(token.value) === null) exact = false;
    const named = licenseNameToId(token.value) ?? idNode(token.value, token.value);
    if (tokens[pos]?.kind !== 'with') return named;
    const exception = tokens[pos + 1];
    if (exception?.kind !== 'ident') return null;
    pos += 2;
    if (!onlyPermits(exception.value)) exact = false;
    return idNode(
      named.id,
      token.value,
      EXCEPTION_ALIASES.get(exception.value.toLowerCase()) ?? exception.value
    );
  };

  const parseChain = (
    kind: 'and' | 'or',
    depth: number,
    operand: (depth: number) => LicenseNode | null
  ): LicenseNode | null => {
    const parts: LicenseNode[] = [];
    for (;;) {
      const part = operand(depth);
      if (part === null) return null;
      parts.push(part);
      if (tokens[pos]?.kind !== kind) break;
      pos += 1;
    }
    return parts.length === 1 ? parts[0]! : { kind, parts };
  };
  const parseAnd = (depth: number): LicenseNode | null => parseChain('and', depth, parsePrimary);
  function parseOr(depth: number): LicenseNode | null {
    return parseChain('or', depth, parseAnd);
  }

  const root = parseOr(0);
  if (root === null || pos !== tokens.length) return null;
  return !exact && tokens.some((token) => token.kind === 'or' && token.lower) ? null : root;
}

/** The parts of `text` between top-level matches of `separator`, or null when there are none. */
function splitTopLevel(text: string, separator: RegExp): string[] | null {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  let from = 0;
  for (const match of text.matchAll(separator)) {
    for (let i = from; i < match.index; i += 1) {
      if (text[i] === '(') depth += 1;
      else if (text[i] === ')') depth -= 1;
    }
    from = match.index;
    if (depth !== 0) continue;
    parts.push(text.slice(start, match.index));
    start = match.index + match[0].length;
  }
  if (parts.length === 0) return null;
  parts.push(text.slice(start));
  return parts;
}

const NOTHING_NAMED_RE = /^(?:NOASSERTION|NONE|UNKNOWN|N\/A)$/i;
const NO_LICENSE: LicenseNode = Object.freeze({ kind: 'text', text: '' });

/** Whether a license field names nothing: absent, blank, NOASSERTION, NONE and the like. */
export function namesNoLicense(raw: unknown): boolean {
  return typeof raw !== 'string' || raw.trim() === '' || NOTHING_NAMED_RE.test(raw.trim());
}

function parsePart(raw: string, depth: number): LicenseNode {
  let text = raw.trim();
  if (namesNoLicense(text)) return NO_LICENSE;
  if (text.length > MAX_EXPRESSION_LENGTH) return { kind: 'text', text };
  text = text.replace(/\s+/g, ' ');
  // CRAN writes "MIT + file LICENSE" for a license whose copyright line is in the package.
  text = text.replace(/ ?[+|] ?file LICEN[CS]E$/i, '');
  const named = licenseNameToId(text);
  if (named !== null) return named;
  const expression = parseSpdxExpression(text);
  if (expression !== null) return expression;
  if (depth < MAX_DEPTH && balanced(text)) {
    if (text.startsWith('(') && text.endsWith(')') && balanced(text.slice(1, -1)))
      return parsePart(text.slice(1, -1), depth + 1);
    const alternatives = splitTopLevel(text, / OR | ?\|+ ?/g);
    if (alternatives !== null)
      return { kind: 'or', parts: alternatives.map((part) => parsePart(part, depth + 1)) };
    // A slash or a comma does not say whether both licenses bind, so both are taken to.
    const joined =
      splitTopLevel(text, / AND(?: |$)| ?[;,&] ?| \+ /g) ??
      (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? null : splitTopLevel(text, / ?\/ ?/g));
    if (joined !== null)
      return { kind: 'and', parts: joined.map((part) => parsePart(part, depth + 1)) };
  }
  return { kind: 'text', text };
}

function balanced(text: string): boolean {
  let depth = 0;
  for (const ch of text) {
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    if (depth < 0) return false;
  }
  return depth === 0;
}

/**
 * Reads one license field, or the list of licenses a component declares. Each entry is read on its
 * own and all of them bind, so text in one can't hide an id in another.
 */
export function parseLicense(raw: unknown): LicenseNode {
  if (Array.isArray(raw)) {
    const parts = raw.map((entry: unknown) =>
      typeof entry === 'string' ? parsePart(entry, 0) : NO_LICENSE
    );
    if (parts.length === 0) return NO_LICENSE;
    return parts.length === 1 ? parts[0]! : { kind: 'and', parts };
  }
  return typeof raw === 'string' ? parsePart(raw, 0) : NO_LICENSE;
}

/** Whether an id names a license family with no version ("GPL"), so any version may be meant. */
export function isUnversionedFamily(id: string): boolean {
  return FAMILIES.some((family) => family.id.toLowerCase() === id.toLowerCase());
}

export function licenseLeaves(node: LicenseNode): LicenseLeaf[] {
  return node.kind === 'id' || node.kind === 'text' ? [node] : node.parts.flatMap(licenseLeaves);
}

/** The leaf as SPDX writes it: `id`, `id WITH exception`, or the text itself. */
export function leafName(leaf: LicenseLeaf): string {
  if (leaf.kind === 'text') return leaf.text === '' ? 'UNKNOWN' : leaf.text;
  return leaf.exception === null ? leaf.id : `${leaf.id} WITH ${leaf.exception}`;
}

/** The tier of a whole license: the strictest part of an AND, the least strict branch of an OR. */
export function tierOfLicense(node: LicenseNode): LicenseTier {
  if (node.kind === 'id' || node.kind === 'text') return tierOfLeaf(node);
  const tiers = node.parts.map(tierOfLicense);
  const stricter = node.kind === 'and';
  return tiers.reduce((best, tier) =>
    TIER_RISK_ORDER[tier] > TIER_RISK_ORDER[best] === stricter ? tier : best
  );
}

export interface SpdxClassification {
  readonly expression: string;
  /** Whether every part is an SPDX id or an alias of one. */
  readonly parsed: boolean;
  readonly tier: LicenseTier;
  readonly licenses: readonly string[];
}

/** Classifies one license field: an SPDX expression, a common license name, a URL or prose. */
export function classifySpdxExpression(raw: unknown): SpdxClassification {
  const expression = typeof raw === 'string' ? raw.trim() : '';
  const node = parseLicense(expression);
  const leaves = licenseLeaves(node);
  return {
    expression,
    parsed: leaves.every((leaf) => leaf.kind === 'id'),
    tier: tierOfLicense(node),
    licenses: [...new Set(leaves.filter((leaf) => leaf.kind === 'id').map(leafName))],
  };
}

const COPYLEFT_TIERS: ReadonlySet<LicenseTier> = new Set([
  'weak_copyleft',
  'strong_copyleft',
  'network_copyleft',
]);

function requiresCopyleft(node: LicenseNode): boolean {
  if (node.kind === 'id' || node.kind === 'text') {
    const tier = tierOfLeaf(node);
    return tier === 'prohibited'
      ? !/^(?:UNLICENSED|PROPRIETARY)$/i.test(leafName(node))
      : COPYLEFT_TIERS.has(tier);
  }
  return node.kind === 'and'
    ? node.parts.some(requiresCopyleft)
    : node.parts.every(requiresCopyleft);
}

/** Whether every way to use the license binds the user to copyleft or source-available terms. */
export function spdxExpressionRequiresCopyleft(expression: string): boolean {
  return requiresCopyleft(parseLicense(expression));
}
