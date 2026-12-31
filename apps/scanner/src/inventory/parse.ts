// Parsers for the lockfiles and manifests a branch holds. Each takes a file's text (repository
// content: untrusted) and returns the packages, pins, images and runtime versions it declares. A
// parser that cannot read its file throws, and the sync counts the file as skipped; one malformed
// entry is dropped, not the file.

import path from 'node:path';
import type { DependencyScope, InventoryEcosystem, InventoryKind } from '@panoptes/core';
import { parse as parseToml } from 'smol-toml';
import { parseAllDocuments } from 'yaml';

/**
 * One thing a file declares. attrs holds only short strings, numbers, booleans and short lists of
 * short strings. A dependency read from a lockfile that tells scope carries it, and in attrs
 * `direct` (an importer names it), `importers` (the folders, relative to the lockfile's, whose prod
 * dependencies reach it; at most IMPORTERS_MAX) and `dep_path` (one path from an importer).
 */
export interface ParsedItem {
  ecosystem: InventoryEcosystem;
  kind: InventoryKind;
  package: string;
  version: string;
  scope?: DependencyScope;
  attrs?: Record<string, string | number | boolean | string[]>;
}

/** What a parser may be given beside the file: the text of the manifest in the same folder. */
export interface ParseContext {
  manifest?: string;
}

export type Parser = (text: string, context?: ParseContext) => ParsedItem[];

/**
 * Raised by one with every change after which a parser reads other items from a file it already
 * read (a corrected name, version or scope). The sync keeps the rows of a commit it has read, so
 * without a new revision a corrected parser reaches a branch only at its next commit.
 */
export const PARSER_REVISION = 1;

/** How many prod importers an item records. */
export const IMPORTERS_MAX = 20;

/**
 * The most steps (packages visited and edges followed, over every importer) the scope walk of one
 * lockfile takes. A lockfile whose graph would take more is refused, and the sync counts the file
 * as one it could not read.
 */
export const SCOPE_STEPS_MAX = 5_000_000;
export const SCOPE_TOO_LARGE = 'the dependency graph is larger than the scanner walks';
/** The most dependency edges of one uv.lock the scanner builds, extras followed. */
const UV_EDGES_MAX = 300_000;

/** The longest package name and version the inventory keeps (the table's CHECK allows 500). */
const FIELD_MAX = 300;
const NUL = String.fromCharCode(0);

/** Whether a parsed name or version can be stored as it is: no NUL, well-formed, not too long. */
function storable(text: string): boolean {
  return text.length > 0 && text.length <= FIELD_MAX && !text.includes(NUL) && text.isWellFormed();
}

/**
 * Text an item carries beside its name and version (a path, an importer, a selector), as a jsonb
 * column takes it: no NUL, at most FIELD_MAX units, cut on a character and never through a
 * surrogate pair, and well formed. The first half of a pair left at the end by a cut (here or in
 * a parser) is dropped; any other lone surrogate becomes the replacement character.
 */
function storableAttr(text: string): string {
  let kept = text.includes(NUL) ? text.replaceAll(NUL, '') : text;
  if (kept.length > FIELD_MAX) kept = kept.slice(0, FIELD_MAX);
  const last = kept.charCodeAt(kept.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return kept.isWellFormed() ? kept : kept.toWellFormed();
}

/** An item's attrs with every string in them made storable. */
function storableAttrs(attrs: NonNullable<ParsedItem['attrs']>): NonNullable<ParsedItem['attrs']> {
  return Object.fromEntries(
    Object.entries(attrs).map(([key, value]) => [
      key,
      typeof value === 'string'
        ? storableAttr(value)
        : Array.isArray(value)
          ? value.map(storableAttr)
          : value,
    ])
  );
}

function scopeRank(scope: DependencyScope | undefined): number {
  if (scope === 'prod') return 3;
  if (scope === 'dev') return 1;
  return 2;
}

/**
 * The items with a storable package and version, each once, merging duplicate
 * `(ecosystem, kind, package, version)` entries by widest scope (`prod > unknown > dev`).
 * This is the one place every parser's output passes on its way to the database, so the text in
 * attrs is made storable here too, whichever parser put it there.
 */
export function cleanItems(items: readonly ParsedItem[]): ParsedItem[] {
  const byKey = new Map<string, number>();
  const kept: ParsedItem[] = [];
  for (const item of items) {
    if (!storable(item.package) || (item.version !== '' && !storable(item.version))) continue;
    const cleaned = item.attrs === undefined ? item : { ...item, attrs: storableAttrs(item.attrs) };
    const key = `${cleaned.ecosystem}\0${cleaned.kind}\0${cleaned.package}\0${cleaned.version}`;
    const existingIndex = byKey.get(key);
    if (existingIndex === undefined) {
      byKey.set(key, kept.length);
      kept.push(cleaned);
      continue;
    }
    const existing = kept[existingIndex];
    if (existing === undefined) continue;
    const existingRank = scopeRank(existing.scope);
    const nextRank = scopeRank(cleaned.scope);
    if (nextRank > existingRank) {
      // Wider scope wins (e.g. prod beats dev when a hoisted dev copy precedes a nested prod copy).
      kept[existingIndex] = cleaned;
    } else if (
      nextRank === existingRank &&
      existing.attrs !== undefined &&
      cleaned.attrs !== undefined
    ) {
      const merged: NonNullable<ParsedItem['attrs']> = { ...existing.attrs };
      if (cleaned.attrs.direct === true) merged.direct = true;
      if (Array.isArray(existing.attrs.importers) || Array.isArray(cleaned.attrs.importers)) {
        const union = new Set<string>([
          ...(Array.isArray(existing.attrs.importers)
            ? existing.attrs.importers.filter((x): x is string => typeof x === 'string')
            : []),
          ...(Array.isArray(cleaned.attrs.importers)
            ? cleaned.attrs.importers.filter((x): x is string => typeof x === 'string')
            : []),
        ]);
        merged.importers = [...union].sort().slice(0, IMPORTERS_MAX);
      }
      kept[existingIndex] = { ...existing, attrs: merged };
    }
  }
  return kept;
}

/**
 * Where the last line of `text` starts, counting each character that `.` does not match as the end
 * of a line. A pattern that ends in `.*$` can match only from there on, so it is run only on that
 * part: on the whole text it would try every earlier start and read on from each.
 */
function lastLineStart(text: string): number {
  return Math.max(...['\n', '\r', '\u2028', '\u2029'].map((end) => text.lastIndexOf(end))) + 1;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

function stringOf(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/**
 * YAML parsed safely: every document of the stream, aliases bounded, errors refused. Keys are not
 * checked for being unique: that check compares each key of a map with every key before it, so a
 * map of very many keys would cost its size squared. A key given twice is read as given last.
 */
function yamlDocuments(text: string): unknown[] {
  const documents = parseAllDocuments(text, {
    prettyErrors: false,
    logLevel: 'silent',
    uniqueKeys: false,
  });
  const values: unknown[] = [];
  for (const document of documents) {
    if (document.errors.length > 0) throw new Error('the YAML does not parse');
    values.push(document.toJS({ maxAliasCount: 50 }));
  }
  return values;
}

/** `name@version`, the name possibly scoped (`@scope/name`); undefined when there is no version. */
export function splitAt(spec: string): { name: string; version: string } | undefined {
  const at = spec.indexOf('@', 1);
  if (at <= 0) return undefined;
  return { name: spec.slice(0, at), version: spec.slice(at + 1) };
}

/**
 * The npm package an alias installs: `npm:lodash@4.17.20` is `lodash` at `4.17.20` (a version or a
 * range, as written). An alias that names no version has `*`, never an empty one: a reader that
 * skips an entry without a version would hide the package. Undefined for anything that is not an
 * alias, a plain `npm:^1.0.0` range included.
 */
export function npmAlias(spec: string): { name: string; version: string } | undefined {
  const match = /^npm:((?:@[\w.~-]+\/)?[\w.-][\w.~-]*)(?:@(.*))?$/.exec(spec);
  if (match?.[1] === undefined) return undefined;
  const version = match[2]?.trim() ?? '';
  return { name: match[1], version: version === '' ? '*' : version };
}

/**
 * A lockfile 5 package key: `/name/version` or `/@scope/name/version`, with the peers it was
 * resolved against after a `_` (`/react-dom/17.0.2_react@17.0.2`, or a hash of many). No version
 * holds a `_`, and a later lockfile's `/name@version` has no `/` after its name.
 */
export const PNPM_5_KEY = /^\/((?:@[^/@]+\/)?[^/@]+)\/([^/_]+)(_[^/]*)?$/;

/**
 * A pnpm lockfile package key as `name` and `version`: `lodash@4.17.21` (lockfile 9), with a
 * leading `/` and peer suffixes `(react@18.0.0)` (lockfile 6), or `/lodash/4.17.21` with a peer
 * suffix `_react@17.0.2` (lockfile 5).
 */
export function pnpmKey(key: string): { name: string; version: string } | undefined {
  const paren = key.indexOf('(');
  const whole = paren > 1 ? key.slice(0, paren) : key;
  const five = PNPM_5_KEY.exec(whole);
  if (five?.[1] !== undefined && five[2] !== undefined) return { name: five[1], version: five[2] };
  const spec = whole.startsWith('/') ? whole.slice(1) : whole;
  const split = splitAt(spec);
  if (split !== undefined) return split;
  const slash = spec.lastIndexOf('/');
  if (slash <= 0) return undefined;
  return { name: spec.slice(0, slash), version: spec.slice(slash + 1) };
}

/** Where each package (by `name@version`) is reached from: see ScopeMap. */
interface Reach {
  prod: boolean;
  dev: boolean;
  unknown: boolean;
  direct: boolean;
  importers: Set<string>;
  prodPath?: string;
  unknownPath?: string;
  devPath?: string;
}

/** An edge of a dependency graph: the name it is declared under, and the node it leads to. */
type Edge = [label: string, node: string];

/**
 * The scope of every package a set of importers reaches. Each walk starts at one importer's roots
 * of one kind (prod, dev, or unknown) and follows `edges` breadth first, so the path recorded for a
 * package is a shortest one. A package is prod when any prod walk reaches it, else unknown when an
 * unknown walk does, else dev when a dev walk does, else unknown; direct when it is a root.
 */
class ScopeMap {
  private readonly reach = new Map<string, Reach>();
  // A lockfile is repository content, and one map is walked once per importer and kind. Each
  // node's key and edges are worked out once, a step carries its path as text already cut to what
  // an item keeps (never a copied trail), and the steps of all walks are counted against a bound,
  // so the work grows with importers times packages and stops at SCOPE_STEPS_MAX.
  private readonly keys = new Map<string, string | undefined>();
  private readonly known = new Map<string, Edge[]>();
  private steps = 0;

  constructor(
    private readonly keyOf: (node: string) => string | undefined,
    private readonly edges: (node: string) => Edge[]
  ) {}

  private spend(count: number): void {
    this.steps += count;
    if (this.steps > SCOPE_STEPS_MAX) throw new Error(SCOPE_TOO_LARGE);
  }

  private edgesOf(node: string): Edge[] {
    let found = this.known.get(node);
    if (found === undefined) {
      found = this.edges(node);
      this.known.set(node, found);
    }
    return found;
  }

  walk(importer: string, kind: 'prod' | 'dev' | 'unknown', roots: readonly Edge[]): void {
    interface Step {
      node: string;
      /** The path from the importer to this node, cut to FIELD_MAX. */
      shown: string;
      root: boolean;
    }
    const seen = new Set<string>();
    const start = importer.slice(0, FIELD_MAX);
    const onward = (shown: string, label: string): string =>
      shown.length >= FIELD_MAX ? shown : `${shown} > ${label}`.slice(0, FIELD_MAX);
    this.spend(roots.length);
    let queue: Step[] = roots.map(([label, node]) => ({
      node,
      shown: onward(start, label),
      root: true,
    }));
    while (queue.length > 0) {
      const next: Step[] = [];
      for (const { node, shown, root } of queue) {
        if (seen.has(node)) continue;
        seen.add(node);
        if (!this.keys.has(node)) this.keys.set(node, this.keyOf(node));
        const key = this.keys.get(node);
        if (key !== undefined) this.mark(key, importer, kind, shown, root);
        const edges = this.edgesOf(node);
        this.spend(1 + edges.length);
        for (const [label, target] of edges) {
          if (!seen.has(target))
            next.push({ node: target, shown: onward(shown, label), root: false });
        }
      }
      queue = next;
    }
  }

  private mark(
    key: string,
    importer: string,
    kind: 'prod' | 'dev' | 'unknown',
    shown: string,
    root: boolean
  ) {
    let reach = this.reach.get(key);
    if (reach === undefined) {
      reach = { prod: false, dev: false, unknown: false, direct: false, importers: new Set() };
      this.reach.set(key, reach);
    }
    if (root) reach.direct = true;
    if (kind === 'prod') {
      reach.prod = true;
      if (reach.importers.size < IMPORTERS_MAX) reach.importers.add(importer.slice(0, FIELD_MAX));
      reach.prodPath ??= shown;
    } else if (kind === 'unknown') {
      reach.unknown = true;
      reach.unknownPath ??= shown;
    } else {
      reach.dev = true;
      reach.devPath ??= shown;
    }
  }

  /** The item with its scope and, when the package was reached, where from. */
  apply(item: ParsedItem): ParsedItem {
    const reach = this.reach.get(`${item.package}@${item.version}`);
    if (reach === undefined) return { ...item, scope: 'unknown' };
    const scope: DependencyScope = reach.prod
      ? 'prod'
      : reach.unknown || !reach.dev
        ? 'unknown'
        : 'dev';
    const shown = reach.prod ? reach.prodPath : reach.unknown ? reach.unknownPath : reach.devPath;
    return {
      ...item,
      scope,
      attrs: {
        ...item.attrs,
        direct: reach.direct,
        importers: [...reach.importers].sort(),
        ...(shown === undefined ? {} : { dep_path: shown }),
      },
    };
  }
}

/** The version an importer or snapshot gives a dependency: `{ version }` (lockfile 6, 9) or text. */
function pnpmVersionOf(value: unknown): string | undefined {
  return stringOf(value) ?? stringOf(asRecord(value).version);
}

/**
 * The scope of the packages of one pnpm lockfile document. Each importer's `dependencies` and
 * `optionalDependencies` are prod roots, its `devDependencies` and `packageManagerDependencies`
 * (the package manager itself) dev roots; the graph is `snapshots` (lockfile 9), else `packages`
 * (lockfiles 5 and 6). A workspace link (`link:`) is not followed: the linked folder is an importer
 * of its own. Lockfiles 5 and 6 of a repository of one package have no `importers`: the groups are
 * at the root, which is then the one importer `.`.
 */
function pnpmScopes(lock: Record<string, unknown>, scopes: ScopeMap[]): void {
  const snapshots = asRecord(lock.snapshots);
  const graph = Object.keys(snapshots).length > 0 ? snapshots : asRecord(lock.packages);
  const nodeFor = (name: string, version: string): string | undefined => {
    if (version.startsWith('link:') || version.startsWith('file:')) return undefined;
    const candidates = [
      `${name}@${version}`,
      `/${name}@${version}`,
      `/${name}/${version}`,
      // An alias (`string-width-cjs: string-width@4.2.3`) names its package in the version.
      version,
      `/${version}`,
    ];
    return candidates.find((candidate) => Object.hasOwn(graph, candidate));
  };
  const edgesOf = (group: unknown): Edge[] => {
    const edges: Edge[] = [];
    for (const [name, value] of Object.entries(asRecord(group))) {
      const version = pnpmVersionOf(value);
      const node = version === undefined ? undefined : nodeFor(name, version);
      if (node !== undefined) edges.push([name, node]);
    }
    return edges;
  };
  const map = new ScopeMap(
    (node) => {
      const split = pnpmKey(node);
      return split === undefined ? undefined : `${split.name}@${split.version}`;
    },
    (node) => {
      const entry = asRecord(graph[node]);
      return [...edgesOf(entry.dependencies), ...edgesOf(entry.optionalDependencies)];
    }
  );
  const importers = lock.importers === undefined ? { '.': lock } : asRecord(lock.importers);
  for (const [importer, raw] of Object.entries(importers)) {
    const entry = asRecord(raw);
    map.walk(importer, 'prod', [
      ...edgesOf(entry.dependencies),
      ...edgesOf(entry.optionalDependencies),
    ]);
    map.walk(importer, 'dev', [
      ...edgesOf(entry.devDependencies),
      ...edgesOf(entry.packageManagerDependencies),
    ]);
  }
  scopes.push(map);
}

/** An item with the widest scope any of these maps gives it (prod over unknown over dev). */
function widest(item: ParsedItem, maps: readonly ScopeMap[]): ParsedItem {
  const rank: Record<DependencyScope, number> = { prod: 2, unknown: 1, dev: 0 };
  let best: ParsedItem | undefined;
  for (const map of maps) {
    const applied = map.apply(item);
    const known = applied.attrs?.direct !== undefined;
    if (!known) continue;
    if (best === undefined || rank[applied.scope ?? 'unknown'] > rank[best.scope ?? 'unknown']) {
      best = applied;
    }
  }
  return best ?? { ...item, scope: 'unknown' };
}

/**
 * pnpm-lock.yaml: every resolved package (all documents of the stream) and declared patch, each
 * package with its scope (see pnpmScopes; a package prod under any importer of any document is
 * prod).
 */
export const parsePnpmLock: Parser = (text) => {
  const packages: ParsedItem[] = [];
  const patches: ParsedItem[] = [];
  const maps: ScopeMap[] = [];
  for (const document of yamlDocuments(text)) {
    const lock = asRecord(document);
    for (const key of Object.keys(asRecord(lock.packages))) {
      const split = pnpmKey(key);
      if (split !== undefined) packages.push(dependency('npm', split.name, split.version));
    }
    for (const [key, entry] of Object.entries(asRecord(lock.patchedDependencies))) {
      patches.push(patchItem(key, stringOf(asRecord(entry).path) ?? stringOf(entry)));
    }
    pnpmScopes(lock, maps);
  }
  return [...packages.map((item) => widest(item, maps)), ...patches];
};

function patchItem(key: string, file: string | undefined): ParsedItem {
  const split = splitAt(key);
  return {
    ecosystem: 'npm',
    kind: 'patch',
    package: split?.name ?? key,
    // A patch named without a version applies to every version of the package.
    version: split?.version ?? '*',
    ...(file === undefined ? {} : { attrs: { patch_file: file.slice(0, FIELD_MAX) } }),
  };
}

/**
 * pnpm-workspace.yaml: its overrides and patchedDependencies. An override key is `name`,
 * `name@selector`, or `parent>name` (scoped to a parent, which may carry a selector itself); its
 * value is the version or range the matching packages are replaced with.
 */
export const parsePnpmWorkspace: Parser = (text) => {
  const items: ParsedItem[] = [];
  for (const document of yamlDocuments(text)) {
    const workspace = asRecord(document);
    for (const [key, value] of Object.entries(asRecord(workspace.overrides))) {
      const target = stringOf(value);
      if (target === undefined) continue;
      const chevron = parentSeparator(key);
      const parent = chevron > 0 ? key.slice(0, chevron) : undefined;
      const child = chevron > 0 ? key.slice(chevron + 1) : key;
      const split = splitAt(child);
      items.push({
        ecosystem: 'npm',
        kind: 'override',
        package: split?.name ?? child,
        version: target,
        attrs: {
          selector: (split?.version ?? '').slice(0, FIELD_MAX),
          ...(parent === undefined ? {} : { parent: parent.slice(0, FIELD_MAX) }),
        },
      });
    }
    for (const [key, file] of Object.entries(asRecord(workspace.patchedDependencies))) {
      items.push(patchItem(key, stringOf(file)));
    }
  }
  return items;
};

/**
 * Where an override key's `parent>child` separator is, or -1: the last `>` between a name or version
 * character and the start of a package name. A `>` of a selector (`glob@>=10.2.0`, `x@>1`) follows
 * `@`, a space or an operator, or is followed by `=` or a digit, so it is never taken for one.
 */
function parentSeparator(key: string): number {
  for (let i = key.length - 2; i > 0; i -= 1) {
    if (key[i] !== '>') continue;
    if (/[A-Za-z0-9_.*)\]-]/.test(key[i - 1] ?? '') && /[@A-Za-z_]/.test(key[i + 1] ?? '')) {
      return i;
    }
  }
  return -1;
}

/**
 * The scope a package-lock entry's flags give it. npm's documentation: `dev` when the package is
 * strictly part of the devDependencies tree; `devOptional` when it is both a dev dependency and an
 * optional dependency of a non-dev dependency, so it installs with that prod package: prod.
 */
function npmLockScope(entry: Record<string, unknown>): DependencyScope {
  return entry.dev === true ? 'dev' : 'prod';
}

/**
 * package-lock.json and npm-shrinkwrap.json: lockfile 2 and 3 `packages`, else lockfile 1's nested
 * `dependencies`, each with its scope from npm's own flags. The importer is the lockfile's folder;
 * a package is direct when the root names it and it sits at the top of node_modules, and its path is
 * where it is nested. An alias is recorded as the package it installs: lockfiles 2 and 3 give that
 * name in the entry, lockfile 1 in the version (`npm:lodash@4.17.20`).
 */
export const parsePackageLock: Parser = (text) => {
  const lock = asRecord(JSON.parse(text));
  const items: ParsedItem[] = [];
  const packages = asRecord(lock.packages);
  const root = asRecord(packages['']);
  const named = new Set(
    [root.dependencies, root.devDependencies, root.optionalDependencies].flatMap((group) =>
      Object.keys(asRecord(group))
    )
  );
  const scoped = (
    name: string,
    found: string,
    scope: DependencyScope,
    trail: string[]
  ): ParsedItem => {
    const direct = trail.length === 1 && named.has(name);
    return {
      ecosystem: 'npm',
      kind: 'dependency',
      package: name,
      version: found,
      scope,
      attrs: {
        ...(scope === 'dev' ? { dev: true } : {}),
        direct,
        importers: scope === 'prod' ? ['.'] : [],
        ...(direct || trail.length > 1
          ? { dep_path: `. > ${trail.join(' > ')}`.slice(0, FIELD_MAX) }
          : {}),
      },
    };
  };
  if (Object.keys(packages).length > 0) {
    for (const [key, raw] of Object.entries(packages)) {
      if (key === '') continue;
      const entry = asRecord(raw);
      if (entry.link === true) continue;
      const name = stringOf(entry.name) ?? key.slice(key.lastIndexOf('node_modules/') + 13);
      const found = stringOf(entry.version);
      if (found === undefined || name === '') continue;
      const trail = key.startsWith('node_modules/')
        ? key.slice('node_modules/'.length).split('/node_modules/')
        : [name];
      items.push(scoped(name, found, npmLockScope(entry), trail));
    }
    return items;
  }
  const lockOneNamed = new Set(Object.keys(asRecord(lock.dependencies)));
  const walk = (dependencies: unknown, depth: number, trail: string[]): void => {
    if (depth > 64) return;
    for (const [name, raw] of Object.entries(asRecord(dependencies))) {
      const entry = asRecord(raw);
      const found = stringOf(entry.version);
      if (found !== undefined) {
        const real = npmAlias(found) ?? { name, version: found };
        const item = scoped(real.name, real.version, npmLockScope(entry), [...trail, name]);
        if (depth === 0 && !lockOneNamed.has(name)) item.attrs = { ...item.attrs, direct: false };
        items.push(item);
      }
      walk(entry.dependencies, depth + 1, [...trail, name]);
    }
  };
  walk(lock.dependencies, 0, []);
  return items;
};

/** A manifest's dependency groups: prod (dependencies, optionalDependencies) and dev. */
function manifestRoots(
  manifest: string | undefined
): { prod: [string, string][]; dev: [string, string][] } | undefined {
  if (manifest === undefined) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(manifest);
  } catch {
    return undefined;
  }
  const json = asRecord(parsed);
  const entries = (group: unknown): [string, string][] =>
    Object.entries(asRecord(group)).flatMap(([name, range]) =>
      typeof range === 'string' ? [[name, range] as [string, string]] : []
    );
  return {
    prod: [...entries(json.dependencies), ...entries(json.optionalDependencies)],
    dev: entries(json.devDependencies),
  };
}

/** One entry of a yarn lockfile: its descriptors, package, version and dependency descriptors. */
interface YarnEntry {
  descriptors: string[];
  name: string;
  version: string;
  workspace: string | undefined;
  dependencies: [string, string][];
}

/** A descriptor's name: everything before the `@` that starts its range (a scope's `@` excluded). */
function descriptorName(descriptor: string): string {
  const at = descriptor.indexOf('@', 1);
  return at <= 0 ? descriptor : descriptor.slice(0, at);
}

/**
 * The package a yarn classic descriptor installs: `lodash-old@npm:lodash@4.17.20` is an alias of
 * `lodash`, any other descriptor names its own package. (A berry entry has its `resolution`.)
 */
export function yarnClassicName(descriptor: string): string {
  const name = descriptorName(descriptor);
  return npmAlias(descriptor.slice(name.length + 1))?.name ?? name;
}

const YARN_NPM_RESOLUTION = /^(@?[^@]+)@(?:npm:|patch:)/;

/** A berry lockfile (YAML): each entry but `__metadata`, with a workspace's folder kept apart. */
function yarnBerryEntries(text: string): YarnEntry[] {
  const document = asRecord(yamlDocuments(text)[0]);
  const entries: YarnEntry[] = [];
  for (const [key, raw] of Object.entries(document)) {
    if (key === '__metadata') continue;
    const entry = asRecord(raw);
    const resolution = stringOf(entry.resolution) ?? '';
    const workspace = /@workspace:(.+)$/.exec(resolution.slice(lastLineStart(resolution)))?.[1];
    const version = stringOf(entry.version) ?? '';
    const npm = YARN_NPM_RESOLUTION.exec(resolution);
    entries.push({
      descriptors: key.split(',').map((part) => part.trim()),
      name: npm?.[1] ?? descriptorName(resolution),
      version: npm === null && workspace === undefined ? '' : version,
      workspace,
      dependencies: Object.entries(asRecord(entry.dependencies)).flatMap(([name, range]) =>
        typeof range === 'string' ? [[name, `${name}@${range}`] as [string, string]] : []
      ),
    });
  }
  return entries;
}

/** A classic (v1) lockfile: blocks of `descriptors:` with `version` and indented dependencies. */
function yarnClassicEntries(text: string): YarnEntry[] {
  const unquote = (value: string): string => value.trim().replace(/^"(.*)"$/, '$1');
  const entries: YarnEntry[] = [];
  let current: YarnEntry | undefined;
  let inDependencies = false;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '' || line.trimStart().startsWith('#')) continue;
    if (!line.startsWith(' ')) {
      if (!line.endsWith(':')) continue;
      current = {
        descriptors: line.slice(0, -1).split(',').map(unquote),
        name: '',
        version: '',
        workspace: undefined,
        dependencies: [],
      };
      current.name = yarnClassicName(current.descriptors[0] ?? '');
      entries.push(current);
      inDependencies = false;
      continue;
    }
    if (current === undefined) continue;
    const indent = line.length - line.trimStart().length;
    const body = line.trim();
    if (indent <= 2) {
      inDependencies = body === 'dependencies:' || body === 'optionalDependencies:';
      const version = /^version\s+"?([^"\s]+)"?$/.exec(body);
      if (version?.[1] !== undefined) current.version = version[1];
      continue;
    }
    if (!inDependencies) continue;
    const dependency = /^("[^"]+"|\S+)\s+(?!\s)"?([^"]*)"?$/.exec(body);
    if (dependency?.[1] !== undefined && dependency[2] !== undefined) {
      const name = unquote(dependency[1]);
      current.dependencies.push([name, `${name}@${dependency[2]}`]);
    }
  }
  return entries;
}

/**
 * yarn.lock, classic (v1) or berry (YAML with `__metadata`): every npm package, a patched one once,
 * workspace entries and other protocols (git, file, link) left out. Scope comes from the manifest
 * beside the lockfile when given: its dependencies and optionalDependencies are prod roots, its
 * devDependencies dev roots, followed through each entry's dependencies by descriptor; any other
 * workspace's dependencies are unknown roots (the lockfile merges a workspace's groups). Without a
 * manifest every package is unknown.
 */
export const parseYarnLock: Parser = (text, context) => {
  const berry = /^__metadata:/m.test(text);
  const entries = berry ? yarnBerryEntries(text) : yarnClassicEntries(text);
  const byDescriptor = new Map<string, YarnEntry>();
  for (const entry of entries) {
    for (const descriptor of entry.descriptors) byDescriptor.set(descriptor, entry);
  }
  const items: ParsedItem[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    if (entry.workspace !== undefined || entry.version === '' || entry.name === '') continue;
    const key = `${entry.name}@${entry.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push(dependency('npm', entry.name, entry.version));
  }
  const roots = manifestRoots(context?.manifest);
  if (roots === undefined) return items.map((item) => ({ ...item, scope: 'unknown' }));
  const nodeOf = (descriptor: string): string | undefined => {
    const candidates = [descriptor];
    const name = descriptorName(descriptor);
    const range = descriptor.slice(name.length + 1);
    if (!range.includes(':')) candidates.push(`${name}@npm:${range}`);
    return candidates.find((candidate) => byDescriptor.has(candidate));
  };
  const map = new ScopeMap(
    (node) => {
      const entry = byDescriptor.get(node);
      return entry === undefined || entry.workspace !== undefined || entry.version === ''
        ? undefined
        : `${entry.name}@${entry.version}`;
    },
    (node) =>
      (byDescriptor.get(node)?.dependencies ?? []).flatMap(([label, descriptor]) => {
        const target = nodeOf(descriptor);
        return target === undefined ? [] : [[label, target] as Edge];
      })
  );
  const edgesOf = (group: [string, string][]): Edge[] =>
    group.flatMap(([name, range]) => {
      const node = nodeOf(`${name}@${range}`);
      return node === undefined ? [] : [[name, node] as Edge];
    });
  map.walk('.', 'prod', edgesOf(roots.prod));
  map.walk('.', 'dev', edgesOf(roots.dev));
  for (const entry of entries) {
    if (entry.workspace === undefined || entry.workspace === '.') continue;
    map.walk(
      entry.workspace,
      'unknown',
      entry.dependencies.flatMap(([label, descriptor]) => {
        const node = nodeOf(descriptor);
        return node === undefined ? [] : [[label, node] as Edge];
      })
    );
  }
  return items.map((item) => map.apply(item));
};

// npm packages served from a CDN, as Deno code imports them: esm.sh, jsDelivr and unpkg.
const CDN_NPM = [
  /^https:\/\/esm\.sh\/(?:v[0-9]+\/)?\*?((?:@[^/@?]+\/)?[^/@?]+)@([^/?]+)/,
  /^https:\/\/cdn\.jsdelivr\.net\/npm\/((?:@[^/@]+\/)?[^/@]+)@([^/]+)/,
  /^https:\/\/unpkg\.com\/((?:@[^/@]+\/)?[^/@]+)@([^/]+)/,
];
const DENO_LAND = /^https:\/\/deno\.land\/(?:x\/)?([A-Za-z0-9_-]+)@([^/]+)(?:\/|$)/;

/** A version as a URL carries it: exact versions only (a range in a URL resolves elsewhere). */
function exactVersion(found: string): string | undefined {
  return /^v?[0-9][0-9A-Za-z.+-]*$/.test(found) ? found : undefined;
}

/**
 * Strips `//` and `/* *\/` comments and trailing commas from JSONC without disturbing string
 * literals (such as `https://` URLs inside strings).
 */
function stripJsonc(text: string): string {
  const withoutComments: string[] = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '"') {
      withoutComments.push(ch);
      i += 1;
      while (i < n) {
        const c = text[i] ?? '';
        withoutComments.push(c);
        if (c === '\\' && i + 1 < n) {
          withoutComments.push(text[i + 1] ?? '');
          i += 2;
          continue;
        }
        i += 1;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < n && text[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') withoutComments.push('\n');
        i += 1;
      }
      if (i + 1 < n) i += 2;
      continue;
    }
    withoutComments.push(ch ?? '');
    i += 1;
  }
  const stripped = withoutComments.join('');
  // Remove trailing commas immediately before `}` or `]` outside strings.
  const out: string[] = [];
  let j = 0;
  const m = stripped.length;
  while (j < m) {
    const ch = stripped[j];
    if (ch === '"') {
      out.push(ch);
      j += 1;
      while (j < m) {
        const c = stripped[j] ?? '';
        out.push(c);
        if (c === '\\' && j + 1 < m) {
          out.push(stripped[j + 1] ?? '');
          j += 2;
          continue;
        }
        j += 1;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < m && /\s/.test(stripped[k] ?? '')) k += 1;
      if (stripped[k] === '}' || stripped[k] === ']') {
        j += 1;
        continue;
      }
    }
    out.push(ch ?? '');
    j += 1;
  }
  return out.join('');
}

/** Splits an `npm:` or `jsr:` specifier (`@scope/pkg@ver/sub` or `pkg@ver/sub`) into name and raw version. */
function splitRegistrySpec(body: string): { name: string; version: string } | undefined {
  const withoutLeading = body.replace(/^\/+/, '');
  if (withoutLeading === '') return undefined;
  const searchFrom = withoutLeading.startsWith('@') ? 1 : 0;
  const at = withoutLeading.indexOf('@', searchFrom);
  if (at <= searchFrom) return undefined;
  const name = withoutLeading.slice(0, at);
  if (name.startsWith('@') && !name.includes('/')) return undefined;
  const rest = withoutLeading.slice(at + 1);
  const stop = rest.search(/[/?#]/);
  const version = (stop < 0 ? rest : rest.slice(0, stop)).trim();
  if (version === '') return undefined;
  return { name, version };
}

function parseDenoTarget(target: string): ParsedItem | undefined {
  const trimmed = target.trim();
  if (
    trimmed === '' ||
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('/')
  ) {
    return undefined;
  }
  if (trimmed.startsWith('npm:')) {
    const split = splitRegistrySpec(trimmed.slice('npm:'.length));
    if (split === undefined) return undefined;
    const exact = exactVersion(split.version);
    return exact !== undefined
      ? {
          ecosystem: 'npm',
          kind: 'dependency',
          package: split.name,
          version: exact.replace(/^v/, ''),
          attrs: { via: 'deno_manifest' },
        }
      : {
          ecosystem: 'npm',
          kind: 'dependency',
          package: split.name,
          version: split.version,
          attrs: { via: 'deno_manifest', pinned: false },
        };
  }
  if (trimmed.startsWith('jsr:')) {
    const split = splitRegistrySpec(trimmed.slice('jsr:'.length));
    if (split === undefined) return undefined;
    const exact = exactVersion(split.version);
    return exact !== undefined
      ? {
          ecosystem: 'jsr',
          kind: 'dependency',
          package: split.name,
          version: exact.replace(/^v/, ''),
          attrs: { via: 'deno_manifest' },
        }
      : {
          ecosystem: 'jsr',
          kind: 'dependency',
          package: split.name,
          version: split.version,
          attrs: { via: 'deno_manifest', pinned: false },
        };
  }
  for (const pattern of CDN_NPM) {
    const match = pattern.exec(trimmed);
    const found = match?.[2] === undefined ? undefined : exactVersion(match[2]);
    if (match?.[1] !== undefined && found !== undefined) {
      return {
        ecosystem: 'npm',
        kind: 'dependency',
        package: match[1],
        version: found.replace(/^v/, ''),
        attrs: { via: 'url' },
      };
    }
  }
  const deno = DENO_LAND.exec(trimmed);
  if (deno?.[1] !== undefined && deno[2] !== undefined) {
    return {
      ecosystem: 'deno',
      kind: 'dependency',
      package: deno[1],
      version: deno[2],
      attrs: { via: 'deno_manifest' },
    };
  }
  return undefined;
}

/**
 * deno.json, deno.jsonc, or import_map.json: extracts pinned `npm:`, `jsr:`, CDN (`esm.sh`,
 * `cdn.jsdelivr.net/npm`, `unpkg.com`), and `deno.land` imports from `imports` and `scopes`.
 */
export const parseDenoManifest: Parser = (text) => {
  const manifest = asRecord(JSON.parse(stripJsonc(text)));
  const items: ParsedItem[] = [];
  const collect = (map: Record<string, unknown>): void => {
    for (const raw of Object.values(map)) {
      if (typeof raw !== 'string') continue;
      const item = parseDenoTarget(raw);
      if (item !== undefined) items.push(item);
    }
  };
  collect(asRecord(manifest.imports));
  for (const scoped of Object.values(asRecord(manifest.scopes))) {
    collect(asRecord(scoped));
  }
  return items;
};

/** deno.lock (versions 3 to 5): npm and JSR packages, and npm packages and deno.land modules by URL. */
export const parseDenoLock: Parser = (text) => {
  const lock = asRecord(JSON.parse(text));
  const nested = asRecord(lock.packages);
  const items: ParsedItem[] = [];
  for (const key of Object.keys(asRecord(lock.npm ?? nested.npm))) {
    // A peer-resolved key appends `_peer@version`.
    const split = splitAt(key.split('_')[0] ?? key);
    if (split !== undefined) items.push(dependency('npm', split.name, split.version));
  }
  for (const key of Object.keys(asRecord(lock.jsr ?? nested.jsr))) {
    const split = splitAt(key);
    if (split !== undefined) items.push(dependency('jsr', split.name, split.version));
  }
  const urls = [...Object.keys(asRecord(lock.remote)), ...Object.values(asRecord(lock.redirects))];
  for (const url of urls) {
    if (typeof url !== 'string') continue;
    for (const pattern of CDN_NPM) {
      const match = pattern.exec(url);
      const found = match?.[2] === undefined ? undefined : exactVersion(match[2]);
      if (match?.[1] !== undefined && found !== undefined) {
        items.push({
          ecosystem: 'npm',
          kind: 'dependency',
          package: match[1],
          version: found,
          attrs: { via: 'url' },
        });
      }
    }
    const deno = DENO_LAND.exec(url);
    if (deno?.[1] !== undefined && deno[2] !== undefined) {
      items.push({ ecosystem: 'deno', kind: 'dependency', package: deno[1], version: deno[2] });
    }
  }
  return items;
};

interface TomlPackage {
  name: string;
  version: string;
  source: unknown;
  entry: Record<string, unknown>;
}

/** The `[[package]]` tables of a TOML lockfile, with name, version, source and the whole table. */
function tomlPackages(text: string): TomlPackage[] {
  const lock = asRecord(parseToml(text));
  const packages = Array.isArray(lock.package) ? lock.package : [];
  const found: TomlPackage[] = [];
  for (const raw of packages) {
    const entry = asRecord(raw);
    const name = stringOf(entry.name);
    const found_ = stringOf(entry.version);
    if (name !== undefined && found_ !== undefined) {
      found.push({ name, version: found_, source: entry.source, entry });
    }
  }
  return found;
}

/**
 * Cargo.lock: every crate from a registry or git; the workspace's own crates have no source. A
 * crate from git is marked (`git`), so no registry is asked about it.
 */
export const parseCargoLock: Parser = (text) =>
  tomlPackages(text)
    .filter((entry) => typeof entry.source === 'string')
    .map((entry) =>
      String(entry.source).startsWith('git+')
        ? { ...dependency('cargo', entry.name, entry.version), attrs: { git: true } }
        : dependency('cargo', entry.name, entry.version)
    );

const LOCAL_SOURCES = ['editable', 'virtual', 'path', 'directory'];

function isLocalUvPackage(entry: TomlPackage): boolean {
  return LOCAL_SOURCES.some((kind) => kind in asRecord(entry.source));
}

/**
 * uv.lock: every package but the project's own (an editable, virtual or path source), with scope.
 * Each local package is an importer (its folder, from its source): its `dependencies` and the
 * groups of its `optional-dependencies` are prod roots, the groups of its `dev-dependencies` dev
 * roots. An edge names a package, and its version and source only when the name has more than one
 * (uv's crates/uv-lock serialize.rs); an edge with `extra` also follows those optional groups.
 */
export const parseUvLock: Parser = (text) => {
  const packages = tomlPackages(text);
  const nodeOf = (entry: TomlPackage): string => `${normalisePypi(entry.name)}@${entry.version}`;
  // By name (how many versions a name has, and its one package when it has one) and by name and
  // version, each built in one pass: a file may hold one name in very many versions.
  const versions = new Map<string, { count: number; only: TomlPackage }>();
  const byVersion = new Map<string, TomlPackage>();
  for (const entry of packages) {
    const name = normalisePypi(entry.name);
    const known = versions.get(name);
    if (known === undefined) versions.set(name, { count: 1, only: entry });
    else known.count += 1;
    if (!byVersion.has(nodeOf(entry))) byVersion.set(nodeOf(entry), entry);
  }
  const nodes = new Map(packages.map((entry) => [nodeOf(entry), entry]));
  // An extra's group can ask for extras in turn, so the edges of one requirement can multiply at
  // every level. Their number over the whole file is bounded, as the walk's steps are, and active
  // (node, extra) pairs plus recursion depth are tracked so cyclic extras never overflow the stack.
  let edgesLeft = UV_EDGES_MAX;
  const UV_EXTRA_DEPTH_MAX = 32;
  const edgesOf = (list: unknown, visiting?: Set<string>, depth = 0): Edge[] => {
    if (depth > UV_EXTRA_DEPTH_MAX || !Array.isArray(list) || list.length === 0) return [];
    const out: Edge[] = [];
    for (const raw of list) {
      const edge = asRecord(raw);
      const name = stringOf(edge.name);
      if (name === undefined) continue;
      edgesLeft -= 1;
      if (edgesLeft < 0) throw new Error(SCOPE_TOO_LARGE);
      const version = stringOf(edge.version);
      const normal = normalisePypi(name);
      const named = versions.get(normal);
      const target =
        version === undefined
          ? named?.count === 1
            ? named.only
            : undefined
          : byVersion.get(`${normal}@${version}`);
      if (target === undefined) continue;
      const node = nodeOf(target);
      out.push([name, node]);
      const extras = Array.isArray(edge.extra) ? edge.extra : undefined;
      if (extras === undefined || extras.length === 0) continue;
      const active = visiting ?? new Set<string>();
      for (const extra of extras) {
        const extraName = String(extra);
        const extraKey = `${node}[${extraName}]`;
        if (active.has(extraKey)) continue;
        const group = asRecord(target.entry['optional-dependencies'])[extraName];
        active.add(extraKey);
        try {
          for (const [label, next] of edgesOf(group, active, depth + 1)) {
            out.push([`${name}[${extraName}] ${label}`, next]);
          }
        } finally {
          active.delete(extraKey);
        }
      }
    }
    return out;
  };
  const groups = (table: unknown): Edge[] =>
    Object.values(asRecord(table)).flatMap((list) => edgesOf(list));
  const map = new ScopeMap(
    (node) => {
      const entry = nodes.get(node);
      return entry === undefined || isLocalUvPackage(entry)
        ? undefined
        : `${entry.name}@${entry.version}`;
    },
    (node) => edgesOf(nodes.get(node)?.entry.dependencies)
  );
  for (const entry of packages.filter(isLocalUvPackage)) {
    const source = asRecord(entry.source);
    const folder =
      LOCAL_SOURCES.map((kind) => stringOf(source[kind])).find((value) => value !== undefined) ??
      '.';
    map.walk(folder, 'prod', [
      ...edgesOf(entry.entry.dependencies),
      ...groups(entry.entry['optional-dependencies']),
    ]);
    map.walk(folder, 'dev', groups(entry.entry['dev-dependencies']));
  }
  return packages
    .filter((entry) => !isLocalUvPackage(entry))
    .map((entry) => map.apply(dependency('pypi', entry.name, entry.version)));
};

/** A PyPI name as PEP 503 compares it. */
function normalisePypi(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

/**
 * poetry.lock: every package but those from a local directory or file, with scope from its
 * `groups` (Poetry 2: prod when `main` is among them) or `category` (older Poetry: `main` or
 * `dev`); unknown when it has neither.
 */
export const parsePoetryLock: Parser = (text) =>
  tomlPackages(text)
    .filter((entry) => {
      const type = stringOf(asRecord(entry.source).type);
      return type !== 'directory' && type !== 'file';
    })
    .map((entry) => {
      const groups = Array.isArray(entry.entry.groups) ? entry.entry.groups : undefined;
      const category = stringOf(entry.entry.category);
      const scope: DependencyScope =
        groups !== undefined
          ? groups.includes('main')
            ? 'prod'
            : 'dev'
          : category === 'main'
            ? 'prod'
            : category === 'dev'
              ? 'dev'
              : 'unknown';
      return { ...dependency('pypi', entry.name, entry.version), scope };
    });

function dependency(ecosystem: InventoryEcosystem, name: string, found: string): ParsedItem {
  return { ecosystem, kind: 'dependency', package: name, version: found };
}

/** Each lookahead ends a run where it stops, so a line that cannot match is given up at once. */
const REQUIREMENT =
  /^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])\s*(?!\s)(?:(\[[^\]]*\])\s*(?!\s))?(.*)$/;

/** A line of a requirements file without its comment. */
function withoutComment(line: string): string {
  // The blank before a `#` can be the character that ends the line before, so it is kept.
  const start = Math.max(lastLineStart(line) - 1, 0);
  return line.slice(0, start) + line.slice(start).replace(/(^|\s)#.*$/, '');
}

/**
 * One version clause of a requirement (`>=2.31`, `==3.*`, `~=1.4.2rc1`). Its version is written as
 * PEP 440 has it, so a measure in a sentence (`< 200ms`, `>= 99.9%`) is not one.
 */
const VERSION_CLAUSE =
  /^(?:===?|~=|!=|<=?|>=?)\s*v?(?:\d+!)?\d[\d.]*(?:\*|[-_]?(?:a|b|c|rc|alpha|beta|pre|preview|post|rev|r|dev)(?![a-z])[\w.+-]*|[+-][\w.-]+)?$/i;
/** A pip option at the start of a line: `-r base.txt`, `--index-url ...`. */
const PIP_OPTION = /^(?:-[rcefi]\s+\S|--[a-z]+(?:-[a-z]+)*(?:[\s=]|$))/;
/** The name of a built package file (`ledger-1.0-py3-none-any.whl`), not of a package. */
const ARCHIVE = /\.(?:whl|egg|zip|tar|t?[gbx]z2?)$/i;

/**
 * The requirements of a pip requirements file, one per line: see parseRequirements. With `strict`,
 * for a file whose name does not say for certain that it is one, a line counts only when the whole
 * of it is a requirement, and the file only when it holds a `==` pin or a pip option: else its
 * words are taken for prose. A range is no sign, because a note on what a system needs is written
 * the same way (`Python >= 3.8`, `Docker`).
 */
function requirementItems(text: string, strict: boolean): ParsedItem[] {
  const backslash = String.fromCharCode(92);
  const lines = text
    .replaceAll(`${backslash}\r\n`, ' ')
    .replaceAll(`${backslash}\n`, ' ')
    .split(/\r?\n/);
  const items: ParsedItem[] = [];
  let evidence = !strict;
  for (const raw of lines) {
    const line = withoutComment(raw).trim();
    if (PIP_OPTION.test(line)) evidence = true;
    if (line === '' || line.startsWith('-') || line.includes('://')) continue;
    const match = REQUIREMENT.exec(line);
    if (match?.[1] === undefined) continue;
    const written = (match[3] ?? '').split(';')[0]?.split(/\s--/)[0]?.trim() ?? '';
    // pip also takes the specifier in parentheses: `Django (==3.2.0)`.
    const inner = /^\(.*\)$/s.test(written) ? written.slice(1, -1).trim() : '';
    const spec = /^[<>=!~]/.test(inner) ? inner : written;
    if (strict) {
      const clauses = spec === '' ? [] : spec.split(',');
      if (!clauses.every((clause) => VERSION_CLAUSE.test(clause.trim()))) continue;
      if (!/[A-Za-z0-9]$/.test(match[1]) || ARCHIVE.test(match[1])) continue;
      if (clauses.some((clause) => clause.trim().startsWith('=='))) evidence = true;
    }
    const pin = /^===?\s*([^\s,]+)$/.exec(spec);
    items.push(
      pin?.[1] !== undefined
        ? { ecosystem: 'pypi', kind: 'dependency', package: match[1], version: pin[1] }
        : {
            ecosystem: 'pypi',
            kind: 'dependency',
            package: match[1],
            version: spec === '' ? '*' : spec,
            attrs: { pinned: false },
          }
    );
  }
  return evidence ? items : [];
}

/**
 * requirements*.txt: each requirement, its version the `==` or `===` pin, else the specifier as
 * written (or `*` when there is none) with pinned false. Options (`-r`, `-e`, `--hash`), comments
 * and URLs are skipped; a line continued with a backslash is joined to the next.
 */
export const parseRequirements: Parser = (text) => requirementItems(text, false);

/**
 * A text file that is pip requirements by its folder or the end of its name
 * (`requirements/base.txt`, `dev-requirements.txt`). Such a file can also be a written
 * specification, so its lines are read strictly: see requirementItems.
 */
export const parseLikelyRequirements: Parser = (text) => requirementItems(text, true);

const USES = /^\s*(?:-\s+)?uses:\s*['"]?([^'"\s#]+)['"]?\s*(?:#\s*(\S+))?/;
const FULL_SHA = /^[0-9a-f]{40}$/;
const TAG_LIKE = /^v?[0-9]+(\.[0-9]+){0,2}([-+][0-9A-Za-z.-]+)?$/;

/**
 * A GitHub Actions workflow: every `uses:` of a job or step. `owner/repo[/path]@ref` is an action
 * pin (package `owner/repo`); `docker://image` is an image. A pin by full commit SHA with a version
 * comment (`# v4.1.1`) is recorded at that version, with the SHA kept beside it; local actions
 * (`./...`) are skipped. Read line by line, so a version comment is not lost to a YAML parser.
 */
export const parseWorkflow: Parser = (text) => {
  const items: ParsedItem[] = [];
  for (const line of text.split(/\r?\n/)) {
    const match = USES.exec(line);
    const target = match?.[1];
    if (target === undefined || target.startsWith('./')) continue;
    if (target.startsWith('docker://')) {
      const image = imageItem(target.slice('docker://'.length));
      if (image !== undefined) items.push(image);
      continue;
    }
    const at = target.lastIndexOf('@');
    if (at <= 0) continue;
    const ref = target.slice(at + 1);
    const parts = target.slice(0, at).split('/');
    if (parts.length < 2 || parts[0] === '' || parts[1] === '') continue;
    const comment = match?.[2];
    const bySha = FULL_SHA.test(ref);
    const tagged = bySha && comment !== undefined && TAG_LIKE.test(comment);
    items.push({
      ecosystem: 'github_actions',
      kind: 'action',
      package: `${parts[0]}/${parts[1]}`,
      version: tagged ? comment : ref,
      attrs: { pinned_by_sha: bySha, ...(bySha ? { sha: ref } : {}) },
    });
  }
  return items;
};

/** An image reference as `[registry/]name[:tag][@digest]`; the version is the tag and digest. */
function imageItem(reference: string): ParsedItem | undefined {
  if (reference === '' || reference.includes('$')) return undefined;
  const at = reference.indexOf('@');
  const named = at >= 0 ? reference.slice(0, at) : reference;
  const digest = at >= 0 ? reference.slice(at) : '';
  const colon = named.lastIndexOf(':');
  const hasTag = colon > named.lastIndexOf('/');
  const name = hasTag ? named.slice(0, colon) : named;
  const tag = hasTag ? named.slice(colon + 1) : digest === '' ? 'latest' : '';
  return { ecosystem: 'docker', kind: 'image', package: name, version: `${tag}${digest}` };
}

/**
 * A Dockerfile: the image of every `FROM`, with `ARG` defaults substituted, leaving out `scratch`
 * and the names of earlier build stages (`FROM build AS ...`).
 */
export const parseDockerfile: Parser = (text) => {
  const backslash = String.fromCharCode(92);
  const lines = text.replaceAll(`${backslash}\n`, ' ').split(/\r?\n/);
  const args = new Map<string, string>();
  const stages = new Set<string>();
  const items: ParsedItem[] = [];
  for (const raw of lines) {
    const line = raw.trim();
    const arg = /^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S+))/i.exec(line);
    if (arg?.[1] !== undefined) {
      args.set(arg[1], arg[2] ?? arg[3] ?? arg[4] ?? '');
      continue;
    }
    const from = /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from?.[1] === undefined) continue;
    const reference = from[1].replace(
      /\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g,
      (whole, name: string) => args.get(name) ?? whole
    );
    const lower = reference.toLowerCase();
    // Checked against the stages named before this line, then this one's name is added.
    const isStage = stages.has(lower);
    if (from[2] !== undefined) stages.add(from[2].toLowerCase());
    if (lower === 'scratch' || isStage) continue;
    const image = imageItem(reference);
    if (image !== undefined) items.push(image);
  }
  return items;
};

/** .nvmrc: the Node version it names. */
export const parseNvmrc: Parser = (text) => {
  const found = text.split(/\r?\n/)[0]?.trim() ?? '';
  return found === ''
    ? []
    : [{ ecosystem: 'runtime', kind: 'runtime', package: 'node', version: found }];
};

/** package.json: its engines (node, pnpm, npm and others) and its packageManager. */
export const parsePackageJson: Parser = (text) => {
  const manifest = asRecord(JSON.parse(text));
  const items: ParsedItem[] = [];
  for (const [engine, range] of Object.entries(asRecord(manifest.engines))) {
    const found = stringOf(range);
    if (found !== undefined) {
      items.push({
        ecosystem: 'runtime',
        kind: 'runtime',
        package: engine,
        version: found,
        attrs: { from: 'engines' },
      });
    }
  }
  const manager = stringOf(manifest.packageManager);
  const split = manager === undefined ? undefined : splitAt(manager);
  if (split !== undefined) {
    items.push({
      ecosystem: 'runtime',
      kind: 'runtime',
      package: split.name,
      // The integrity hash after `+` is not part of the version.
      version: split.version.split('+')[0] ?? split.version,
      attrs: { from: 'packageManager' },
    });
  }
  return items;
};

/** rust-toolchain.toml (its [toolchain] channel) or a plain rust-toolchain file (its first line). */
export const parseRustToolchain: Parser = (text) => {
  let channel: string | undefined;
  if (/^[^\S\n\r\u2028\u2029]*\[toolchain\]/m.test(text)) {
    channel = stringOf(asRecord(asRecord(parseToml(text)).toolchain).channel);
  } else {
    channel = text.split(/\r?\n/)[0]?.trim();
  }
  return channel === undefined || channel === ''
    ? []
    : [{ ecosystem: 'runtime', kind: 'runtime', package: 'rust', version: channel }];
};

/**
 * Directories whose files are never read: installed or vendored packages, and test data. A test
 * fixture's lockfile names what a test feeds a parser, not what the repository runs; the first live
 * run filed 54 findings from this repository's own parser fixtures before this list held them.
 */
const SKIPPED_DIRECTORIES: ReadonlySet<string> = new Set([
  'node_modules',
  'vendor',
  'fixtures',
  '__fixtures__',
  'testdata',
]);

/** Whether `filePath` sits under a folder of SKIPPED_DIRECTORIES, whose files are never read. */
export function skippedPath(filePath: string): boolean {
  return filePath
    .split('/')
    .slice(0, -1)
    .some((segment) => SKIPPED_DIRECTORIES.has(segment));
}

/**
 * Whether a file name (no directory) names a container build file, read as a Dockerfile: Docker's
 * `Dockerfile` and Podman's `Containerfile`, alone, with a suffix (`Dockerfile.dev`) or as a suffix
 * (`api.Dockerfile`), but not an ignore file (`Dockerfile.dockerignore`).
 */
export function isContainerFileName(base: string): boolean {
  if (base.endsWith('.dockerignore')) return false;
  return /^(?:(?:Dockerfile|Containerfile)(?:\.[A-Za-z0-9_.-]+)?|.+\.(?:Dockerfile|Containerfile))$/.test(
    base
  );
}

/** pip-compile style pins: the same format whether the file ends in .txt or .lock. */
const REQUIREMENTS_NAME = /^requirements.*\.(?:txt|lock)$/;
/** `dev-requirements.txt`, or any .txt file directly in a `requirements` folder. */
const LIKELY_REQUIREMENTS = /(?:[^/][._-]requirements|(?:^|\/)requirements\/[^/]+)\.txt$/;

/**
 * Whether the inventory reads the file at `filePath` as pip requirements: `requirements*.txt` or
 * `requirements*.lock`, `<prefix>-requirements.txt` (`.` and `_` also separate the prefix), and a
 * .txt file directly in a folder named `requirements`. The one place that says which names count.
 */
export function isRequirementsFile(filePath: string): boolean {
  return (
    !skippedPath(filePath) &&
    (REQUIREMENTS_NAME.test(path.posix.basename(filePath)) || LIKELY_REQUIREMENTS.test(filePath))
  );
}

/**
 * The parser for a file at `filePath` (relative to the repository root), or undefined for a file
 * the inventory does not read, including any under a directory of SKIPPED_DIRECTORIES.
 */
export function parserFor(filePath: string): Parser | undefined {
  if (skippedPath(filePath)) return undefined;
  const base = path.posix.basename(filePath);
  if (base === 'pnpm-lock.yaml') return parsePnpmLock;
  if (base === 'pnpm-workspace.yaml') return parsePnpmWorkspace;
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return parsePackageLock;
  if (base === 'yarn.lock') return parseYarnLock;
  if (base === 'deno.lock') return parseDenoLock;
  if (base === 'deno.json' || base === 'deno.jsonc' || base === 'import_map.json') {
    return parseDenoManifest;
  }
  if (base === 'Cargo.lock') return parseCargoLock;
  if (base === 'uv.lock') return parseUvLock;
  if (base === 'poetry.lock') return parsePoetryLock;
  if (isRequirementsFile(filePath))
    return REQUIREMENTS_NAME.test(base) ? parseRequirements : parseLikelyRequirements;
  if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(filePath)) return parseWorkflow;
  if (isContainerFileName(base)) return parseDockerfile;
  if (base === '.nvmrc') return parseNvmrc;
  if (base === 'package.json') return parsePackageJson;
  if (base === 'rust-toolchain' || base === 'rust-toolchain.toml') return parseRustToolchain;
  return undefined;
}
