// A streaming reader of one image layer's tar archive (POSIX ustar, with pax `x` headers and GNU
// `L` long names), keeping only the files the caller wants and noting the layer's whiteouts.

const BLOCK = 512;

export interface LayerEntry {
  /** The path without a leading `./` or `/`. */
  path: string;
  /** The file's bytes; undefined when it was bigger than its cap. */
  bytes: Buffer | undefined;
}

export interface LayerRead {
  files: LayerEntry[];
  /** Paths this layer deletes from the layers below (`.wh.<name>`). */
  removed: string[];
  /** Directories this layer empties of everything below it (`.wh..wh..opq`). */
  opaque: string[];
  entries: number;
  /** Actual compressed bytes streamed from the registry for this layer (when read via ImageClient). */
  packedBytes?: number;
}

export class TarMalformed extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TarMalformed';
  }
}

export class TarTooManyEntries extends Error {
  constructor() {
    super('the layer holds more entries than the cap');
    this.name = 'TarTooManyEntries';
  }
}

export class TarTooLarge extends Error {
  constructor() {
    super('the kept files in the layer exceed the cap');
    this.name = 'TarTooLarge';
  }
}

export const LAYER_ENTRIES_MAX = 500_000;
export const LAYER_KEPT_MAX_BYTES = 128 * 1024 * 1024;

export function cleanPath(path: string): string {
  return path
    .replace(/^(\.\/)+/, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');
}

function text(block: Buffer, start: number, length: number): string {
  const field = block.subarray(start, start + length);
  const end = field.indexOf(0);
  return field.subarray(0, end < 0 ? field.length : end).toString('utf8');
}

function octal(block: Buffer, start: number, length: number): number {
  const field = block.subarray(start, start + length);
  if (((field[0] ?? 0) & 0x80) !== 0) {
    let value = 0;
    for (let k = 1; k < field.length; k += 1) value = value * 256 + (field[k] ?? 0);
    return value;
  }
  const digits = text(block, start, length).trim();
  if (digits === '') return 0;
  if (!/^[0-7]+$/.test(digits)) throw new TarMalformed('a tar header has a size that is not octal');
  return parseInt(digits, 8);
}

function checksumOk(block: Buffer): boolean {
  const stored = text(block, 148, 8).trim();
  if (!/^[0-7]+$/.test(stored)) return false;
  let sum = 0;
  for (let k = 0; k < BLOCK; k += 1) sum += k >= 148 && k < 156 ? 32 : (block[k] ?? 0);
  return sum === parseInt(stored, 8);
}

function paxPath(data: Buffer): string | undefined {
  let at = 0;
  let found: string | undefined;
  while (at < data.length) {
    const space = data.indexOf(32, at);
    if (space < 0) break;
    const length = Number(data.subarray(at, space).toString('ascii'));
    if (!Number.isInteger(length) || length <= 0 || at + length > data.length) break;
    const record = data.subarray(space + 1, at + length - 1).toString('utf8');
    const equals = record.indexOf('=');
    if (equals > 0 && record.slice(0, equals) === 'path') found = record.slice(equals + 1);
    at += length;
  }
  return found;
}

const META_MAX = 64 * 1024;

export async function readLayerTar(
  chunks: AsyncIterable<Buffer>,
  wanted: (path: string) => number,
  maxEntries: number = LAYER_ENTRIES_MAX,
  maxKept: number = LAYER_KEPT_MAX_BYTES
): Promise<LayerRead> {
  const keptFiles = new Map<string, Buffer | undefined>();
  const removed = new Set<string>();
  const opaque = new Set<string>();
  let entries = 0;
  let keptBytes = 0;
  let buffer: Buffer = Buffer.alloc(0);
  type State =
    | { kind: 'header' }
    | { kind: 'skip'; left: number }
    | {
        kind: 'keep';
        left: number;
        pad: number;
        path: string;
        parts: Buffer[];
        cap: number;
        over: boolean;
      }
    | { kind: 'meta'; left: number; pad: number; type: 'x' | 'L'; parts: Buffer[] };
  let state: State = { kind: 'header' };
  let nextPath: string | undefined;
  let zeroBlocks = 0;
  let ended = false;
  for await (const chunk of chunks) {
    if (ended) continue;
    buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
    for (;;) {
      if (state.kind === 'skip') {
        const take = Math.min(state.left, buffer.length);
        buffer = buffer.subarray(take);
        state.left -= take;
        if (state.left > 0) break;
        state = { kind: 'header' };
        continue;
      }
      if (state.kind === 'keep' || state.kind === 'meta') {
        const take = Math.min(state.left, buffer.length);
        if (state.kind === 'keep' && !state.over) state.parts.push(buffer.subarray(0, take));
        if (state.kind === 'meta') state.parts.push(buffer.subarray(0, take));
        buffer = buffer.subarray(take);
        state.left -= take;
        if (state.left > 0) break;
        if (state.kind === 'keep') {
          const data = state.over ? undefined : Buffer.concat(state.parts);
          keptBytes += data?.length ?? 0;
          if (keptBytes > maxKept) throw new TarTooLarge();
          keptFiles.set(state.path, data);
        } else {
          const data = Buffer.concat(state.parts);
          nextPath =
            state.type === 'L'
              ? data.toString('utf8').replace(/\0+$/, '')
              : (paxPath(data) ?? nextPath);
        }
        state = { kind: 'skip', left: state.pad };
        continue;
      }
      if (buffer.length < BLOCK) break;
      const block = buffer.subarray(0, BLOCK);
      buffer = buffer.subarray(BLOCK);
      if (block.every((byte) => byte === 0)) {
        zeroBlocks += 1;
        if (zeroBlocks >= 2) {
          ended = true;
          buffer = Buffer.alloc(0);
          break;
        }
        continue;
      }
      zeroBlocks = 0;
      if (!checksumOk(block)) throw new TarMalformed('a tar header has a wrong checksum');
      const size = octal(block, 124, 12);
      const pad = (BLOCK - (size % BLOCK)) % BLOCK;
      const type = String.fromCharCode(block[156] ?? 0);
      if (type === 'x' || type === 'L') {
        if (size > META_MAX) throw new TarMalformed('a tar extended header is too long');
        state = { kind: 'meta', left: size, pad, type, parts: [] };
        continue;
      }
      if (type === 'g') {
        state = { kind: 'skip', left: size + pad };
        continue;
      }
      const prefix = text(block, 345, 155);
      const name = text(block, 0, 100);
      const path = cleanPath(nextPath ?? (prefix === '' ? name : `${prefix}/${name}`));
      nextPath = undefined;
      entries += 1;
      if (entries > maxEntries) throw new TarTooManyEntries();
      const slash = path.lastIndexOf('/');
      const base = path.slice(slash + 1);
      const dir = slash < 0 ? '' : path.slice(0, slash);
      if (base === '.wh..wh..opq') {
        if (!opaque.has(dir)) {
          keptBytes += Buffer.byteLength(dir, 'utf8') + 64;
          if (keptBytes > maxKept) throw new TarTooLarge();
          opaque.add(dir);
        }
      } else if (base.startsWith('.wh.')) {
        const target = dir === '' ? base.slice(4) : `${dir}/${base.slice(4)}`;
        if (!removed.has(target)) {
          keptBytes += Buffer.byteLength(target, 'utf8') + 64;
          if (keptBytes > maxKept) throw new TarTooLarge();
          removed.add(target);
        }
      }
      const regular = type === '0' || type === '\0';
      const cap = regular && !base.startsWith('.wh.') ? wanted(path) : 0;
      if (cap > 0) {
        const previous = keptFiles.get(path);
        if (previous !== undefined) keptBytes -= previous.length;
        keptFiles.delete(path);
        const over = size > cap;
        if (!over && keptBytes + size > maxKept) throw new TarTooLarge();
        state = { kind: 'keep', left: size, pad, path, parts: [], cap, over };
      } else {
        state = { kind: 'skip', left: size + pad };
      }
    }
  }
  if (state.kind !== 'header' || buffer.length > 0) {
    throw new TarMalformed('the layer ends inside a tar entry');
  }
  return {
    files: [...keptFiles.entries()].map(([path, bytes]) => ({ path, bytes })),
    removed: [...removed],
    opaque: [...opaque],
    entries,
  };
}

export function applyLayer(files: Map<string, Buffer | undefined>, layer: LayerRead): void {
  for (const dir of layer.opaque) {
    for (const path of [...files.keys()]) {
      if (dir === '' || path.startsWith(`${dir}/`)) files.delete(path);
    }
  }
  for (const gone of layer.removed) {
    for (const path of [...files.keys()]) {
      if (path === gone || path.startsWith(`${gone}/`)) files.delete(path);
    }
  }
  for (const file of layer.files) files.set(file.path, file.bytes);
}

export function applyLayers(layers: readonly LayerRead[]): Map<string, Buffer | undefined> {
  const files = new Map<string, Buffer | undefined>();
  for (const layer of layers) applyLayer(files, layer);
  return files;
}
