// Small tar archives built in memory, for the image tests: no fixture file, no registry.

export interface FixtureEntry {
  path: string;
  /** File content; a directory when `type` is '5'. */
  content?: string | Buffer;
  type?: '0' | '5' | '2' | 'x' | 'L';
  /** A pax `path` record placed before this entry (for a path over 100 characters). */
  pax?: boolean;
}

function header(name: string, size: number, type: string): Buffer {
  const block = Buffer.alloc(512, 0);
  block.write(name.slice(0, 100), 0, 'utf8');
  block.write('0000644', 100, 'ascii');
  block.write('0000000', 108, 'ascii');
  block.write('0000000', 116, 'ascii');
  block.write(size.toString(8).padStart(11, '0'), 124, 'ascii');
  block.write('00000000000', 136, 'ascii');
  block.write('        ', 148, 'ascii');
  block.write(type, 156, 'ascii');
  block.write('ustar', 257, 'ascii');
  block.write('00', 263, 'ascii');
  let sum = 0;
  for (const byte of block) sum += byte;
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
  return block;
}

function padded(data: Buffer): Buffer {
  const pad = (512 - (data.length % 512)) % 512;
  return Buffer.concat([data, Buffer.alloc(pad, 0)]);
}

export function tarOf(entries: readonly FixtureEntry[]): Buffer {
  const parts: Buffer[] = [];
  for (const entry of entries) {
    const data = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content ?? '');
    if (entry.pax === true) {
      const body = ` path=${entry.path}\n`;
      let length = body.length;
      while (`${String(length)}${body}`.length !== length)
        length = `${String(length)}${body}`.length;
      const record = Buffer.from(`${String(length)}${body}`);
      parts.push(header('PaxHeader', record.length, 'x'), padded(record));
    }
    const type = entry.type ?? '0';
    parts.push(
      header(entry.pax === true ? 'short' : entry.path, type === '5' ? 0 : data.length, type)
    );
    if (type !== '5') parts.push(padded(data));
  }
  parts.push(Buffer.alloc(1024, 0));
  return Buffer.concat(parts);
}

export async function* chunked(data: Buffer, size = 300): AsyncGenerator<Buffer> {
  for (let at = 0; at < data.length; at += size) {
    await Promise.resolve();
    yield data.subarray(at, at + size);
  }
}
