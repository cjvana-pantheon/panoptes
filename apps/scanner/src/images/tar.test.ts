import { describe, expect, it } from 'vitest';
import { chunked, tarOf } from './tar-fixture.js';
import {
  TarMalformed,
  TarTooLarge,
  TarTooManyEntries,
  applyLayer,
  applyLayers,
  readLayerTar,
} from './tar.js';

const want = (path: string): number =>
  path === 'etc/os-release' || path.startsWith('var/lib/dpkg/status') ? 100 : 0;

describe('readLayerTar', () => {
  it('keeps only the wanted files, across chunk edges, and notes whiteouts', async () => {
    const layer = tarOf([
      { path: './etc/', type: '5' },
      { path: './etc/os-release', content: 'ID=debian\nVERSION_ID="12"\n' },
      { path: 'usr/bin/big', content: Buffer.alloc(5000, 7) },
      { path: 'var/lib/dpkg/status', content: 'x'.repeat(150) },
      { path: 'opt/.wh.gone', content: '' },
      { path: 'srv/.wh..wh..opq', content: '' },
      { path: `var/lib/dpkg/status.d/${'p'.repeat(120)}`, content: 'Package: p\n', pax: true },
    ]);
    const read = await readLayerTar(chunked(layer, 123), want);
    expect(
      read.files.map((file) => [file.path, file.bytes?.toString('utf8') ?? 'over cap'])
    ).toEqual([
      ['etc/os-release', 'ID=debian\nVERSION_ID="12"\n'],
      ['var/lib/dpkg/status', 'over cap'],
      [`var/lib/dpkg/status.d/${'p'.repeat(120)}`, 'Package: p\n'],
    ]);
    expect(read.removed).toEqual(['opt/gone']);
    expect(read.opaque).toEqual(['srv']);
    expect(read.entries).toBe(7);
  });

  it('gives up on a layer past its entry cap', async () => {
    const layer = tarOf([
      { path: 'a', content: '1' },
      { path: 'b', content: '2' },
      { path: 'c', content: '3' },
    ]);
    await expect(readLayerTar(chunked(layer), want, 2)).rejects.toThrow(TarTooManyEntries);
    expect((await readLayerTar(chunked(layer), want, 3)).entries).toBe(3);
  });

  it('refuses a damaged header and a cut archive', async () => {
    const layer = tarOf([{ path: 'etc/os-release', content: 'ID=alpine\n' }]);
    const damaged = Buffer.from(layer);
    damaged[10] = 65;
    await expect(readLayerTar(chunked(damaged), want)).rejects.toThrow(TarMalformed);
    await expect(readLayerTar(chunked(layer.subarray(0, 600)), want)).rejects.toThrow(TarMalformed);
  });

  it('deduplicates repeated kept paths and enforces the per-layer kept-bytes cap', async () => {
    const repeated = tarOf([
      { path: 'var/lib/dpkg/status', content: 'a'.repeat(80) },
      { path: 'var/lib/dpkg/status', content: 'b'.repeat(80) },
      { path: 'var/lib/dpkg/status', content: 'c'.repeat(80) },
    ]);
    const deduped = await readLayerTar(chunked(repeated), want, 100, 100);
    expect(deduped.files).toHaveLength(1);
    expect(deduped.files[0]?.bytes?.toString('utf8')).toBe('c'.repeat(80));

    const manyDistinct = tarOf([
      { path: 'var/lib/dpkg/status.d/p1', content: 'a'.repeat(50) },
      { path: 'var/lib/dpkg/status.d/p2', content: 'b'.repeat(50) },
      { path: 'var/lib/dpkg/status.d/p3', content: 'c'.repeat(50) },
    ]);
    await expect(readLayerTar(chunked(manyDistinct), want, 100, 120)).rejects.toThrow(TarTooLarge);
    const merged = new Map<string, Buffer | undefined>();
    applyLayer(merged, deduped);
    expect(merged.get('var/lib/dpkg/status')?.toString('utf8')).toBe('c'.repeat(80));
  });

  it('caps whiteout sets (removed and opaque) against maxKept to prevent PAX whiteout OOM bombs', async () => {
    const whiteouts = tarOf(
      Array.from({ length: 10 }, (_, n) => ({
        path: `dir/.wh.${'w'.repeat(120)}_${String(n)}`,
        content: '',
        pax: true,
      }))
    );
    await expect(readLayerTar(chunked(whiteouts), want, 100, 500)).rejects.toThrow(TarTooLarge);
  });
});

describe('applyLayers', () => {
  it('lets a later layer replace a file, a whiteout remove one, an opaque directory empty one', async () => {
    const base = await readLayerTar(
      chunked(
        tarOf([
          { path: 'etc/os-release', content: 'ID=debian\n' },
          { path: 'var/lib/dpkg/status', content: 'old' },
          { path: 'var/lib/dpkg/status.d/a', content: 'a' },
        ])
      ),
      want
    );
    const upper = await readLayerTar(
      chunked(
        tarOf([
          { path: 'var/lib/dpkg/status', content: 'new' },
          { path: 'etc/.wh.os-release', content: '' },
          { path: 'var/lib/dpkg/status.d/.wh..wh..opq', content: '' },
        ])
      ),
      want
    );
    const files = applyLayers([base, upper]);
    expect([...files].map(([path, bytes]) => [path, bytes?.toString('utf8')])).toEqual([
      ['var/lib/dpkg/status', 'new'],
    ]);
  });
});
