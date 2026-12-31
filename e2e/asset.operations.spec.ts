import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { expect, test } from './desk.js';

test('serve every emitted module, font and stylesheet intact through the real HTTP server', async ({
  desk,
}) => {
  const build = 'apps/site/dist';
  const assets = await readdir(join(build, 'assets'));
  expect(assets.some((x) => x.endsWith('.js'))).toBe(true);
  expect(assets.some((x) => x.endsWith('.css'))).toBe(true);
  expect(assets.some((x) => x.endsWith('.woff2'))).toBe(true);
  expect(assets.filter((n) => n.startsWith('assembly') && n.endsWith('.webp'))).toHaveLength(2);
  for (const filename of [
    'index.html',
    'logo-panoptes.svg',
    'panoptes-mark.svg',
    'panoptes-wordmark.svg',
    'favicon.png',
    'repository.svg',
    'NOTICE.txt',
    ...assets.map((n) => 'assets/' + n),
  ]) {
    const response = await fetch(desk.origin + '/' + filename);
    expect(response.status, filename).toBe(200);
    if (filename.startsWith('assets/'))
      expect(response.headers.get('cache-control')).toContain('immutable');
    if (filename.endsWith('.webp')) expect(response.headers.get('content-type')).toBe('image/webp');
    if (filename.endsWith('.js'))
      expect(response.headers.get('content-type')).toContain('javascript');
    const body = Buffer.from(await response.arrayBuffer());
    if (filename === 'NOTICE.txt') {
      expect(response.headers.get('content-type')).toContain('text/plain');
      const text = body.toString('utf8');
      for (const item of [
        'All rights reserved',
        'Bricolage Grotesque Project Authors',
        'Inter Project Authors',
        'JetBrains Mono Project Authors',
        'Phosphor Icons',
        '@fontsource-variable/jetbrains-mono@',
        '@fontsource-variable/bricolage-grotesque@',
        '@fontsource-variable/inter@',
        'react-dom@',
        'postgres@',
        'zod@',
        'hono@',
        'tailwindcss@',
        'SIL OPEN FONT LICENSE',
      ])
        expect(text).toContain(item);
      expect(text).not.toContain(process.cwd());
    }
    let emitted = await readFile(join(build, filename));
    // The server adds one tag to the page: the public address of this installation.
    if (filename === 'index.html')
      emitted = Buffer.from(
        emitted
          .toString('utf8')
          .replace(
            '<head>',
            '<head><meta name="panoptes-public-origin" content="' + desk.origin + '">'
          )
      );
    expect(body.equals(emitted), filename).toBe(true);
  }
});
