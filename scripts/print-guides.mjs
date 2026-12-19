// Print the same self-contained pages contributors use. No network or live app.
import { chromium } from '@playwright/test';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import './brand.mjs';

const root = join(import.meta.dirname, '..');
const dist = join(root, 'dist');
const src = join(root, 'apps/site');
const folder = join(dist, 'identity');
const out = (file) => join(folder, file);
mkdirSync(out('fonts'), { recursive: true });
const credit = (font) =>
  readFileSync(join(src, 'node_modules/@fontsource-variable', font, 'LICENSE'), 'utf8');
const credits = [];
const styles = readFileSync(join(src, 'src/brand.css'), 'utf8').replace(
  /@fontsource-variable\/([\w-]+)\/files\/([\w-]+\.woff2)/g,
  (source, font, file) => {
    copyFileSync(join(src, 'node_modules', source), out('fonts/' + file));
    credits.push(credit(font));
    return './fonts/' + file;
  }
);
writeFileSync(out('brand.css'), styles);
copyFileSync(join(src, 'src/parts.css'), out('parts.css'));
for (const name of ['favicon.png', 'logo-panoptes.svg', 'repository.svg']) {
  copyFileSync(join(src, 'public', name), out(name));
}
for (const name of ['assembly.webp', 'assembly-small.webp']) {
  copyFileSync(join(src, 'src/screens', name), out(name));
}
copyFileSync(join(root, 'brand/assembly.py'), out('assembly.py'));
copyFileSync(join(dist, 'panoptes.tokens.json'), out('panoptes.tokens.json'));
const text = (path) => readFileSync(join(root, path), 'utf8');
credits.push(text('apps/site/node_modules/@phosphor-icons/react/LICENSE'));
writeFileSync(out('NOTICES.txt'), [text('LICENSE'), ...credits].join('\n\n'));
writeFileSync(
  out('README.txt'),
  [
    'Panoptes',
    '',
    'Open brand.html for the identity and copy guide. Open design.html for interactive, fictional examples. The PDFs are print editions of the same material.',
    '',
    'Use logo-panoptes.svg unchanged. The layered model, line drawing and preview are separate from the logo. Follow the clear space and background rules in the identity guide.',
    '',
    'Use assembly.webp (1800 × 1692) for the main illustration and assembly-small.webp (800 × 752) for small screens. Use repository.svg as a fallback.',
    '',
    'To render a new copy, start in an empty folder. Run Blender 5.2 twice with IMAGE=assembly and IMAGE=assembly-small. Set METAL=1 for an Apple GPU. Both files have transparent backgrounds.',
    'IMAGE=assembly blender --background --factory-startup --disable-autoexec -noaudio --python-exit-code 1 --python /path/to/assembly.py',
    '',
    'Keep the fonts folder next to brand.css. Load brand.css before parts.css. For design tools, start with panoptes.tokens.json. See NOTICES.txt for the included licenses.',
  ].join('\n') + '\n'
);

const browser = await chromium.launch();
try {
  for (const name of ['brand', 'design']) {
    const file = out(name + '.html');
    copyFileSync(join(dist, name + '.html'), file);
    const page = await browser.newPage({
      viewport: { width: 1280, height: 820 },
      reducedMotion: 'reduce',
    });
    await page.context().setOffline(true);
    const issues = [];
    page.on('pageerror', (e) => issues.push(e.message));
    page.on('request', (r) => {
      if (/^https?:/.test(r.url())) issues.push('External resource in ' + name);
    });
    await page.emulateMedia({ media: 'print' });
    await page.goto(pathToFileURL(file).href);
    const pages = await page.evaluate(async () => {
      /* global document */
      await document.fonts.ready;
      await Promise.all([...document.images].map((img) => img.decode()));
      if ([...document.fonts].some((f) => f.status !== 'loaded'))
        throw new Error('A guide font is unavailable.');
      const sheets = [...document.querySelectorAll('.page')];
      for (const sheet of sheets) {
        const bottom = Math.max(
          ...[...sheet.children].map((el) => el.getBoundingClientRect().bottom)
        );
        if (
          sheet.scrollWidth > sheet.clientWidth ||
          sheet.getBoundingClientRect().bottom - bottom < 28
        )
          throw new Error('Check print layout in ' + sheet.parentElement.id);
      }
      return sheets.length;
    });
    await page.pdf({
      path: out(name + '.pdf'),
      preferCSSPageSize: true,
      printBackground: true,
      outline: true,
      tagged: true,
    });
    console.log('Printed ' + pages + ' pages for ' + name + '.');
    if (name === 'brand') {
      await page.emulateMedia({ media: 'screen' });
      await page.setViewportSize({ width: 1280, height: 640 });
      await page.addStyleTag({
        content:
          'body{background:var(--ink-0)}.social-frame{width:1280px;position:fixed;top:0;left:0;z-index:40;margin:0!important}html{overflow:hidden}',
      });
      const png = await page
        .locator('.social-card')
        .screenshot({ path: out('panoptes-preview.png') });
      if (png.length >= 1_000_000 || png.readUInt32BE(16) !== 1280 || png.readUInt32BE(20) !== 640)
        throw new Error('Check the size of the repository preview.');
    }
    if (issues.length) throw new Error(issues.join('\n'));
    await page.close();
  }
} finally {
  await browser.close();
}
console.log('Wrote the portable files in dist/identity.');
