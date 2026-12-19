// The editable guides are ordinary Markdown. HTML examples and measurements are
// added during the build, so the distributed files need no server or CDN.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { findingTrace } from '../apps/site/src/screens/finding-trace.ts';
import { icons } from '../apps/site/guide-icons.mjs';
import { marked } from 'marked';

const root = join(import.meta.dirname, '..');
const read = (file) => readFileSync(join(root, file), 'utf8');
const data = (file, type) =>
  'data:' + type + ';base64,' + readFileSync(join(root, file)).toString('base64');
const tokens = read('apps/site/src/brand.css');
const fonts = new Set();
// These fonts are embedded. A first print must use the same typefaces as a
// reload, even if the browser has already painted its fallback.
const base = tokens
  .replace(/font-display:\s*optional;/g, 'font-display: swap;')
  .replace(/@fontsource-variable\/([\w-]+)\/files\/([\w-]+\.woff2)/g, (file, font) => {
    fonts.add(font);
    return data('apps/site/node_modules/' + file, 'font/woff2');
  });
if (fonts.size !== 3) throw new Error('Expected three typefaces.');
const bodyStyles = base + '\n' + read('apps/site/src/parts.css') + '\n' + read('brand/guide.css');
const notices = Array.from(fonts, (font) =>
  read('apps/site/node_modules/@fontsource-variable/' + font + '/LICENSE')
).join('\n\n');
const escape = (value) =>
  value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
const swatches = Object.fromEntries(
  [...tokens.matchAll(/--([\w-]+):\s*(#[a-fA-F0-9]{6})/g)].map(([, key, value]) => [key, value])
);
const channels = (key) => {
  if (!swatches[key]) throw new Error('Missing color ' + key);
  return swatches[key]
    .slice(1)
    .match(/../g)
    .map((pair) => parseInt(pair, 16) / 255);
};
function luminance(key) {
  const [r, g, b] = channels(key).map((v) =>
    v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
  );
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(f, b) {
  const l = luminance(f),
    r = luminance(b);
  return (Math.max(l, r) + 0.05) / (Math.min(l, r) + 0.05);
}
const palette = [
  ['Canvas', 'desk-canvas'],
  ['Panel', 'desk-panel'],
  ['Hover', 'desk-hover'],
  ['Hairline', 'desk-line'],
  ['Field edge', 'ink-4'],
  ['Text', 'ink-fg'],
  ['Secondary', 'desk-body'],
  ['Hint', 'desk-label'],
  ['Paper', 'paper-0'],
  ['Paper inset', 'paper-1'],
  ['Primary action', 'signal'],
  ['Hover', 'signal-hover'],
  ['Pass / Go', 'status-go'],
  ['Warn / High', 'status-warn'],
  ['Fail / Critical', 'status-stop'],
]
  .map(([name, token], index) => {
    const text = index < 5 ? 'ink-fg' : 'ink-0';
    if (contrast(text, token) < 4.5) throw new Error('Swatch text contrast for ' + token);
    return (
      '<div class="swatch" data-name="' +
      name.toLowerCase() +
      '" style="background:var(--' +
      token +
      ');color:var(--' +
      text +
      ')"><span>' +
      name +
      '</span><code>' +
      swatches[token] +
      '</code></div>'
    );
  })
  .join('\n');
const ratioList = [
  ['ink-fg', 'desk-canvas', 'Main text on ink'],
  ['desk-body', 'desk-panel', 'Supporting text on a panel'],
  ['desk-label', 'desk-panel', 'Hint on a field'],
  ['ink-0', 'signal', 'Primary action'],
  ['status-stop', 'desk-panel', 'Error on a panel'],
  ['paper-fg-2', 'paper-0', 'Body on paper'],
  ['signal', 'paper-0', 'Use only as decoration on paper'],
]
  .map(([ink, bg, caption]) => {
    const value = contrast(ink, bg);
    return (
      '<div><span class="contrast-sample" style="background:var(--' +
      bg +
      ');color:var(--' +
      ink +
      ')" aria-hidden="true">' +
      (value >= 4.5 ? 'Aa' : '<i></i>') +
      '</span><span>' +
      caption +
      '</span><code>' +
      swatches[ink] +
      ' / ' +
      swatches[bg] +
      '</code><strong>' +
      value.toFixed(2) +
      ' : 1</strong><span>' +
      (value >= 4.5 ? 'Text passes' : 'Text fails') +
      '</span></div>'
    );
  })
  .join('');
const specimens = Object.fromEntries(
  [...read('brand/guide.html').matchAll(/<template id="([\w-]+)">([\s\S]*?)<\/template>/g)].map(
    ([, id, value]) => [id, value]
  )
);
// Each point in both specimens comes from the visible sample table.
const samples = Array.from(
  specimens.chart.matchAll(/<th scope="row">Dec (\d\d)<\/th>\s*<td>(\d+)<\/td>\s*<td>(\d+)<\/td>/g),
  ([, day, opened, closed]) => ({ day, opened: Number(opened), closed: Number(closed) })
);
const top = Math.max(...samples.flatMap(({ opened, closed }) => [opened, closed]));
if (samples.length !== 7 || top !== 8)
  throw new Error('Check the date and scale of the guide chart.');
const exampleTrace = () => {
  const points = samples
    .map(
      ({ day, opened, closed }) =>
        `<div class="specimen-day" style="--opened:${(100 * opened) / top}%;--closed:${(100 * closed) / top}%"><i></i><b></b><small>${day}</small></div>`
    )
    .join('');
  const open = findingTrace(samples, 'opened', top);
  const close = findingTrace(samples, 'closed', top);
  const n = samples.length;
  return `<div class="specimen-series" aria-hidden="true">
    <svg viewBox="0 0 ${n} ${top}" preserveAspectRatio="none" fill="none">
      <path class="example-open" d="${open}" vector-effect="non-scaling-stroke"/>
      <path class="example-closed" d="${close}" vector-effect="non-scaling-stroke"/>
    </svg>
    ${points}</div>`;
};
for (const key of ['design-cover', 'chart']) {
  if (!specimens[key].includes('<!--activity-->'))
    throw new Error('Missing activity chart in ' + key);
  specimens[key] = specimens[key].replace('<!--activity-->', exampleTrace());
}
specimens.icons =
  icons +
  '<p class="icon-credit">Phosphor Icons | MIT license | Copyright (c) 2020 Phosphor Icons</p>';
specimens.palette = '<div class="swatches">' + palette + '</div>';
specimens.contrast = '<div class="contrasts">' + ratioList + '</div>';
const number = (n) => String(n).padStart(2, '0');
const document = (name, md) => {
  const [front, ...sections] = read(md).split(/^## /m);
  const title = front.split('\n')[0].slice(2).trim();
  const contents = sections.map((part, i) => {
    const [heading, ...lines] = part.split('\n');
    const meta =
      /<!-- page:([\w-]+) chapter:([\w-]+) tone:(paper|night)(?: layout:([\w-]+))? -->/.exec(
        lines.join('\n')
      );
    if (!meta) throw new Error('Missing guide details for ' + heading);
    const [, id, chapter, tone, layout] = meta;
    const [copy, ...details] = lines.join('\n').replace(meta[0], '').split(/^### /m);
    let intro = marked
      .parse(copy.trim(), { async: false })
      .replace(/<!-- example:([\w-]+) -->/g, (_, key) => {
        if (!Object.hasOwn(specimens, key)) throw new Error('Unknown specimen ' + key);
        return specimens[key];
      });
    const labels = Array.from(intro.matchAll(/<th>(.*?)<\/th>/g), (m) => m[1]);
    let cell = 0;
    if (labels.length)
      intro = intro.replace(
        /<td>([\s\S]*?)<\/td>/g,
        (_, value) =>
          '<td data-head="' +
          escape(labels[cell++ % labels.length]) +
          '"><div>' +
          value +
          '</div></td>'
      );
    const cards = details.length
      ? '<div class="thirds">' +
        details
          .map((text) => '<article>' + marked.parse('### ' + text, { async: false }) + '</article>')
          .join('') +
        '</div>'
      : '';
    const page = number(i + 3);
    const folio =
      '<div class="folio"><a class="to-index" href="#contents"><span class="wordmark">Panoptes</span><span class="chapter-link">Contents</span></a><span class="tag-type">' +
      chapter +
      ' <span class="folio-no">' +
      page +
      ' / ' +
      number(sections.length + 2) +
      '</span></span></div>';
    const frame =
      '<section id="' +
      id +
      '" class="' +
      tone +
      '"><div class="page article ' +
      (layout ?? '') +
      '">' +
      folio +
      '<div class="copy"><h2>' +
      escape(heading) +
      '</h2>' +
      intro +
      '</div>' +
      cards +
      '</div></section>';
    return { id, chapter, frame, heading, page };
  });
  if (new Set(contents.map((s) => s.id)).size !== contents.length)
    throw new Error('Duplicate page in ' + name);
  const groups = Array.from(new Set(contents.map((c) => c.chapter)));
  const nav = groups
    .map((g) => '<a href="#' + contents.find((c) => c.chapter === g).id + '">' + g + '</a>')
    .join('');
  const chapters = contents
    .map(
      (c) =>
        '<a href="#' +
        c.id +
        '"><span class="data-type">' +
        c.page +
        '</span>' +
        escape(c.heading) +
        '</a>'
    )
    .join('');
  const cover = specimens[name + '-cover'].replace('<!--chapters-->', nav);
  const index =
    '<section class="paper" id="contents"><div class="page"><div class="folio"><a href="#cover" class="wordmark">Panoptes</a><span class="tag-type">' +
    (name === 'brand' ? 'Brand guide' : 'Design guide') +
    '</span></div><h2>Contents</h2><nav class="index-links" style="--links:' +
    Math.ceil(contents.length / 2) +
    '" aria-label="All pages">' +
    chapters +
    '</nav></div></section>';
  const script =
    name === 'design' ? '<script type="module">' + read('brand/examples.js') + '</script>' : '';
  const template =
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>' +
    escape(title) +
    '</title><style>' +
    bodyStyles +
    (name === 'design' ? '\n' + read('apps/site/src/queue-filters.css') : '') +
    '</style></head><body data-guide="' +
    name +
    '"><a class="skip" href="#contents">Skip to contents</a><main>' +
    cover +
    index +
    contents.map((c) => c.frame).join('') +
    '</main><template id="font-licenses">' +
    escape(notices + '\n\n' + read('apps/site/node_modules/@phosphor-icons/react/LICENSE')) +
    '</template>' +
    script +
    '</body></html>';
  const images = {
    'panoptes-mark.svg': 'image/svg+xml',
    'panoptes-wordmark.svg': 'image/svg+xml',
  };
  const guide = template
    .replace(/src="([\w.-]+)"/g, (_, file) => {
      if (!Object.hasOwn(images, file)) throw new Error('Unapproved image ' + file);
      return 'src="' + data('brand/' + file, images[file]) + '"';
    })
    .replace(/<a href="(?!https:\/\/|#)[^"]+">([^<]+)<\/a>/g, '<strong>$1</strong>');
  if (
    !guide.includes('data:font/woff2') ||
    !guide.includes('href="#contents"') ||
    /<link\b|src="(?!data:)|href="(?!https:\/\/|#)|<!-- example:|<!--chapters-->/.test(guide)
  )
    throw new Error('Incomplete ' + name);
  const ids = new Set([...guide.matchAll(/\bid="([\w-]+)"/g)].map((x) => x[1]));
  for (const [, id] of guide.matchAll(/href="#([\w-]+)"/g))
    if (!ids.has(id)) throw new Error('Missing link ' + id);
  writeFileSync(join(target, name + '.html'), guide);
  console.log('Wrote dist/' + name + '.html with ' + (contents.length + 2) + ' pages.');
};
const target = join(root, 'dist');
mkdirSync(target, { recursive: true });
document('brand', 'docs/BRAND_GUIDE.md');
document('design', 'docs/DESIGN_GUIDE.md');
const group = (type, items) =>
  Object.fromEntries(items.map(([key, value]) => [key, { $type: type, $value: value }]));
const measurements = Array.from(
  tokens.matchAll(/--([\w-]+):\s*([0-9]+)(px|ms);/g),
  ([, key, amount, unit]) => [key, { value: Number(amount), unit }]
);
const kit = {
  ease: {
    $type: 'cubicBezier',
    $value: tokens
      .match(/--ease:\s*cubic-bezier\(([^)]+)\)/)[1]
      .split(',')
      .map(Number),
  },
  color: group(
    'color',
    Object.keys(swatches).map((k) => [
      k,
      { colorSpace: 'srgb', components: channels(k), hex: swatches[k] },
    ])
  ),
  dimensions: group(
    'dimension',
    measurements.filter(([, v]) => v.unit === 'px')
  ),
  motion: group(
    'duration',
    measurements.filter(([, v]) => v.unit === 'ms')
  ),
  font: group(
    'fontFamily',
    Array.from(tokens.matchAll(/--face-([\w-]+):\s*'([^']+)'/g), ([, key, value]) => [key, value])
  ),
};
kit.color['signal-ink'] = { $type: 'color', $value: '{color.ink-0}' };
writeFileSync(join(target, 'panoptes.tokens.json'), JSON.stringify(kit, null, 2) + '\n');
