// The scanner reads repository text in its own process, so one long line must not hold it. Each case
// is text on which a pattern once took time that grew with the square or the cube of its length:
// far more than MOST_SECONDS at these sizes on any machine. Now each takes a small part of a second.

import { describe, expect, it } from 'vitest';
import { readMigrations } from './code/checks/migrations.js';
import { checkWorkflowText } from './code/checks/workflows.js';
import { markFor } from './code/marks.js';
import { extractGoImports, extractPythonImports, extractRustImports } from './code/reachability.js';
import {
  parseLikelyRequirements,
  parseRequirements,
  parseRustToolchain,
  parseYarnLock,
} from './inventory/parse.js';
import { extractCapabilitiesFromFiles } from './supply/capabilities.js';
import { diffLockfiles, parseLockfile } from './supply/lockfile-diff.js';

const MOST_SECONDS = 5;
const SIZE = 300_000;
/** A character that ends a line for `.` and `$`, but not for a split at `\r?\n`. */
const LINE_SEPARATOR = '\u2028';
const blanks = ' '.repeat(SIZE);
const many = (text: string, size = SIZE): string => text.repeat(Math.ceil(size / text.length));

const workflow = (run: string, ref = 'main'): string =>
  [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          persist-credentials: false',
    `          ref: ${JSON.stringify(ref)}`,
    `      - run: ${JSON.stringify(run)}`,
    '',
  ].join('\n');
const checks = (text: string): string[] =>
  checkWorkflowText('.github/workflows/ci.yml', text).map((finding) => finding.check);
const migration = (sql: string) =>
  readMigrations('supabase', {
    paths: ['supabase/migrations/1_ledger.sql'],
    read: () => Promise.resolve(`${sql};\ncreate table public.ledger (id int);`),
  });
const pins = (version: number, count = 6_000): string =>
  `jobs:\n  build:\n    steps:\n${Array.from(
    { length: count },
    (_, index) => `      - uses: acme/ledger@v${version}.${index}.0\n`
  ).join('')}`;
const signsOf = (content: string): string[] =>
  extractCapabilitiesFromFiles([{ path: 'index.js', content }]).evidence.map(
    (sign) => sign.indicator
  );

const CASES: [name: string, read: () => unknown, expected: unknown][] = [
  [
    'a requirement with a long gap',
    () => parseRequirements(`ledger${blanks}x${LINE_SEPARATOR}x\nacme==1.0`),
    [{ ecosystem: 'pypi', kind: 'dependency', package: 'acme', version: '1.0' }],
  ],
  [
    'a requirements line of many comment signs',
    () => parseRequirements(`ledger${many(' #')}${LINE_SEPARATOR}x\nacme==1.0`),
    [{ ecosystem: 'pypi', kind: 'dependency', package: 'acme', version: '1.0' }],
  ],
  ...(
    [
      ['version digits', `ledger==${many('1.')}x`],
      ['option words', `--${many('a-')}!`],
      ['package file endings', many('.tar')],
    ] as const
  ).map(([what, line]): [string, () => unknown, unknown] => [
    `a likely requirements file of many ${what}`,
    () => parseLikelyRequirements(`${line}\nacme==1.0`),
    [{ ecosystem: 'pypi', kind: 'dependency', package: 'acme', version: '1.0' }],
  ]),
  [
    'a rust-toolchain file of empty lines',
    () => parseRustToolchain(`1.90.0${many('\n')}`),
    [{ ecosystem: 'runtime', kind: 'runtime', package: 'rust', version: '1.90.0' }],
  ],
  [
    'a yarn classic dependency with a long gap',
    () =>
      parseYarnLock(`ledger@1:\n  version "1.0"\n  dependencies:\n    acme${blanks}"1"2"\n`).length,
    1,
  ],
  [
    'a yarn berry resolution of many workspaces',
    () =>
      parseYarnLock(
        `__metadata:\n  version: 8\n"ledger@npm:1":\n  version: 1.0.0\n  resolution: "ledger@npm:1.0.0"\n` +
          `"acme@workspace:.":\n  version: 0.0.0\n  resolution: "${many('@workspace:', 6 * SIZE)}\\r"\n`
      ).some((item) => item.package === 'ledger'),
    true,
  ],
  ...['version', 'resolved', 'integrity'].map((field): [string, () => unknown, unknown] => [
    `a yarn lockfile ${field} with a long gap`,
    () =>
      parseLockfile(
        'yarn-lock',
        `ledger@1:\n  version "1.0"\n  ${field}${blanks}x${LINE_SEPARATOR}x\n`
      ).length,
    1,
  ]),
  [
    'a yarn lockfile dependency with a long gap',
    () =>
      parseLockfile(
        'yarn-lock',
        `ledger@1:\n  version "1.0"\n  dependencies:\n    acme${blanks}x${LINE_SEPARATOR}x\n`
      ).length,
    1,
  ],
  [
    'Python imports with a long gap',
    () =>
      extractPythonImports(
        `import${blanks}x${LINE_SEPARATOR}x\nfrom a import${blanks}x${LINE_SEPARATOR}x\nimport acme`
      ),
    [{ pkg: 'acme', line: 3 }],
  ],
  [
    'Go import blocks that never close',
    () => extractGoImports(`import (\n"acme/ledger"\n)\n${many('import (\n')}`),
    [{ pkg: 'acme/ledger', line: 2 }],
  ],
  [
    'a long name in a Go import block',
    () => extractGoImports(`import (\n${many('a')},\n"acme/ledger"\n)`),
    [{ pkg: 'acme/ledger', line: 3 }],
  ],
  [
    'a workflow line of many downloads',
    () => checks(workflow(`apt-get install ./x ${many('curl ')}`)),
    [],
  ],
  [
    'a workflow line of many downloads through sudo',
    () => checks(workflow(many('curl|sudo -'))),
    [],
  ],
  [
    'a workflow step of many mode changes',
    () => checks(workflow(`${many('chmod ')}${blanks}-`)),
    [],
  ],
  [
    'a workflow ref of many expressions',
    () => checks(workflow('true', many('${{ github.head_ref '))),
    [],
  ],
  [
    'a grant with no grantee',
    async () => (await migration(`grant select${many(' on a')}`)).tables.size,
    1,
  ],
  [
    'a revoke with no grantee',
    async () => (await migration(`revoke select${many(' on a')}`)).tables.size,
    1,
  ],
  [
    'default privileges with no object kind',
    async () =>
      (
        await migration(
          `alter default privileges for role a${many(' in schema b', SIZE / 15)}${many(' grant c', SIZE / 15)}`
        )
      ).counts.defaultsNotFollowed,
    0,
  ],
  [
    'Rust imports after many empty lines',
    () => extractRustImports(`${many('\n')}use acme::Ledger;`),
    [{ pkg: 'acme', line: SIZE + 1 }],
  ],
  ...(
    [
      ['never close', ''],
      ['close at the end', ')'],
    ] as const
  ).map(([what, end]): [string, () => unknown, unknown] => [
    `Rust visibilities that ${what}`,
    () => extractRustImports(`use acme::Ledger;\n${many(';pub(')}${end}`),
    [{ pkg: 'acme', line: 1 }],
  ]),
  [
    'a workflow that changes one action many times',
    () =>
      diffLockfiles('github-workflow', pins(1), pins(2), '.github/workflows/ci.yml').filter(
        (delta) => delta.kind === 'upgraded'
      ).length,
    6_000,
  ],
  ['a slash before many escapes', () => signsOf(`/${'\\u'.repeat(32)}`), []],
  ['a class of many escapes', () => signsOf(`RegExp("[${'\\u'.repeat(32)}`), []],
  [
    'a line of many scan marks',
    () => markFor([`${many('// nosemgrep ', 6 * SIZE)}${LINE_SEPARATOR}x`], 1),
    undefined,
  ],
];

describe('time to read repository text', () => {
  it.each(CASES)('grows with the length of %s', async (_name, read, expected) => {
    const started = performance.now();
    const result = await read();
    const seconds = (performance.now() - started) / 1000;
    expect(result).toEqual(expected);
    expect(seconds).toBeLessThan(MOST_SECONDS);
  });
});
