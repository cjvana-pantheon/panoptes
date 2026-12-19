import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { it, expect } from 'vitest';

const root = fileURLToPath(new URL('../', import.meta.url));
function project(name: string) {
  const path = join(root, name);
  const parsed = ts.getParsedCommandLineOfConfigFile(
    path,
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: (e) => {
        throw new Error(ts.flattenDiagnosticMessageText(e.messageText, ' '));
      },
    }
  );
  if (!parsed || parsed.errors.length) throw new Error('Invalid TypeScript project ' + name);
  const options = { ...parsed.options };
  delete options.configFilePath;
  return { files: parsed.fileNames.sort(), options };
}

it('keeps every server lint input and compiler setting aligned with the individual projects', () => {
  const aggregate = project('tsconfig.eslint.json');
  const files = new Set<string>();
  const paths = [
    'apps/api',
    'apps/scanner',
    'apps/worker',
    ...readdirSync(join(root, 'packages')).map((name) => 'packages/' + name),
  ];
  for (const path of paths) {
    if (!existsSync(join(root, path, 'package.json'))) continue;
    const specific = project(path + '/tsconfig.json');
    expect(
      specific.options,
      path + ' has different compiler options. Give it a separate ESLint project.'
    ).toEqual(aggregate.options);
    for (const file of specific.files) files.add(file);
  }
  expect(aggregate.files).toEqual([...files].sort());
  expect(aggregate.files.length).toBeGreaterThan(0);
  for (const name of ['tsconfig.json', 'apps/site/tsconfig.json']) {
    const separate = project(name);
    expect(separate.files.length).toBeGreaterThan(0);
    expect(
      separate.files.filter((file) => files.has(file)),
      name
    ).toEqual([]);
  }
});
