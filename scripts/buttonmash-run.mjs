import { spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { patchButtonmashCli } from './buttonmash-compat.mjs';
import { isCommand } from './entrypoint.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

function prepareButtonmashCli() {
  const pkgDir = realpathSync(resolve(root, 'node_modules/buttonmash'));
  const pkgPath = resolve(pkgDir, 'package.json');
  const cliPath = resolve(pkgDir, 'dist/cli.js');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  if (pkg.name !== 'buttonmash' || pkg.version !== '0.5.0') {
    throw new Error(`Expected buttonmash@0.5.0, found ${pkg.name}@${pkg.version}`);
  }
  const cacheDir = resolve(root, 'node_modules/.cache/panoptes-buttonmash');
  rmSync(cacheDir, { recursive: true, force: true });
  mkdirSync(resolve(cacheDir, 'dist'), { recursive: true });
  symlinkSync(dirname(pkgDir), resolve(cacheDir, 'node_modules'), 'dir');
  writeFileSync(resolve(cacheDir, 'package.json'), readFileSync(pkgPath, 'utf8'));
  const stagedCli = resolve(cacheDir, 'dist/cli.mjs');
  writeFileSync(stagedCli, patchButtonmashCli(readFileSync(cliPath, 'utf8')), { mode: 0o700 });
  return { cacheDir, stagedCli };
}

function runChild(command, args, env, stdio = 'inherit') {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd: root, env, stdio });
    child.once('error', reject);
    child.once('exit', (code, signal) => {
      resolvePromise({ code: code ?? 1, signal });
    });
  });
}

function startFixtureServer(env) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'scripts/buttonmash-fixture.ts'], {
      cwd: root,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stderrChunks = [];
    child.stderr.on('data', (chunk) => {
      stderrChunks.push(chunk.toString('utf8'));
    });

    const rl = createInterface({ input: child.stdout });
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      rl.close();
      fn(value);
    };

    rl.once('line', (line) => {
      try {
        const parsed = JSON.parse(line);
        if (typeof parsed.origin !== 'string' || typeof parsed.storageStatePath !== 'string') {
          throw new Error('Fixture did not emit origin and storageStatePath.');
        }
        finish(resolvePromise, { child, ...parsed });
      } catch (error) {
        child.kill('SIGTERM');
        finish(reject, error);
      }
    });

    child.once('error', (error) => finish(reject, error));
    child.once('exit', (code) => {
      const stderr = stderrChunks.join('').trim();
      finish(
        reject,
        new Error(
          `Buttonmash fixture exited before ready (code ${code ?? 'unknown'}): ${stderr || 'no stderr'}`
        )
      );
    });
  });
}

async function stopFixtureServer(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolvePromise) => {
    const timer = globalThis.setTimeout(() => {
      child.kill('SIGKILL');
      resolvePromise();
    }, 10_000);
    timer.unref();
    child.once('exit', () => {
      globalThis.clearTimeout(timer);
      resolvePromise();
    });
    child.kill('SIGTERM');
  });
}

export async function runButtonmash() {
  const siteIndex = resolve(root, 'apps/site/dist/index.html');
  if (!existsSync(siteIndex)) {
    throw new Error(
      'apps/site/dist/index.html is missing. Run `pnpm build` before test:buttonmash.'
    );
  }

  const outDir = resolve(root, 'buttonmash-report');
  rmSync(outDir, { recursive: true, force: true });

  const { cacheDir, stagedCli } = prepareButtonmashCli();
  const fixture = await startFixtureServer(process.env);
  try {
    const crawl = await runChild(
      process.execPath,
      [
        stagedCli,
        'run',
        fixture.origin,
        '--browser',
        'chromium',
        '--fail-on',
        'info',
        '--out',
        'buttonmash-report',
        '--seed',
        'ci',
        '--config',
        'buttonmash.config.json',
        '--auth',
        fixture.storageStatePath,
      ],
      process.env
    );

    const verify = await runChild(
      process.execPath,
      ['scripts/buttonmash-result.mjs', 'buttonmash-report/results.json'],
      { ...process.env, BUTTONMASH_EXIT_CODE: String(crawl.code) }
    );

    if (crawl.code !== 0 || verify.code !== 0) {
      process.exitCode = 1;
    }
  } finally {
    await stopFixtureServer(fixture.child);
    rmSync(cacheDir, { recursive: true, force: true });
  }
}

if (isCommand(import.meta)) {
  void runButtonmash().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
