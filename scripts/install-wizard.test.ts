import { spawnSync } from 'node:child_process';
import {
  closeSync,
  copyFileSync,
  existsSync,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough, Writable } from 'node:stream';
import { parseEnv } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { readConfig as readApiConfig } from '../apps/api/src/server.js';
import { configuredFeeds } from '../apps/worker/src/providers/settings.js';
import {
  bareMetalInstallHints,
  bootstrapLocalAdmin,
  createPrompter,
  detectRuntime,
  isPrivateGatewayUrl,
  parseWizardArgs,
  proxyConfigFilename,
  renderAdminBootstrapCommand,
  renderBareMetalServiceTemplates,
  renderKubernetesSecretsScript,
  renderKubernetesValuesYaml,
  renderLinuxAutoupdateUnits,
  renderLinuxBackupUnits,
  renderMacLaunchAgentAutoupdate,
  renderMacLaunchAgentBackup,
  renderMcpQuickstartConfig,
  renderOidcPresetTemplate,
  renderReverseProxySnippet,
  renderTailscaleServeScript,
  runDailyBackup,
  runWizard,
  SUPPORTED_OIDC_PRESETS,
  validateAllowedHosts,
  validateEgressCidrs,
  validateGatewayUrl,
  validateHttpsOriginOrPath,
  validateNucleiHosts,
  validateProviderKey,
  validateTrustedProxyCidrs,
  type ExecSyncFn,
  type ExecSyncResult,
  type WizardResult,
} from './install-wizard.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const POSIX = process.platform !== 'win32';
const HAS_DOCKER = spawnSync('docker', ['compose', 'version'], { encoding: 'utf8' }).status === 0;
const HAS_SHELLCHECK = spawnSync('shellcheck', ['--version'], { encoding: 'utf8' }).status === 0;
const HAS_HELM = spawnSync('helm', ['version', '--short'], { encoding: 'utf8' }).status === 0;

const tempDirs: string[] = [];

function makeTempDir(prefix = 'panoptes-wizard-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function readFileWithMode(filePath: string): { content: string; mode: number } {
  const fd = openSync(filePath, 'r');
  try {
    const mode = fstatSync(fd).mode & 0o777;
    const content = readFileSync(fd, 'utf8');
    return { content, mode };
  } finally {
    closeSync(fd);
  }
}

function stageComposeFiles(targetDir: string): void {
  for (const name of ['docker-compose.yml', 'compose.access.yaml', 'compose.models.yaml']) {
    copyFileSync(join(REPO_ROOT, name), join(targetDir, name));
  }
}

function captureOutput(): { stream: Writable; text: () => string } {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk));
      callback();
    },
  });
  return { stream, text: () => chunks.join('') };
}

function scriptedInput(lines: string[]): PassThrough {
  const stream = new PassThrough();
  stream.end(lines.join('\n') + '\n');
  return stream;
}

function okExec(stdout = ''): ExecSyncResult {
  return { status: 0, stdout, stderr: '' };
}

function failExec(stderr = 'unavailable', status = 1): ExecSyncResult {
  return { status, stdout: '', stderr };
}

function dockerComposeConfigExec(cwd?: string): ExecSyncFn {
  return (file, args, options) => {
    if (file === 'docker' && args[0] === '--version') return okExec('Docker version 27.0.0');
    if (file === 'docker' && args[0] === 'compose' && args[1] === 'version')
      return okExec('Docker Compose version v2.30.0');
    if (file === 'docker' && args[0] === 'info') return okExec('27.0.0');
    if (file === 'docker' && args[0] === 'compose' && args.includes('config')) {
      if (!HAS_DOCKER) return okExec('');
      const real = spawnSync('docker', args, {
        cwd: options?.cwd ?? cwd,
        encoding: 'utf8',
        timeout: 20_000,
      });
      return {
        status: real.status ?? 1,
        stdout: real.stdout ?? '',
        stderr: real.stderr ?? '',
      };
    }
    return failExec(`unexpected command: ${file} ${args.join(' ')}`);
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('runtime detection priority', () => {
  it('prefers docker when docker compose and docker info succeed', () => {
    const exec: ExecSyncFn = (file, args) => {
      if (file === 'docker' && args[0] === '--version') return okExec('Docker version 27.2.0');
      if (file === 'docker' && args[0] === 'compose') return okExec('Docker Compose v2.29.0');
      if (file === 'docker' && args[0] === 'info') return okExec('27.2.0');
      if (file === 'podman') return okExec('podman 5.0');
      return failExec();
    };
    const detected = detectRuntime({ exec });
    expect(detected.mode).toBe('docker');
    expect(detected.composeBinary).toBe('docker');
    expect(detected.composeArgs).toEqual(['compose']);
    expect(detected.diagnostics).toEqual([]);
  });

  it('falls back to podman when docker daemon is unreachable', () => {
    const exec: ExecSyncFn = (file, args) => {
      if (file === 'docker' && args[0] === '--version') return okExec('Docker version 27.2.0');
      if (file === 'docker' && args[0] === 'compose') return okExec('Docker Compose v2.29.0');
      if (file === 'docker' && args[0] === 'info')
        return failExec('Cannot connect to the Docker daemon');
      if (file === 'podman' && args[0] === '--version') return okExec('podman version 5.2.0');
      if (file === 'podman' && args[0] === 'info') return okExec('rootless: true');
      if (file === 'podman' && args[0] === 'compose') return okExec('podman compose 1.2');
      return failExec();
    };
    const detected = detectRuntime({ exec });
    expect(detected.mode).toBe('podman');
    expect(detected.composeBinary).toBe('podman');
    expect(detected.composeArgs).toEqual(['compose']);
    expect(detected.rootless).toBe(true);
    expect(detected.diagnostics).toHaveLength(1);
    expect(detected.diagnostics[0]?.runtime).toBe('docker');
  });

  it('supports standalone podman-compose when podman compose plugin is absent', () => {
    const exec: ExecSyncFn = (file, args) => {
      if (file === 'podman' && args[0] === '--version') return okExec('podman version 5.1.0');
      if (file === 'podman' && args[0] === 'info') return okExec('rootless: true');
      if (file === 'podman' && args[0] === 'compose') return failExec('unknown command');
      if (file === 'podman-compose' && args[0] === '--version')
        return okExec('podman-compose 1.2.0');
      return failExec();
    };
    const detected = detectRuntime({ exec });
    expect(detected.mode).toBe('podman');
    expect(detected.composeBinary).toBe('podman-compose');
    expect(detected.composeArgs).toEqual([]);
  });

  it('falls back to nerdctl when docker and podman are unavailable', () => {
    const exec: ExecSyncFn = (file, args) => {
      if (file === 'nerdctl' && args[0] === '--version') return okExec('nerdctl version 2.0.0');
      if (file === 'nerdctl' && args[0] === 'compose') return okExec('compose v2');
      if (file === 'nerdctl' && args[0] === 'info') return okExec('Server Version: 2.0');
      return failExec();
    };
    const detected = detectRuntime({ exec });
    expect(detected.mode).toBe('nerdctl');
    expect(detected.composeBinary).toBe('nerdctl');
    expect(detected.composeArgs).toEqual(['compose']);
  });

  it('falls back to bare-metal with prerequisite checks and OS install hints', () => {
    const exec: ExecSyncFn = (file) => {
      if (file === 'node') return okExec('v24.3.0');
      if (file === 'git') return okExec('git version 2.47.0');
      return failExec();
    };
    const detected = detectRuntime({ exec, platform: 'darwin' });
    expect(detected.mode).toBe('bare-metal');
    expect(detected.bareMetal?.checks.node24.ok).toBe(true);
    expect(detected.bareMetal?.checks.git.ok).toBe(true);
    expect(detected.bareMetal?.checks.pnpm.ok).toBe(false);
    expect(detected.bareMetal?.missing).toEqual(['pnpm', 'postgres']);
    expect(detected.bareMetal?.installHint.command).toContain('brew install');
    expect(bareMetalInstallHints('linux', 'ID=fedora').command).toContain('dnf install');
    expect(bareMetalInstallHints('linux', 'ID=ubuntu').command).toContain('apt-get install');
  });
});

describe('non-interactive flows, security invariants, and real compose validation', () => {
  it('generates 0400 vault key, 0600 .env and compose.local.yaml, passes docker compose config -q, and preserves on re-run', async () => {
    const dir = makeTempDir();
    stageComposeFiles(dir);
    const homeDir = makeTempDir('panoptes-home-');
    const out = captureOutput();

    const parsed = parseWizardArgs([
      '--non-interactive',
      '--yes',
      '--dry-run',
      '--dir',
      dir,
      '--mode',
      'docker',
      '--port',
      '8080',
      '--client-port',
      '8081',
      '--mcp-config',
      '--daily-backup',
      '--autoupdate',
      'latest',
    ]);
    const result = await runWizard(parsed, {
      output: out.stream,
      env: { NO_COLOR: '1' },
      platform: 'linux',
      homeDir,
      exec: dockerComposeConfigExec(dir),
    });

    expect(result.exitCode).toBe(0);
    expect(result.doctor?.composeConfig).toBe('pass');
    expect(result.doctor?.health).toBe('not_run');
    expect(out.text()).not.toContain('\x1b[');

    const vaultPath = join(dir, 'secrets', 'model-key-encryption.private');
    const envPath = join(dir, '.env');
    const overlayPath = join(dir, 'compose.local.yaml');
    const mcpPath = join(dir, 'mcp-quickstart.json');

    const vaultFile = readFileWithMode(vaultPath);
    const vaultKey = vaultFile.content.trim();
    expect(vaultKey).toMatch(/^[0-9a-f]{64}$/);
    const envFile = readFileWithMode(envPath);
    const envText = envFile.content;
    expect(envText).not.toContain(vaultKey);
    expect(out.text()).not.toContain(vaultKey);

    const envMap = parseEnv(envText);
    expect(envMap.PANOPTES_PORT).toBe('8080');
    expect(envMap.PANOPTES_CLIENT_PORT).toBe('8081');
    expect(envMap.PANOPTES_PUBLIC_URL).toBe('http://127.0.0.1:8080');
    expect(envMap.PANOPTES_USAGE_ENABLED).toBe('false');
    expect(envMap.POSTGRES_PASSWORD).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(envMap.PANOPTES_APP_DB_PASSWORD).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(envMap.PANOPTES_SCANNER_DB_PASSWORD).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(envMap.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE).toBe('');
    expect(out.text()).not.toContain(envMap.POSTGRES_PASSWORD ?? 'never');

    const overlayFile = readFileWithMode(overlayPath);
    const mcpFile = readFileWithMode(mcpPath);
    if (POSIX) {
      expect(statSync(dir).mode & 0o777).toBe(0o700);
      expect(statSync(join(dir, 'secrets')).mode & 0o777).toBe(0o700);
      expect(vaultFile.mode).toBe(0o400);
      expect(envFile.mode).toBe(0o600);
      expect(overlayFile.mode).toBe(0o600);
      expect(mcpFile.mode).toBe(0o600);
    }

    const mcpDoc = JSON.parse(mcpFile.content) as {
      endpoint: string;
      claudeCode: { command: string };
    };
    expect(mcpDoc.endpoint).toBe('http://127.0.0.1:8080/mcp');
    expect(mcpDoc.claudeCode.command).toContain('<PASTE_TOKEN_FROM_/tokens>');

    // Idempotent re-run must preserve existing vault key, .env, and compose.local.yaml byte-for-byte.
    const originalOverlay = overlayFile.content;
    const out2 = captureOutput();
    const rerun = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
      ]),
      {
        output: out2.stream,
        env: { NO_COLOR: '1' },
        platform: 'linux',
        homeDir,
        exec: dockerComposeConfigExec(dir),
      }
    );
    expect(rerun.exitCode).toBe(0);
    expect(rerun.files?.['secrets/model-key-encryption.private']).toBe('preserved');
    expect(rerun.files?.['.env']).toBe('preserved');
    expect(rerun.files?.['compose.local.yaml']).toBe('preserved');
    expect(readFileSync(vaultPath, 'utf8').trim()).toBe(vaultKey);
    expect(readFileSync(envPath, 'utf8')).toBe(envText);
    expect(readFileSync(overlayPath, 'utf8')).toBe(originalOverlay);
  });

  it('refuses symlink at .env without modifying target', async () => {
    const dir = makeTempDir();
    const outside = join(dir, 'outside.txt');
    writeFileSync(outside, 'keep-me', { mode: 0o600 });
    symlinkSync(outside, join(dir, '.env'));

    await expect(
      runWizard(
        parseWizardArgs([
          '--non-interactive',
          '--yes',
          '--dry-run',
          '--dir',
          dir,
          '--mode',
          'bare-metal',
        ]),
        { output: captureOutput().stream, env: { NO_COLOR: '1' } }
      )
    ).rejects.toThrow('regular file');
    expect(readFileSync(outside, 'utf8')).toBe('keep-me');
  });

  it('supports Podman and Bare-Metal modes cleanly', async () => {
    const podmanDir = makeTempDir('panoptes-podman-');
    stageComposeFiles(podmanDir);
    const invoked: string[] = [];
    const podmanExec: ExecSyncFn = (file, args) => {
      invoked.push(`${file} ${args.join(' ')}`);
      if (file === 'podman' && args[0] === '--version') return okExec('podman 5.2');
      if (file === 'podman' && args[0] === 'info') return okExec('rootless: true');
      if (file === 'podman' && args[0] === 'compose' && args[1] === 'version')
        return failExec('no plugin');
      if (file === 'podman-compose') return okExec('ok');
      return failExec();
    };
    const podmanRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        podmanDir,
        '--mode',
        'podman',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, exec: podmanExec }
    );
    expect(podmanRes.exitCode).toBe(0);
    expect(podmanRes.mode).toBe('podman');
    expect(invoked.some((cmd) => cmd.startsWith('podman-compose -f docker-compose.yml'))).toBe(
      true
    );

    const bmDir = makeTempDir('panoptes-baremetal-');
    const bmRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        bmDir,
        '--mode',
        'bare-metal',
        '--enable-scanner',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, platform: 'linux' }
    );
    expect(bmRes.exitCode).toBe(0);
    expect(bmRes.mode).toBe('bare-metal');
    expect(existsSync(join(bmDir, 'compose.local.yaml'))).toBe(false);
    expect(existsSync(join(bmDir, 'services', 'panoptes-api.service'))).toBe(true);
    expect(existsSync(join(bmDir, 'services', 'panoptes-worker.service'))).toBe(true);
    expect(existsSync(join(bmDir, 'services', 'panoptes-scanner.service'))).toBe(true);
    const bmEnv = parseEnv(readFileSync(join(bmDir, '.env'), 'utf8'));
    expect(bmEnv.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE).toBe(
      join(bmDir, 'secrets', 'model-key-encryption.private')
    );
    const macTemplates = renderBareMetalServiceTemplates({
      installDir: bmDir,
      platform: 'darwin',
      includeScanner: true,
    });
    expect(Object.keys(macTemplates).sort()).toEqual([
      'io.eventools.panoptes.api.plist',
      'io.eventools.panoptes.scanner.plist',
      'io.eventools.panoptes.worker.plist',
    ]);
  });

  it('configures Interactive Demo Sandbox with PANOPTES_DEMO_SEED=true and skips credentials', async () => {
    const dir = makeTempDir('panoptes-demo-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--demo',
        '--dir',
        dir,
        '--mode',
        'docker',
      ]),
      {
        output: out.stream,
        env: { NO_COLOR: '1' },
        exec: dockerComposeConfigExec(dir),
      }
    );
    expect(res.exitCode).toBe(0);
    expect(res.demo).toBe(true);
    expect(res.doctor?.composeConfig).toBe('pass');
    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_DEMO_SEED).toBe('true');
    expect(readFileSync(join(dir, 'compose.local.yaml'), 'utf8')).toContain(
      'PANOPTES_DEMO_SEED: "true"'
    );
    expect(existsSync(join(dir, 'worker.env'))).toBe(false);
  });

  it('verifies live launch and /healthz pass and fail doctor states', async () => {
    const dir = makeTempDir('panoptes-live-');
    stageComposeFiles(dir);
    const cmds: string[] = [];
    const exec: ExecSyncFn = (file, args) => {
      cmds.push(`${file} ${args.join(' ')}`);
      return okExec('ok');
    };
    const okFetch = (() =>
      Promise.resolve(
        new Response(JSON.stringify({ ok: true, migrations: ['0001.sql', '0067.sql'] }), {
          status: 200,
        })
      )) as unknown as typeof fetch;

    const okResult = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--no-service-enable',
        '--dir',
        dir,
        '--mode',
        'docker',
      ]),
      {
        output: captureOutput().stream,
        env: { NO_COLOR: '1' },
        exec,
        fetch: okFetch,
        sleep: () => Promise.resolve(),
      }
    );
    expect(okResult.exitCode).toBe(0);
    expect(okResult.doctor?.health).toBe('pass');
    expect(cmds.some((c) => c.includes('pull'))).toBe(true);
    expect(cmds.some((c) => c.includes('up -d --wait'))).toBe(true);

    // Data from an earlier PostgreSQL major must be moved before anything is restarted.
    const oldDir = makeTempDir('panoptes-old-data-');
    stageComposeFiles(oldDir);
    const oldCmds: string[] = [];
    await expect(
      runWizard(
        parseWizardArgs([
          '--non-interactive',
          '--yes',
          '--no-service-enable',
          '--dir',
          oldDir,
          '--mode',
          'docker',
        ]),
        {
          output: captureOutput().stream,
          env: { NO_COLOR: '1' },
          exec: (file, args) => {
            oldCmds.push(`${file} ${args.join(' ')}`);
            return okExec(args.includes('run') ? 'database-upgrade-needed' : 'ok');
          },
          fetch: okFetch,
          sleep: () => Promise.resolve(),
        }
      )
    ).rejects.toThrow('scripts/db-upgrade.mjs');
    expect(oldCmds.some((c) => c.includes(' up -d'))).toBe(false);

    const failDir = makeTempDir('panoptes-fail-');
    stageComposeFiles(failDir);
    let clock = 0;
    const failFetch = (() =>
      Promise.resolve(new Response('down', { status: 503 }))) as unknown as typeof fetch;
    const failResult = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--no-service-enable',
        '--dir',
        failDir,
        '--mode',
        'docker',
      ]),
      {
        output: captureOutput().stream,
        env: { NO_COLOR: '1' },
        exec,
        fetch: failFetch,
        sleep: () => {
          clock += 70_000;
          return Promise.resolve();
        },
        nowMs: () => clock,
      }
    );
    expect(failResult.exitCode).toBe(1);
    expect(failResult.doctor?.health).toBe('fail');
  });
});

describe('passive Nuclei opt-in (default OFF vs ON with validated hosts)', () => {
  it('keeps passive Nuclei strictly off by default when scanner suite is enabled', async () => {
    const dir = makeTempDir('panoptes-nuclei-off-');
    stageComposeFiles(dir);
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--enable-scanner',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.scannerEnabled).toBe(true);
    expect(res.nucleiPassive).toBe(false);
    expect(res.doctor?.composeConfig).toBe('pass');
    const scannerEnv = parseEnv(readFileSync(join(dir, 'scanner.env'), 'utf8'));
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED).toBe('false');
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_HOSTS).toBe('');
    expect(scannerEnv.PANOPTES_SCANNER_CODE_ENABLED).toBe('true');
    expect(scannerEnv.PANOPTES_SCANNER_PQC_ENABLED).toBe('true');
  });

  it('enables passive Nuclei only with validated owned public hostnames and validates compose', async () => {
    const dir = makeTempDir('panoptes-nuclei-on-');
    stageComposeFiles(dir);
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--enable-scanner',
        '--enable-nuclei-passive',
        '--nuclei-hosts=App.Example.com, *.example.com',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.nucleiPassive).toBe(true);
    expect(res.nucleiHosts).toEqual(['app.example.com', '*.example.com']);
    expect(res.doctor?.composeConfig).toBe('pass');
    const scannerEnv = parseEnv(readFileSync(join(dir, 'scanner.env'), 'utf8'));
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED).toBe('true');
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_HOSTS).toBe('app.example.com,*.example.com');
  });

  it('rejects empty, IP literal, loopback, and local/internal hosts for passive Nuclei', () => {
    expect(() => parseWizardArgs(['--non-interactive', '--enable-nuclei-passive'])).toThrow(
      '--nuclei-hosts'
    );
    for (const bad of [
      '',
      '127.0.0.1',
      '169.254.169.254',
      'localhost',
      'api.localhost',
      'desk.local',
      'db.internal',
      'https://app.example.com',
    ]) {
      expect(() => validateNucleiHosts(bad), bad).toThrow();
    }
  });
});

describe('Access, OIDC SSO, reverse proxy, and MCP quick-config', () => {
  it('configures Cloudflare Access with compose.access.yaml and validates with docker compose config -q', async () => {
    const dir = makeTempDir('panoptes-access-');
    stageComposeFiles(dir);
    const aud = 'a'.repeat(64);
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'cloudflare-access',
        '--public-url',
        'https://desk.example.com',
        '--cf-team',
        'acme-team.cloudflareaccess.com',
        '--cf-aud',
        aud,
        '--cf-emails',
        'owner@example.com',
        '--mcp-config',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(res.mcpUrl).toBe('http://127.0.0.1:8081/mcp');
    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.COMPOSE_FILE).toBe('docker-compose.yml:compose.access.yaml:compose.local.yaml');
    expect(envMap.PANOPTES_ACCESS_ISSUER).toBe('https://acme-team.cloudflareaccess.com');
    expect(envMap.PANOPTES_ACCESS_AUDIENCE).toBe(aud);
    expect(envMap.PANOPTES_CLOUDFLARE_ACCESS_TEAM).toBeUndefined();
    expect(envMap.PANOPTES_CLOUDFLARE_ACCESS_AUD).toBeUndefined();
  });

  it('configures Standard OIDC SSO keeping client secret strictly in 0400 file and never in .env', async () => {
    const dir = makeTempDir('panoptes-oidc-');
    stageComposeFiles(dir);
    const srcSecret = join(makeTempDir('panoptes-oidc-src-'), 'oidc.secret');
    const syntheticOidcSecret = 'oidc-synthetic-secret-value-987654321';
    writeFileSync(srcSecret, syntheticOidcSecret + '\n', { mode: 0o600 });

    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'oidc',
        '--public-url',
        'https://desk.example.com',
        '--oidc-issuer',
        'https://kc.example.com/realms/secops',
        '--oidc-client-id',
        'panoptes-web',
        '--oidc-secret-file',
        srcSecret,
        '--oidc-allowed-domains',
        'example.com',
        '--oidc-label',
        'Keycloak SSO',
      ]),
      { output: out.stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.doctor?.composeConfig).toBe('pass');

    const envText = readFileSync(join(dir, '.env'), 'utf8');
    expect(envText).not.toContain(syntheticOidcSecret);
    expect(out.text()).not.toContain(syntheticOidcSecret);
    const envMap = parseEnv(envText);
    expect(envMap.PANOPTES_OIDC_ENABLED).toBeUndefined();
    expect(envMap.PANOPTES_OIDC_ISSUER).toBe('https://kc.example.com/realms/secops');
    expect(envMap.PANOPTES_OIDC_CLIENT_ID).toBe('panoptes-web');
    expect(envMap.PANOPTES_OIDC_ALLOWED_DOMAINS).toBe('example.com');
    expect(envMap.PANOPTES_OIDC_LABEL).toBe('Keycloak SSO');

    const secretDest = join(dir, 'secrets', 'oidc-client-secret.private');
    const oidcSecretFile = readFileWithMode(secretDest);
    expect(oidcSecretFile.content.trim()).toBe(syntheticOidcSecret);
    if (POSIX) expect(oidcSecretFile.mode).toBe(0o400);

    const overlay = readFileSync(join(dir, 'compose.local.yaml'), 'utf8');
    expect(overlay).not.toContain('PANOPTES_OIDC_ENABLED');
    expect(overlay).toContain('PANOPTES_PORT: "8080"');
    expect(overlay).toContain('"127.0.0.1:8080:8080"');
    expect(overlay).toContain(
      'PANOPTES_OIDC_CLIENT_SECRET_FILE: "/run/secrets/oidc_client_secret"'
    );
    expect(overlay).toContain('file: "./secrets/oidc-client-secret.private"');

    // Standard IdP issuer paths (Keycloak, Entra, Okta, Authentik) pass; query/hash fail.
    for (const validIssuer of [
      'https://id.example.com',
      'https://kc.example.com/realms/secops',
      'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0',
      'https://acme.okta.com/oauth2/default',
      'https://auth.example.com/application/o/panoptes/',
    ]) {
      expect(validateHttpsOriginOrPath(validIssuer, '--oidc-issuer')).toMatch(/^https:\/\//);
    }
    expect(() =>
      validateHttpsOriginOrPath('https://kc.example.com/realms/secops?foo=bar', '--oidc-issuer')
    ).toThrow();
    expect(() =>
      validateHttpsOriginOrPath('https://kc.example.com/realms/secops#frag', '--oidc-issuer')
    ).toThrow();

    // Non-interactive OIDC must reject missing secret file or missing allowlist.
    const badDir = makeTempDir('panoptes-oidc-bad-');
    stageComposeFiles(badDir);
    await expect(
      runWizard(
        parseWizardArgs([
          '--non-interactive',
          '--yes',
          '--dry-run',
          '--dir',
          badDir,
          '--mode',
          'docker',
          '--access-mode',
          'oidc',
          '--public-url',
          'https://desk.example.com',
          '--oidc-issuer',
          'https://kc.example.com/realms/secops',
          '--oidc-client-id',
          'panoptes-web',
          '--oidc-allowed-domains',
          'example.com',
        ]),
        {
          output: captureOutput().stream,
          env: { NO_COLOR: '1' },
          exec: dockerComposeConfigExec(badDir),
        }
      )
    ).rejects.toThrow(/--oidc-secret-file/);

    await expect(
      runWizard(
        parseWizardArgs([
          '--non-interactive',
          '--yes',
          '--dry-run',
          '--dir',
          badDir,
          '--mode',
          'docker',
          '--access-mode',
          'oidc',
          '--public-url',
          'https://desk.example.com',
          '--oidc-issuer',
          'https://kc.example.com/realms/secops',
          '--oidc-client-id',
          'panoptes-web',
          '--oidc-secret-file',
          srcSecret,
        ]),
        {
          output: captureOutput().stream,
          env: { NO_COLOR: '1' },
          exec: dockerComposeConfigExec(badDir),
        }
      )
    ).rejects.toThrow(/--oidc-allowed-domains/);
  });

  it('renders Caddy, Nginx, Traefik snippets and redacted MCP quick-config', () => {
    expect(
      renderReverseProxySnippet({
        proxyType: 'caddy',
        publicUrl: 'https://desk.example.com',
        port: 8080,
      })
    ).toContain('reverse_proxy 127.0.0.1:8080');
    expect(
      renderReverseProxySnippet({
        proxyType: 'nginx',
        publicUrl: 'https://desk.example.com',
        port: 8080,
      })
    ).toContain('proxy_pass http://127.0.0.1:8080');
    expect(
      renderReverseProxySnippet({
        proxyType: 'traefik',
        publicUrl: 'https://desk.example.com',
        port: 8080,
      })
    ).toContain('http://127.0.0.1:8080');
    const mcp = JSON.parse(renderMcpQuickstartConfig({ mcpUrl: 'http://127.0.0.1:8081/mcp' })) as {
      claudeCode: unknown;
      codex: unknown;
      cursor: unknown;
      antigravity: unknown;
    };
    expect(mcp).toHaveProperty('claudeCode');
    expect(mcp).toHaveProperty('codex');
    expect(mcp).toHaveProperty('cursor');
    expect(mcp).toHaveProperty('antigravity');
  });

  it('configures Tailscale mode with tailscale-identity, generates 0700 tailscale-serve.sh, PANOPTES_ALLOWED_HOSTS, and passes docker compose config -q', async () => {
    const dir = makeTempDir('panoptes-tailscale-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'tailscale',
        '--public-url',
        'https://panoptes.tail1234.ts.net',
        '--tailscale-auth',
        'tailscale-identity',
        '--trusted-proxy-domains',
        'northwind.example',
        '--trusted-proxy-ips',
        '127.0.0.1,::1,100.64.0.0/10',
        '--allowed-hosts',
        'desk.northwind.example',
      ]),
      { output: out.stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.accessMode).toBe('tailscale');
    expect(res.mcpUrl).toBe('http://127.0.0.1:8081/mcp');
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(res.tailscaleScriptPath).toBe(join(dir, 'tailscale-serve.sh'));

    const tsScript = readFileWithMode(join(dir, 'tailscale-serve.sh'));
    expect(tsScript.content).toContain('tailscale serve --bg --https=443 "http://127.0.0.1:8080"');
    if (POSIX) expect(tsScript.mode).toBe(0o700);
    const syntax = spawnSync('sh', ['-n', join(dir, 'tailscale-serve.sh')], { encoding: 'utf8' });
    expect(syntax.status, syntax.stderr).toBe(0);

    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_TRUSTED_PROXY_PRESET).toBe('tailscale');
    expect(envMap.PANOPTES_TRUSTED_PROXY_DOMAINS).toBe('northwind.example');
    expect(envMap.PANOPTES_TRUSTED_PROXY_IPS).toBe('127.0.0.1,::1,100.64.0.0/10');
    expect(envMap.PANOPTES_ALLOWED_HOSTS).toBe('desk.northwind.example');

    const overlay = readFileSync(join(dir, 'compose.local.yaml'), 'utf8');
    expect(overlay).toContain('PANOPTES_TRUSTED_PROXY_PRESET: "tailscale"');
    expect(overlay).toContain('PANOPTES_ACCESS_CLIENT_PORT: "8081"');
    expect(overlay).toContain('PANOPTES_ALLOWED_HOSTS: "desk.northwind.example"');
  });

  it('configures reverse-proxy forward-auth across all 5 proxies, generates 0400 trusted_proxy_secret never in .env/stdout, and writes proxy configs', async () => {
    const cases = [
      {
        proxyType: 'caddy',
        proxyAuth: 'authelia',
        expectedFile: 'Caddyfile',
        token: 'forward_auth',
      },
      {
        proxyType: 'nginx',
        proxyAuth: 'authentik',
        expectedFile: 'nginx.conf',
        token: 'auth_request',
      },
      {
        proxyType: 'traefik',
        proxyAuth: 'oauth2-proxy',
        expectedFile: 'traefik-dynamic.yml',
        token: 'forwardAuth:',
      },
      {
        proxyType: 'haproxy',
        proxyAuth: 'authelia',
        expectedFile: 'haproxy.cfg',
        token: 'timeout tunnel 3600s',
      },
      {
        proxyType: 'pangolin',
        proxyAuth: 'pangolin',
        expectedFile: 'pangolin-notes.md',
        token: 'PANOPTES_TRUSTED_PROXY_PRESET=pangolin',
      },
      {
        proxyType: 'pangolin',
        proxyAuth: 'custom',
        expectedFile: 'pangolin-notes.md',
        token: 'X-Panoptes-Proxy-Secret',
      },
    ] as const;

    for (const tc of cases) {
      const dir = makeTempDir(`panoptes-proxy-${tc.proxyType}-`);
      stageComposeFiles(dir);
      const out = captureOutput();
      const args = [
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'reverse-proxy',
        '--public-url',
        'https://desk.northwind.example',
        '--proxy-type',
        tc.proxyType,
        '--proxy-auth',
        tc.proxyAuth,
        '--trusted-proxy-ips',
        '127.0.0.1,172.18.0.0/16',
        '--trusted-proxy-domains',
        'northwind.example',
        ...(tc.proxyAuth === 'custom'
          ? [
              '--trusted-proxy-email-header',
              'x-corp-email',
              '--trusted-proxy-groups-header',
              'x-corp-groups',
            ]
          : ['--trusted-proxy-required-group', 'secops']),
      ];
      const res = await runWizard(parseWizardArgs(args), {
        output: out.stream,
        env: { NO_COLOR: '1' },
        exec: dockerComposeConfigExec(dir),
      });
      expect(res.exitCode, tc.proxyType).toBe(0);
      expect(res.doctor?.composeConfig, tc.proxyType).toBe('pass');
      expect(res.mcpUrl, tc.proxyType).toBe('http://127.0.0.1:8081/mcp');
      expect(proxyConfigFilename(tc.proxyType)).toBe(tc.expectedFile);

      const secretPath = join(dir, 'secrets', 'trusted_proxy_secret');
      const secretFile = readFileWithMode(secretPath);
      const secretVal = secretFile.content.trim();
      expect(secretVal.length, tc.proxyType).toBeGreaterThanOrEqual(32);
      if (POSIX) expect(secretFile.mode, tc.proxyType).toBe(0o400);

      // Secret MUST NEVER appear in .env, stdout, or proxy config template!
      const envText = readFileSync(join(dir, '.env'), 'utf8');
      const proxyPath = join(dir, 'proxy', tc.expectedFile);
      const proxyFile = readFileWithMode(proxyPath);
      if (POSIX) expect(proxyFile.mode, tc.proxyType).toBe(0o600);
      expect(envText, tc.proxyType).not.toContain(secretVal);
      expect(out.text(), tc.proxyType).not.toContain(secretVal);
      expect(proxyFile.content, tc.proxyType).not.toContain(secretVal);
      expect(proxyFile.content, tc.proxyType).toContain(tc.token);
      expect(proxyFile.content, tc.proxyType).toContain('X-Panoptes-Proxy-Secret');

      const overlay = readFileSync(join(dir, 'compose.local.yaml'), 'utf8');
      expect(overlay, tc.proxyType).toContain(
        'PANOPTES_TRUSTED_PROXY_SECRET_FILE: "/run/secrets/trusted_proxy_secret"'
      );
      expect(overlay, tc.proxyType).toContain('file: "./secrets/trusted_proxy_secret"');
    }
  });

  it('configures all 4 gateway-jwt providers (pomerium, google-iap, aws-alb, custom-jwt) and passes docker compose config -q', async () => {
    const providerArgs: { name: string; extra: string[]; checkKey: string; checkVal: string }[] = [
      {
        name: 'pomerium',
        extra: [
          '--gateway-jwt-provider',
          'pomerium',
          '--gateway-jwt-issuer',
          'https://authenticate.northwind.example',
          '--gateway-jwt-audience',
          'desk.northwind.example',
        ],
        checkKey: 'PANOPTES_GATEWAY_JWT_PROVIDER',
        checkVal: 'pomerium',
      },
      {
        name: 'google-iap',
        extra: [
          '--gateway-jwt-provider',
          'google-iap',
          '--gateway-jwt-audience',
          '/projects/123456789/global/backendServices/987654321',
        ],
        checkKey: 'PANOPTES_GATEWAY_JWT_AUDIENCE',
        checkVal: '/projects/123456789/global/backendServices/987654321',
      },
      {
        name: 'aws-alb',
        extra: ['--gateway-jwt-provider', 'aws-alb', '--gateway-jwt-aws-region', 'us-east-1'],
        checkKey: 'PANOPTES_GATEWAY_JWT_AWS_REGION',
        checkVal: 'us-east-1',
      },
      {
        name: 'custom-jwt',
        extra: [
          '--gateway-jwt-provider',
          'custom-jwt',
          '--gateway-jwt-header',
          'x-edge-jwt',
          '--gateway-jwt-jwks-url',
          'https://keys.northwind.example/.well-known/jwks.json',
          '--gateway-jwt-issuer',
          'https://keys.northwind.example',
          '--gateway-jwt-audience',
          'panoptes',
        ],
        checkKey: 'PANOPTES_GATEWAY_JWT_HEADER',
        checkVal: 'x-edge-jwt',
      },
    ];

    for (const tc of providerArgs) {
      const dir = makeTempDir(`panoptes-jwt-${tc.name}-`);
      stageComposeFiles(dir);
      const res = await runWizard(
        parseWizardArgs([
          '--non-interactive',
          '--yes',
          '--dry-run',
          '--dir',
          dir,
          '--mode',
          'docker',
          '--access-mode',
          'gateway-jwt',
          '--public-url',
          'https://desk.northwind.example',
          '--gateway-jwt-domains',
          'northwind.example',
          ...tc.extra,
        ]),
        {
          output: captureOutput().stream,
          env: { NO_COLOR: '1' },
          exec: dockerComposeConfigExec(dir),
        }
      );
      expect(res.exitCode, tc.name).toBe(0);
      expect(res.accessMode, tc.name).toBe('gateway-jwt');
      expect(res.mcpUrl, tc.name).toBe('http://127.0.0.1:8081/mcp');
      expect(res.doctor?.composeConfig, tc.name).toBe('pass');
      const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
      expect(envMap[tc.checkKey], tc.name).toBe(tc.checkVal);
    }
  });

  it('configures vpn-lan mode with explicit bind, allowed hosts, internal TLS template, and security notice', async () => {
    const dir = makeTempDir('panoptes-vpn-lan-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'vpn-lan',
        '--bind',
        '10.8.0.1',
        '--public-url',
        'https://panoptes.corp.internal',
        '--allowed-hosts',
        'panoptes.corp.internal,10.8.0.1:8080',
        '--vpn-tls-template',
        'caddy',
      ]),
      { output: out.stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.accessMode).toBe('vpn-lan');
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(out.text()).toContain('Private network / VPN / LAN security notice');

    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_BIND_ADDRESS).toBe('10.8.0.1');
    expect(envMap.PANOPTES_ALLOWED_HOSTS).toBe('panoptes.corp.internal,10.8.0.1:8080');

    const overlay = readFileSync(join(dir, 'compose.local.yaml'), 'utf8');
    expect(overlay).toContain('PANOPTES_PORT: "8080"');
    expect(overlay).toContain('"127.0.0.1:8080:8080"');
    expect(overlay).toContain('"10.8.0.1:8080:8080"');
    const caddyFile = readFileWithMode(join(dir, 'proxy', 'Caddyfile'));
    expect(caddyFile.content).toContain('tls internal');
  });

  it('generates valid Caddy v2 forward_auth, Authentik Traefik URL, X-Forwarded-Email stripping, and hostname-only Nginx/Traefik matching', () => {
    const caddyAuthelia = renderReverseProxySnippet({
      proxyType: 'caddy',
      publicUrl: 'https://desk.example.com:8443',
      port: 8080,
      proxyAuth: 'authelia',
    });
    expect(caddyAuthelia).toContain('forward_auth http://authelia:9091 {');
    expect(caddyAuthelia).toContain('uri /api/authz/forward-auth');
    expect(caddyAuthelia).toContain('request_header -Remote-Groups');
    expect(caddyAuthelia).not.toContain('forward_auth http://authelia:9091/api/authz/forward-auth');

    const traefikAuthentik = renderReverseProxySnippet({
      proxyType: 'traefik',
      publicUrl: 'https://desk.example.com:8443',
      port: 8080,
      proxyAuth: 'authentik',
    });
    expect(traefikAuthentik).toContain(
      'address: "http://authentik-server:9000/outpost.goauthentik.io/auth/traefik"'
    );
    expect(traefikAuthentik).toContain('rule: "Host(`desk.example.com`)"');
    expect(traefikAuthentik).toContain('panoptes-strip-auth-headers:');
    expect(traefikAuthentik).toContain('X-Authentik-Groups: ""');

    const nginxOauth2 = renderReverseProxySnippet({
      proxyType: 'nginx',
      publicUrl: 'https://desk.example.com:8443',
      port: 8080,
      proxyAuth: 'oauth2-proxy',
    });
    expect(nginxOauth2).toContain('server_name desk.example.com;');
    expect(nginxOauth2).toContain('proxy_set_header X-Forwarded-Email "";');

    const haproxyOauth2 = renderReverseProxySnippet({
      proxyType: 'haproxy',
      publicUrl: 'https://desk.example.com',
      port: 8080,
      proxyAuth: 'oauth2-proxy',
    });
    expect(haproxyOauth2).toContain('http-request del-header X-Forwarded-Email');

    const pangolinNative = renderReverseProxySnippet({
      proxyType: 'pangolin',
      publicUrl: 'https://desk.example.com',
      port: 8080,
      proxyAuth: 'pangolin',
      trustedProxyIps: '127.0.0.1,10.42.0.0/16',
    });
    expect(pangolinNative).toContain('PANOPTES_TRUSTED_PROXY_PRESET=pangolin');
    expect(pangolinNative).toContain('`Remote-Email`');
    expect(pangolinNative).toContain('`Remote-Name`');
    expect(pangolinNative).toContain('`Remote-User`');
    expect(pangolinNative).toContain('`Remote-Role`');
    expect(pangolinNative).toContain('PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP');
    expect(pangolinNative).toContain('X-Panoptes-Proxy-Secret');

    const pangolinBuiltin = renderReverseProxySnippet({
      proxyType: 'pangolin',
      publicUrl: 'https://desk.example.com',
      port: 8080,
      proxyAuth: 'builtin',
    });
    expect(pangolinBuiltin).toContain('--proxy-auth pangolin');
    expect(pangolinBuiltin).toContain('`Remote-Role`');

    const traefikPangolin = renderReverseProxySnippet({
      proxyType: 'traefik',
      publicUrl: 'https://desk.example.com',
      port: 8080,
      proxyAuth: 'pangolin',
    });
    expect(traefikPangolin).toContain('Remote-Email: ""');
    expect(traefikPangolin).toContain('Remote-Role: ""');
    expect(traefikPangolin).toContain('- "Remote-Role"');
  });

  it('configures --proxy-type pangolin --proxy-auth pangolin and parses cleanly through real API readConfig()', async () => {
    const dir = makeTempDir('panoptes-pangolin-preset-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'reverse-proxy',
        '--public-url',
        'https://desk.northwind.example',
        '--proxy-type',
        'pangolin',
        '--proxy-auth',
        'pangolin',
        '--trusted-proxy-ips',
        '127.0.0.1,172.18.0.0/16',
        '--trusted-proxy-domains',
        'northwind.example',
        '--trusted-proxy-required-group',
        'admin',
      ]),
      { output: out.stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(res.mcpUrl).toBe('http://127.0.0.1:8081/mcp');

    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_TRUSTED_PROXY_PRESET).toBe('pangolin');
    expect(envMap.PANOPTES_TRUSTED_PROXY_DOMAINS).toBe('northwind.example');
    expect(envMap.PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP).toBe('admin');

    const overlay = readFileSync(join(dir, 'compose.local.yaml'), 'utf8');
    expect(overlay).toContain('PANOPTES_TRUSTED_PROXY_PRESET: "pangolin"');
    expect(overlay).toContain(
      'PANOPTES_TRUSTED_PROXY_SECRET_FILE: "/run/secrets/trusted_proxy_secret"'
    );

    const notes = readFileSync(join(dir, 'proxy', 'pangolin-notes.md'), 'utf8');
    expect(notes).toContain('PANOPTES_TRUSTED_PROXY_PRESET=pangolin');
    expect(notes).toContain('Remote-Email');
    expect(notes).toContain('Remote-Name');
    expect(notes).toContain('Remote-User');
    expect(notes).toContain('Remote-Role');

    const apiEnv = {
      ...envMap,
      PANOPTES_TRUSTED_PROXY_SECRET_FILE: join(dir, 'secrets', 'trusted_proxy_secret'),
      PANOPTES_ACCESS_CLIENT_PORT: '8081',
    };
    const parsedApi = readApiConfig(apiEnv);
    expect(parsedApi.trustedProxy?.meta.providerName).toBe('Pangolin');
    expect(parsedApi.trustedProxy?.assertionHeaders).toContain('remote-role');
    expect(parsedApi.clientPort).toBe(8081);
  });

  it('defaults container-mode trusted-proxy CIDRs to include container bridge subnet and aligns OpenRouter key regex', async () => {
    expect(validateProviderKey('openrouter', 'sk-or-v1-' + 'a'.repeat(64))).toBe(true);
    expect(validateProviderKey('openrouter', 'sk-or-v1-short-not-hex!')).toBe(false);

    const dir = makeTempDir('panoptes-bridge-cidr-');
    stageComposeFiles(dir);
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--access-mode',
        'tailscale',
        '--public-url',
        'https://panoptes.tail1234.ts.net',
        '--tailscale-auth',
        'tailscale-identity',
        '--trusted-proxy-domains',
        'northwind.example',
      ]),
      { output: captureOutput().stream, env: { NO_COLOR: '1' }, exec: dockerComposeConfigExec(dir) }
    );
    expect(res.exitCode).toBe(0);
    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_TRUSTED_PROXY_IPS).toContain('172.16.0.0/12');
  });

  it('executes container demo-seed with explicit PANOPTES_DEMO_SEED=true and checks exit status', async () => {
    const dir = makeTempDir('panoptes-demo-live-');
    stageComposeFiles(dir);
    const cmds: string[] = [];
    const exec: ExecSyncFn = (file, args) => {
      cmds.push(`${file} ${args.join(' ')}`);
      return okExec('Seeded');
    };
    const okFetch = (() =>
      Promise.resolve(
        new Response(JSON.stringify({ ok: true, migrations: ['0001.sql', '0067.sql'] }), {
          status: 200,
        })
      )) as unknown as typeof fetch;

    const okRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--demo',
        '--no-service-enable',
        '--dir',
        dir,
        '--mode',
        'docker',
      ]),
      {
        output: captureOutput().stream,
        env: { NO_COLOR: '1' },
        exec,
        fetch: okFetch,
        sleep: () => Promise.resolve(),
      }
    );
    expect(okRes.exitCode).toBe(0);
    expect(
      cmds.some((c) =>
        c.includes('exec -T -e PANOPTES_DEMO_SEED=true api node /opt/desk/api/bin/demo-seed.js')
      )
    ).toBe(true);

    // Non-zero demo-seed exit must fail the wizard cleanly.
    const failDir = makeTempDir('panoptes-demo-fail-');
    stageComposeFiles(failDir);
    const failSeedExec: ExecSyncFn = (_file, args) => {
      if (args.includes('/opt/desk/api/bin/demo-seed.js')) {
        return failExec('seed error', 1);
      }
      return okExec('ok');
    };
    const failRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--demo',
        '--no-service-enable',
        '--dir',
        failDir,
        '--mode',
        'docker',
      ]),
      {
        output: captureOutput().stream,
        env: { NO_COLOR: '1' },
        exec: failSeedExec,
        fetch: okFetch,
        sleep: () => Promise.resolve(),
      }
    );
    expect(failRes.exitCode).toBe(1);
    expect(failRes.doctor?.healthDetail).toContain('demo seed failed');
  });

  it('validates CIDR allowlists and allowed hosts strictly, rejecting wildcards and malformed values', () => {
    expect(validateTrustedProxyCidrs('')).toBe('127.0.0.1,::1');
    expect(validateTrustedProxyCidrs('127.0.0.1, 172.18.0.0/16, fd7a:115c:a1e0::/48')).toBe(
      '127.0.0.1,172.18.0.0/16,fd7a:115c:a1e0::/48'
    );
    for (const bad of [
      '*',
      'any',
      '0.0.0.0/0',
      '::/0',
      '::ffff:0:0/96',
      '0.0.0.0',
      '::',
      '10.0.0.1/33',
      'bad',
    ]) {
      expect(() => validateTrustedProxyCidrs(bad), bad).toThrow();
    }
    expect(validateAllowedHosts('Panoptes.Tail1234.ts.net, 10.8.0.1:8080')).toBe(
      'panoptes.tail1234.ts.net,10.8.0.1:8080'
    );
    for (const badHost of ['*.example.com', 'https://a.example.com', 'a.example.com/path']) {
      expect(() => validateAllowedHosts(badHost), badHost).toThrow();
    }
    expect(
      renderTailscaleServeScript({
        publicUrl: 'https://panoptes.tail1234.ts.net',
        port: 8080,
      })
    ).toContain('tailscale serve --bg --https=443');
  });

  it('supports interactive 7-mode access picker for reverse-proxy + Authelia forward-auth', async () => {
    const dir = makeTempDir('panoptes-interactive-authelia-');
    stageComposeFiles(dir);
    const answers = [
      // Step 1: profile=1 (prod), mode=1 (docker), dir, port, clientPort, dbPort
      '1',
      '1',
      dir,
      '8080',
      '8081',
      '55432',
      // Step 2: scanner=1 (standard), access=4 (reverse-proxy)
      '1',
      '4',
      'https://desk.northwind.example',
      '1', // Caddy
      '2', // Authelia
      '127.0.0.1,172.18.0.0/16',
      '', // emails
      'northwind.example', // domains
      'secops', // required group
      '', // extra allowed hosts
      // Step 3: AI=1 (none)
      '1',
      // Step 4: Providers=0 (done)
      '0',
      // Step 5: autoupdate=4 (manual), dailyBackup=n, mcpConfig=y
      '4',
      'n',
      'y',
    ];
    const out = captureOutput();
    const res = await runWizard(parseWizardArgs(['--dry-run', '--dir', dir]), {
      input: scriptedInput(answers),
      output: out.stream,
      env: { NO_COLOR: '1' },
      platform: 'linux',
      homeDir: makeTempDir('panoptes-home-'),
      exec: dockerComposeConfigExec(dir),
    });
    expect(res.exitCode).toBe(0);
    expect(res.accessMode).toBe('reverse-proxy');
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(existsSync(join(dir, 'secrets', 'trusted_proxy_secret'))).toBe(true);
    expect(existsSync(join(dir, 'proxy', 'Caddyfile'))).toBe(true);

    // Verify generated .env + 0400 secret file parse cleanly through the REAL API readConfig()!
    const apiEnv = {
      ...parseEnv(readFileSync(join(dir, '.env'), 'utf8')),
      PANOPTES_TRUSTED_PROXY_SECRET_FILE: join(dir, 'secrets', 'trusted_proxy_secret'),
      PANOPTES_ACCESS_CLIENT_PORT: '8081',
    };
    const parsedApi = readApiConfig(apiEnv);
    expect(parsedApi.trustedProxy?.meta.providerName).toBe('Authelia');
    expect(parsedApi.clientPort).toBe(8081);
  });

  it('supports interactive 7-mode access picker for reverse-proxy + Pangolin forward-auth', async () => {
    const dir = makeTempDir('panoptes-interactive-pangolin-');
    stageComposeFiles(dir);
    const answers = [
      // Step 1: profile=1 (prod), mode=1 (docker), dir, port, clientPort, dbPort
      '1',
      '1',
      dir,
      '8080',
      '8081',
      '55432',
      // Step 2: scanner=1 (standard), access=4 (reverse-proxy)
      '1',
      '4',
      'https://desk.northwind.example',
      '4', // Pangolin proxy
      '5', // Pangolin forward-auth preset
      '127.0.0.1,172.18.0.0/16',
      '', // emails
      'northwind.example', // domains
      'admin', // required group (Remote-Role)
      '', // extra allowed hosts
      // Step 3: AI=1 (none)
      '1',
      // Step 4: Providers=0 (done)
      '0',
      // Step 5: autoupdate=4 (manual), dailyBackup=n, mcpConfig=y
      '4',
      'n',
      'y',
    ];
    const out = captureOutput();
    const res = await runWizard(parseWizardArgs(['--dry-run', '--dir', dir]), {
      input: scriptedInput(answers),
      output: out.stream,
      env: { NO_COLOR: '1' },
      platform: 'linux',
      homeDir: makeTempDir('panoptes-home-'),
      exec: dockerComposeConfigExec(dir),
    });
    expect(res.exitCode).toBe(0);
    expect(res.accessMode).toBe('reverse-proxy');
    expect(res.doctor?.composeConfig).toBe('pass');
    expect(existsSync(join(dir, 'secrets', 'trusted_proxy_secret'))).toBe(true);
    expect(existsSync(join(dir, 'proxy', 'pangolin-notes.md'))).toBe(true);
    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_TRUSTED_PROXY_PRESET).toBe('pangolin');
  });
});

describe('interactive TTY flows: masked secrets, AI providers, and Cloud/SCM/Netlify providers', () => {
  it('masks raw-mode TTY secret input with asterisks and supports backspace without echoing plaintext', async () => {
    const fakeTty = new PassThrough() as PassThrough & {
      isTTY?: boolean;
      setRawMode?: (mode: boolean) => void;
    };
    const rawModes: boolean[] = [];
    fakeTty.isTTY = true;
    fakeTty.setRawMode = (mode: boolean) => {
      rawModes.push(mode);
    };
    const out = captureOutput();
    const prompter = createPrompter(fakeTty, out.stream);
    const pending = prompter.askSecret('API key');
    fakeTty.write('sk-ant-abX\x7fcd\r');
    const secret = await pending;
    prompter.close();

    expect(secret).toBe('sk-ant-abcd');
    expect(rawModes).toEqual([true, false]);
    expect(out.text()).not.toContain('sk-ant-abcd');
    expect(out.text()).toContain('*');
  });

  it('runs full interactive wizard configuring scanner + passive Nuclei + OpenRouter + AWS/GCP/Azure/Cloudflare/GitHub/Netlify', async () => {
    const dir = makeTempDir('panoptes-interactive-');
    stageComposeFiles(dir);
    const saSrcDir = makeTempDir('panoptes-sa-src-');
    const gcpSaSrc = join(saSrcDir, 'gcp-sa.json');
    writeFileSync(
      gcpSaSrc,
      JSON.stringify({
        client_email: 'scanner@acme-prod-123.iam.gserviceaccount.com',
        private_key: '-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----\n',
      }),
      { mode: 0o600 }
    );

    const syntheticOpenRouterKey = 'sk-or-v1-' + 'a'.repeat(64);
    const syntheticAwsSecret = 'syntheticAwsSecretKey1234567890abcd';
    const syntheticAzureSecret = 'synthetic-azure-client-secret-987654';
    const syntheticCfToken = 'cf-synthetic-readonly-token-123456';
    const syntheticGhToken = 'ghp_syntheticReadOnlyToken1234567890';
    const syntheticNetlifyToken = 'nfp_syntheticNetlifyToken1234567890';
    const tenantUuid = '11111111-2222-4333-8444-555555555555';
    const subUuid = '22222222-3333-4444-8555-666666666666';
    const clientUuid = '33333333-4444-4555-8666-777777777777';
    const netlifySiteUuid = '44444444-5555-4666-8777-888888888888';

    const answers = [
      // Step 1: profile=1 (prod), mode=1 (docker), dir, port, clientPort, dbPort
      '1',
      '1',
      dir,
      '8080',
      '8081',
      '55432',
      // Step 2: scanner=2 (full 10-engine), passive nuclei=y, hosts, access=1 (localhost)
      '2',
      'y',
      'app.example.com,api.example.com',
      '1',
      // Step 3: AI=2 (openrouter), masked key, dailyCap, monthlyCap, ZDR=y
      '2',
      syntheticOpenRouterKey,
      '15',
      '75',
      'y',
      // Step 4: Provider menu loop:
      // [1] AWS
      '1',
      '123456789012',
      'us-east-1',
      'AKIAIOSFODNN7EXAMPLE',
      syntheticAwsSecret,
      'acme-audit-bucket',
      // [2] GCP (option 1: SA JSON file)
      '2',
      'acme-prod-123',
      '1',
      gcpSaSrc,
      // [3] Azure / Entra ID
      '3',
      tenantUuid,
      subUuid,
      clientUuid,
      syntheticAzureSecret,
      // [4] Cloudflare
      '4',
      '0123456789abcdef0123456789abcdef',
      syntheticCfToken,
      // [5] GitHub
      '5',
      'demo/api-service',
      syntheticGhToken,
      // [6] Netlify + hosted drift hosts
      '6',
      `Main=${netlifySiteUuid}`,
      syntheticNetlifyToken,
      'web.example.com',
      // [0] Done
      '0',
      // Step 5: autoupdate=3 (nightly), dailyBackup=y, mcpConfig=y
      '3',
      'y',
      'y',
    ];

    const out = captureOutput();
    const res = await runWizard(parseWizardArgs(['--dry-run', '--dir', dir]), {
      input: scriptedInput(answers),
      output: out.stream,
      env: { NO_COLOR: '1' },
      platform: 'linux',
      homeDir: makeTempDir('panoptes-home-'),
      exec: dockerComposeConfigExec(dir),
    });

    expect(res.exitCode).toBe(0);
    expect(res.channel).toBe('nightly');
    expect(res.autoupdate).toBe('nightly');
    expect(res.scannerEnabled).toBe(true);
    expect(res.nucleiPassive).toBe(true);
    expect(res.aiProvider).toBe('openrouter');
    expect(res.dailyCapUsd).toBe(15);
    expect(res.monthlyCapUsd).toBe(75);
    expect(res.doctor?.composeConfig).toBe('pass');

    // Verify ZERO secrets leaked into stdout or .env!
    const stdoutText = out.text();
    const envText = readFileSync(join(dir, '.env'), 'utf8');
    for (const secret of [
      syntheticOpenRouterKey,
      syntheticAwsSecret,
      syntheticAzureSecret,
      syntheticCfToken,
      syntheticGhToken,
      syntheticNetlifyToken,
    ]) {
      expect(stdoutText).not.toContain(secret);
      expect(envText).not.toContain(secret);
    }

    // Verify 0400 secret files created
    const openrouterPath = join(dir, 'secrets', 'openrouter.key');
    const ghSecretPath = join(dir, 'secrets', 'scanner-github-token.private');
    const gcpSaDest = join(dir, 'secrets', 'gcp-sa.json');
    const awsCredsDest = join(dir, 'secrets', 'aws-creds.json');
    const azureCredsDest = join(dir, 'secrets', 'azure-creds.json');
    const secretContents = new Map<string, string>();
    for (const path of [openrouterPath, ghSecretPath, gcpSaDest, awsCredsDest, azureCredsDest]) {
      const file = readFileWithMode(path);
      if (POSIX) expect(file.mode, path).toBe(0o400);
      secretContents.set(path, file.content);
    }
    expect(secretContents.get(openrouterPath)?.trim()).toBe(syntheticOpenRouterKey);
    expect(secretContents.get(ghSecretPath)?.trim()).toBe(syntheticGhToken);

    // Verify scanner.env has passive Nuclei + Netlify hosted drift hosts
    const scannerEnv = parseEnv(readFileSync(join(dir, 'scanner.env'), 'utf8'));
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED).toBe('true');
    expect(scannerEnv.PANOPTES_SCANNER_NUCLEI_HOSTS).toBe('app.example.com,api.example.com');
    expect(scannerEnv.PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED).toBe('true');
    expect(scannerEnv.PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS).toBe('web.example.com');

    // Verify generated worker.env passes the REAL Panoptes worker provider settings parser!
    const workerEnvPath = join(dir, 'worker.env');
    const workerEnvFile = readFileWithMode(workerEnvPath);
    if (POSIX) expect(workerEnvFile.mode).toBe(0o600);
    const workerEnv = parseEnv(workerEnvFile.content);
    const feeds = configuredFeeds({
      ...workerEnv,
      // Container mounts ./secrets/gcp-sa.json at /run/secrets/gcp_sa; point to host path for unit parse check.
      PANOPTES_PROVIDER_GCP_SA_FILE: gcpSaDest,
    });
    for (const provider of ['aws', 'gcp', 'azure', 'cloudflare', 'github', 'netlify'] as const) {
      const matched = feeds.filter((f) => f.provider === provider);
      expect(matched.length, provider).toBeGreaterThan(0);
      expect(
        matched.every((f) => f.configured === true),
        provider
      ).toBe(true);
    }

    // Verify REAL resolved `docker compose config --format json` preserves scanner.env & worker.env
    // (docker-compose.yml must NEVER wipe env_file values with empty/false environment defaults)
    // AND aligns API container PANOPTES_PORT with host port 8080!
    if (HAS_DOCKER) {
      const resolved = spawnSync(
        'docker',
        [
          'compose',
          '-f',
          'docker-compose.yml',
          '-f',
          'compose.local.yaml',
          '--profile',
          'scanner',
          'config',
          '--format',
          'json',
        ],
        { cwd: dir, encoding: 'utf8', timeout: 20_000 }
      );
      expect(resolved.status, resolved.stderr).toBe(0);
      const parsed = JSON.parse(resolved.stdout) as {
        services: {
          api: {
            environment: Record<string, string>;
            ports: Array<{ target: number; published: string; host_ip: string }>;
          };
          worker: { environment: Record<string, string> };
          scanner: { environment: Record<string, string> };
        };
      };
      expect(parsed.services.api.environment.PANOPTES_PORT).toBe('8080');
      expect(parsed.services.api.ports).toMatchObject([
        { target: 8080, published: '8080', host_ip: '127.0.0.1' },
      ]);
      for (const flag of [
        'PANOPTES_SCANNER_INVENTORY_ENABLED',
        'PANOPTES_SCANNER_POSTURE_ENABLED',
        'PANOPTES_SCANNER_INTEL_ENABLED',
        'PANOPTES_SCANNER_SUPPLY_ENABLED',
        'PANOPTES_SCANNER_IMAGES_ENABLED',
        'PANOPTES_SCANNER_CODE_ENABLED',
        'PANOPTES_SCANNER_PQC_ENABLED',
        'PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED',
      ]) {
        expect(parsed.services.scanner.environment[flag], flag).toBe('true');
      }
      expect(parsed.services.worker.environment.PANOPTES_PROVIDER_GITHUB_TOKEN).toBe(
        syntheticGhToken
      );
      expect(parsed.services.worker.environment.PANOPTES_PROVIDER_CLOUDFLARE_TOKEN).toBe(
        syntheticCfToken
      );
      expect(parsed.services.worker.environment.PANOPTES_PROVIDER_NETLIFY_TOKEN).toBe(
        syntheticNetlifyToken
      );
    }
  });

  it('configures local llama.cpp (llama-server) keyless and with optional --ai-key-file without leaking secrets', async () => {
    expect(validateProviderKey('llamacpp', 'local-no-auth')).toBe(true);
    expect(validateProviderKey('llamacpp', 'llama-server-token-12345')).toBe(true);
    expect(validateProviderKey('llamacpp', 'short')).toBe(false);

    // 1. Keyless local llama.cpp in Docker mode.
    const keylessDir = makeTempDir('panoptes-llamacpp-keyless-');
    stageComposeFiles(keylessDir);
    const keylessOut = captureOutput();
    const keylessRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        keylessDir,
        '--mode',
        'docker',
        '--ai-provider',
        'llamacpp',
        '--llamacpp-url',
        'http://127.0.0.1:8080',
      ]),
      {
        output: keylessOut.stream,
        env: { NO_COLOR: '1' },
        platform: 'linux',
        exec: dockerComposeConfigExec(keylessDir),
      }
    );
    expect(keylessRes.exitCode).toBe(0);
    expect(keylessRes.aiProvider).toBe('llamacpp');
    expect(keylessRes.doctor?.composeConfig).toBe('pass');
    const keylessOverlay = readFileSync(join(keylessDir, 'compose.local.yaml'), 'utf8');
    expect(keylessOverlay).toContain('PANOPTES_LLAMACPP_BASE_URL: "http://127.0.0.1:8080"');
    expect(keylessOverlay).not.toContain('PANOPTES_LLAMACPP_KEY_FILE');
    expect(existsSync(join(keylessDir, 'secrets', 'llamacpp.key'))).toBe(false);

    // 2. Optional llama-server --api-key token file in bare-metal mode.
    const keyedDir = makeTempDir('panoptes-llamacpp-keyed-');
    const srcKeyDir = makeTempDir('panoptes-llamacpp-src-');
    const syntheticLlamaKey = 'llama-server-synthetic-secret-987654321';
    const srcKeyPath = join(srcKeyDir, 'llamacpp.key');
    writeFileSync(srcKeyPath, syntheticLlamaKey + '\n', { mode: 0o600 });

    const keyedOut = captureOutput();
    const keyedRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        keyedDir,
        '--mode',
        'bare-metal',
        '--ai-provider',
        'llamacpp',
        '--llamacpp-url',
        'http://127.0.0.1:8090',
        '--ai-key-file',
        srcKeyPath,
      ]),
      {
        output: keyedOut.stream,
        env: { NO_COLOR: '1' },
        platform: 'linux',
      }
    );
    expect(keyedRes.exitCode).toBe(0);
    expect(keyedRes.aiProvider).toBe('llamacpp');
    const bmEnvText = readFileSync(join(keyedDir, '.env'), 'utf8');
    expect(bmEnvText).not.toContain(syntheticLlamaKey);
    expect(keyedOut.text()).not.toContain(syntheticLlamaKey);
    const bmEnv = parseEnv(bmEnvText);
    expect(bmEnv.PANOPTES_LLAMACPP_BASE_URL).toBe('http://127.0.0.1:8090');
    expect(bmEnv.PANOPTES_LLAMACPP_KEY_FILE).toBe(join(keyedDir, 'secrets', 'llamacpp.key'));
    const savedKey = readFileWithMode(join(keyedDir, 'secrets', 'llamacpp.key'));
    expect(savedKey.content.trim()).toBe(syntheticLlamaKey);
    if (POSIX) expect(savedKey.mode).toBe(0o400);
  });
});

describe('LiteLLM gateway setup', () => {
  const install = async (args: string[], answers?: string[]) => {
    const dir = makeTempDir('panoptes-gateway-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const result = await runWizard(
      parseWizardArgs([
        ...(answers ? [] : ['--non-interactive', '--yes', '--mode', 'docker']),
        ...['--dry-run', '--dir', dir, ...args],
      ]),
      {
        ...(answers ? { input: scriptedInput(['1', '1', dir, ...answers]) } : {}),
        output: out.stream,
        env: { NO_COLOR: '1' },
        platform: 'linux',
        homeDir: makeTempDir('panoptes-home-'),
        exec: dockerComposeConfigExec(dir),
      }
    );
    const read = (name: string) => readFileSync(join(dir, name), 'utf8');
    return {
      dir,
      result,
      text: out.text(),
      env: parseEnv(read('.env')),
      overlay: read('compose.local.yaml'),
    };
  };
  const gateway = (url: string, ...more: string[]) => [
    ...['--ai-provider', 'litellm', '--litellm-url', url, ...more],
  ];

  it('writes the address where every service reads it, path included', async () => {
    const { env, overlay, result, text } = await install(
      gateway('https://gateway.example.com/proxy/v1/')
    );
    expect(env).toMatchObject({
      PANOPTES_LITELLM_BASE_URL: 'https://gateway.example.com/proxy/v1',
      PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
    });
    expect(env.PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK).toBeUndefined();
    // A value in one service's overlay would hide the shared one from .env.
    expect(overlay).not.toContain('PANOPTES_LITELLM_');
    expect(result).toMatchObject({ hasAiKeyFile: false, zdr: false });
    expect(text).toContain('litellm (https://gateway.example.com/proxy/v1; no key file');
    expect(text).toContain('ZDR not attested');
    expect(text).not.toContain('ZDR=on');
  });

  it('says so when neither an address nor a key was given', async () => {
    const { text, env } = await install(['--ai-provider', 'litellm']);
    expect(text).toContain('no address yet, set PANOPTES_LITELLM_BASE_URL in .env');
    expect(text).not.toContain('key file 0400;');
    expect(env.PANOPTES_LITELLM_BASE_URL).toBe('');
  });

  it('mounts a key file into the worker and the scanner, never the API', async () => {
    const source = join(makeTempDir('panoptes-gateway-key-'), 'key');
    const token = 'eyJ' + 'a'.repeat(1_200);
    writeFileSync(source, token + '\n', { mode: 0o600 });
    const { overlay, dir, text } = await install(
      gateway('https://gateway.example.com', '--ai-key-file', source, '--scanner')
    );
    const services = z
      .object({
        services: z.record(
          z.string(),
          z.object({
            environment: z.record(z.string(), z.string()).default({}),
            secrets: z.array(z.object({ source: z.string() })).default([]),
          })
        ),
      })
      .parse(
        parse(overlay, {
          customTags: [{ tag: '!override', collection: 'seq', resolve: (sequence) => sequence }],
        })
      ).services;
    for (const name of ['worker', 'scanner']) {
      expect(services[name]?.environment.PANOPTES_LITELLM_KEY_FILE, name).toBe(
        '/run/secrets/litellm_key'
      );
      expect(services[name]?.secrets.map((secret) => secret.source)).toContain('litellm_key');
    }
    expect(JSON.stringify(services.api)).not.toContain('litellm');
    expect(readFileSync(join(dir, 'secrets', 'litellm.key'), 'utf8').trim()).toBe(token);
    expect(text).not.toContain(token);
  });

  it('allows a private host it was told about and asks before plain HTTP', async () => {
    for (const url of [
      'https://litellm.ai.svc.cluster.local',
      'https://litellm.internal',
      'https://10.1.2.3:4000',
      'https://litellm',
    ]) {
      expect(isPrivateGatewayUrl(url), url).toBe(true);
    }
    for (const url of ['https://gateway.example.com', 'http://127.0.0.1:4000']) {
      expect(isPrivateGatewayUrl(url), url).toBe(false);
    }
    const lan = await install(gateway('https://litellm.internal/v1'));
    expect(lan.env.PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK).toBe('true');
    const vpn = await install(gateway('https://gateway.example.com', '--litellm-private-network'));
    expect(vpn.env.PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK).toBe('true');

    await expect(install(gateway('http://10.1.2.3:4000'))).rejects.toThrow(
      '--litellm-insecure-http'
    );
    const plain = await install(gateway('http://10.1.2.3:4000', '--litellm-insecure-http'));
    expect(plain.env.PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP).toBe('true');
  });

  it('refuses an address that is not a clean gateway URL', () => {
    for (const url of [
      'http://gateway.example.com',
      'ftp://gateway.example.com',
      'https://user:pass@gateway.example.com',
      'https://gateway.example.com/v1?key=1',
      'https://gateway.example.com/v1#x',
      'https://gateway.example.com/a/../b',
      'https://gateway.example.com/a//b',
      'https://gateway.example.com/' + 'a'.repeat(200) + '!',
      'gateway.example.com',
    ]) {
      expect(() => validateGatewayUrl(url), url).toThrow();
    }
  });

  it('discloses what leaves the host and asks for the caps', async () => {
    const key = 'sk-interactive-gateway-key';
    const { env, result, text } = await install(
      [],
      [
        ...['8080', '8081', '55432'],
        // Standard desk on localhost, then the gateway, no other provider, and no schedules.
        ...['1', '1'],
        ...['8', 'https://gateway.example.com/proxy/v1', 'y', key, '3', '30'],
        ...['0'],
        ...['4', 'n', 'n'],
      ]
    );
    expect(text).toContain('leaves\n  this host to your gateway');
    expect(text).toContain('Preferred daily spend cap');
    expect(text).not.toContain(key);
    expect(result).toMatchObject({
      aiProvider: 'litellm',
      hasAiKeyFile: true,
      dailyCapUsd: 3,
      monthlyCapUsd: 30,
      zdr: false,
    });
    expect(env).toMatchObject({
      PANOPTES_LITELLM_BASE_URL: 'https://gateway.example.com/proxy/v1',
      PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK: 'true',
    });
  });
});

describe('auto-update, daily backup units (Linux systemd + macOS launchd), and retention pruning', () => {
  it('renders hardened Linux systemd auto-update and daily backup unit pairs', () => {
    const au = renderLinuxAutoupdateUnits({
      installDir: '/home/operator/.local/share/panoptes',
      channel: 'latest',
      nodePath: '/usr/bin/node',
    });
    expect(au.service).toContain('UMask=0077');
    expect(au.service).toContain('NoNewPrivileges=yes');
    expect(au.service).toContain('Environment=PANOPTES_AUTOUPDATE_CHANNEL=latest');
    expect(au.service).toContain(
      'scripts/autoupdate.mjs --compose-dir /home/operator/.local/share/panoptes --channel ${PANOPTES_AUTOUPDATE_CHANNEL}'
    );
    expect(au.timer).toContain('OnUnitActiveSec=15min');
    expect(au.timer).toContain('Unit=panoptes-autoupdate.service');

    const bk = renderLinuxBackupUnits({
      installDir: '/home/operator/.local/share/panoptes',
      retainDays: 14,
      nodePath: '/usr/bin/node',
    });
    expect(bk.service).toContain(
      '--run-daily-backup --dir /home/operator/.local/share/panoptes --retain-days 14'
    );
    expect(bk.timer).toContain('OnCalendar=daily');
    expect(bk.timer).toContain('Unit=panoptes-backup.service');

    // Bare-metal Linux service places PANOPTES_BIND before EnvironmentFile=.env so .env can override it,
    // and macOS plists pass bindAddress + --env-file-if-exists for worker.env / scanner.env.
    const bmLinux = renderBareMetalServiceTemplates({
      installDir: '/srv/panoptes',
      platform: 'linux',
      includeScanner: true,
      bindAddress: '10.8.0.1',
    });
    const apiSvc = bmLinux['panoptes-api.service'] ?? '';
    expect(apiSvc.indexOf('Environment=PANOPTES_BIND=10.8.0.1')).toBeLessThan(
      apiSvc.indexOf('EnvironmentFile=/srv/panoptes/.env')
    );
    const bmMac = renderBareMetalServiceTemplates({
      installDir: '/Users/demo/panoptes',
      platform: 'darwin',
      includeScanner: true,
      bindAddress: '10.8.0.1',
    });
    expect(bmMac['io.eventools.panoptes.api.plist']).toContain('<string>10.8.0.1</string>');
    expect(bmMac['io.eventools.panoptes.worker.plist']).toContain(
      '--env-file-if-exists=/Users/demo/panoptes/worker.env'
    );
    expect(bmMac['io.eventools.panoptes.scanner.plist']).toContain(
      '--env-file-if-exists=/Users/demo/panoptes/scanner.env'
    );
  });

  it('renders valid macOS LaunchAgent plists with XML escaping', () => {
    const auPlist = renderMacLaunchAgentAutoupdate({
      installDir: '/Users/demo/.local/share/panoptes',
      channel: 'nightly',
      nodePath: '/opt/homebrew/bin/node',
    });
    expect(auPlist).toContain('<string>io.eventools.panoptes.autoupdate</string>');
    expect(auPlist).toContain('<key>StartInterval</key>\n  <integer>900</integer>');
    expect(auPlist).toContain('<key>Umask</key>\n  <integer>63</integer>');
    expect(auPlist).toContain('<string>nightly</string>');
    expect(auPlist).not.toContain('<string>--channel</string>');
    expect(auPlist).not.toMatch(/health/i);

    const bkPlist = renderMacLaunchAgentBackup({
      installDir: '/Users/demo/.local/share/panoptes',
      retainDays: 14,
      nodePath: '/opt/homebrew/bin/node',
    });
    expect(bkPlist).toContain('<string>io.eventools.panoptes.backup</string>');
    expect(bkPlist).toContain('<string>--run-daily-backup</string>');
    expect(bkPlist).toContain('<key>Hour</key>\n    <integer>3</integer>');
  });

  it('runs daily backup via argv exec and prunes archives older than retainDays', () => {
    const dir = makeTempDir('panoptes-daily-backup-');
    const dailyDir = join(dir, 'backups', 'daily');
    mkdirSync(dailyDir, { recursive: true, mode: 0o700 });
    const now = new Date('2026-12-20T03:15:00Z');
    const oldFile = join(dailyDir, 'panoptes-daily-2026-11-01T03-15-00Z.desk.gz');
    const recentFile = join(dailyDir, 'panoptes-daily-2026-12-15T03-15-00Z.desk.gz');
    writeFileSync(oldFile, 'old');
    writeFileSync(recentFile, 'recent');
    const oldDate = new Date('2026-11-01T03:15:00Z');
    const recentDate = new Date('2026-12-15T03:15:00Z');
    utimesSync(oldFile, oldDate, oldDate);
    utimesSync(recentFile, recentDate, recentDate);

    const mockExec: ExecSyncFn = (_file, args) => {
      const outFile = args[1];
      if (outFile) {
        writeFileSync(outFile, 'fresh-archive', { mode: 0o600 });
        utimesSync(outFile, now, now);
      }
      return okExec('Backup saved');
    };

    const outcome = runDailyBackup(
      { installDir: dir, retainDays: 14 },
      { exec: mockExec, now: () => now }
    );
    expect(outcome.archivePath).toContain('panoptes-daily-');
    expect(existsSync(outcome.archivePath)).toBe(true);
    expect(existsSync(recentFile)).toBe(true);
    expect(existsSync(oldFile)).toBe(false);
    expect(outcome.pruned).toEqual([oldFile]);
  });

  it('writes macOS LaunchAgent plists during dry-run on darwin and prints launchctl load commands', async () => {
    const dir = makeTempDir('panoptes-mac-');
    stageComposeFiles(dir);
    const out = captureOutput();
    const res = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--autoupdate',
        'latest',
        '--daily-backup',
      ]),
      {
        output: out.stream,
        env: { NO_COLOR: '1' },
        platform: 'darwin',
        homeDir: makeTempDir('panoptes-mac-home-'),
        exec: dockerComposeConfigExec(dir),
      }
    );
    expect(res.exitCode).toBe(0);
    expect(res.autoupdateUnits?.[0]).toContain('io.eventools.panoptes.autoupdate.plist');
    expect(res.backupUnits?.[0]).toContain('io.eventools.panoptes.backup.plist');
    expect(existsSync(res.autoupdateUnits?.[0] ?? '')).toBe(true);
    expect(existsSync(res.backupUnits?.[0] ?? '')).toBe(true);
    expect(out.text()).toContain('launchctl load -w');

    // Verify PANOPTES_HOST_PLATFORM=Darwin generates macOS plists even inside a Linux container.
    const hostPlatformDir = makeTempDir('panoptes-host-platform-');
    stageComposeFiles(hostPlatformDir);
    const macViaEnv = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--dir',
        hostPlatformDir,
        '--mode',
        'docker',
        '--autoupdate',
        'latest',
        '--daily-backup',
      ]),
      {
        output: captureOutput().stream,
        env: { NO_COLOR: '1', PANOPTES_HOST_PLATFORM: 'Darwin' },
        homeDir: makeTempDir('panoptes-mac-env-home-'),
        exec: dockerComposeConfigExec(hostPlatformDir),
      }
    );
    expect(macViaEnv.exitCode).toBe(0);
    expect(macViaEnv.autoupdateUnits?.[0]).toContain('io.eventools.panoptes.autoupdate.plist');
  });
});

describe('re-running setup on an existing installation', () => {
  /** An install directory whose desk answers on one port only. Every runtime command works. */
  function deskOn(port: string) {
    const dir = makeTempDir('panoptes-rerun-');
    stageComposeFiles(dir);
    const homeDir = makeTempDir('panoptes-home-');
    const commands: string[] = [];
    const probes: string[] = [];
    const setup = async (args: string[] = [], answers?: string[]) => {
      let clock = 0;
      commands.length = 0;
      probes.length = 0;
      const out = captureOutput();
      const result = await runWizard(
        parseWizardArgs(
          [...(answers ? [] : ['--non-interactive', '--yes']), '--dir', dir, ...args],
          {}
        ),
        {
          ...(answers ? { input: scriptedInput(answers) } : {}),
          output: out.stream,
          env: { NO_COLOR: '1' },
          platform: 'linux',
          homeDir,
          nodePath: '/usr/bin/node',
          exec: (file, execArgs) => {
            commands.push([file, ...execArgs].join(' '));
            return okExec('27.0.0');
          },
          fetch: (input) => {
            const url = input instanceof Request ? input.url : String(input);
            probes.push(url);
            return new URL(url).port === port
              ? Promise.resolve(Response.json({ ok: true, migrations: ['0001_access.sql'] }))
              : Promise.reject(new Error('connect ECONNREFUSED'));
          },
          sleep: (ms) => {
            clock += ms;
            return Promise.resolve();
          },
          nowMs: () => clock,
        }
      );
      return { result, text: out.text() };
    };
    const unit = () =>
      readFileSync(
        join(homeDir, '.config', 'systemd', 'user', 'panoptes-autoupdate.service'),
        'utf8'
      );
    /** Every file under the install directory with its content, to prove nothing was written. */
    const files = () =>
      Object.fromEntries(
        readdirSync(dir, { recursive: true, encoding: 'utf8' })
          .filter((name) => statSync(join(dir, name)).isFile())
          .map((name) => [name, readFileSync(join(dir, name), 'utf8')])
      );
    const up = () => commands.find((command) => command.includes(' up -d')) ?? '';
    return { dir, setup, unit, files, up, probes, commands };
  }

  const cloudflare = [
    '--mode',
    'docker',
    '--port',
    '9090',
    '--client-port',
    '9091',
    '--access-mode',
    'cloudflare-access',
    '--public-url',
    'https://desk.example.com',
    '--cf-team',
    'northwind',
    '--cf-aud',
    'a'.repeat(64),
    '--cf-emails',
    'owner@example.com',
  ];

  it('keeps a custom port in the update timer, the MCP config and the health check', async () => {
    const desk = deskOn('9090');
    const first = [
      '--mode',
      'docker',
      '--port',
      '9090',
      '--client-port',
      '9091',
      '--project-name',
      'northwind',
      '--db-name',
      'ledger',
      '--autoupdate',
      'latest',
      '--mcp-config',
    ];
    expect((await desk.setup(first)).result.exitCode).toBe(0);
    // The updater reads the port from .env on every run. A unit that names one would go stale.
    expect(desk.unit()).not.toMatch(/health|9090/i);

    const { result, text } = await desk.setup([
      '--mode',
      'docker',
      '--autoupdate',
      'latest',
      '--mcp-config',
    ]);
    expect(result.doctor?.health, result.doctor?.healthDetail).toBe('pass');
    expect(result.exitCode).toBe(0);
    expect(new Set(desk.probes)).toEqual(new Set(['http://127.0.0.1:9090/healthz']));
    expect(desk.unit()).not.toMatch(/health|9090|8080/i);
    expect(readFileSync(join(desk.dir, 'mcp-quickstart.json'), 'utf8')).toContain(
      'http://127.0.0.1:9090/mcp'
    );
    expect(result).toMatchObject({
      port: 9090,
      clientPort: 9091,
      dbName: 'ledger',
      publicUrl: 'http://127.0.0.1:9090',
    });
    expect(text).toContain('http://127.0.0.1:9090');

    // Repeating the first command is not a conflict.
    expect((await desk.setup(first)).result.exitCode).toBe(0);
  });

  it('stops before writing anything when a flag contradicts the saved .env', async () => {
    const desk = deskOn('9090');
    await desk.setup(['--mode', 'docker', '--port', '9090', '--autoupdate', 'latest']);
    const before = { files: desk.files(), unit: desk.unit() };
    const conflicts: Array<[string[], string]> = [
      [['--port', '9191'], 'PANOPTES_PORT'],
      [['--client-port', '9192'], 'PANOPTES_CLIENT_PORT'],
      [['--db-port', '9193'], 'PANOPTES_DB_PORT'],
      [['--db-name', 'ledger'], 'PANOPTES_DB_NAME'],
      [['--project-name', 'northwind'], 'COMPOSE_PROJECT_NAME'],
      [['--public-url', 'https://desk.example.com'], 'PANOPTES_PUBLIC_URL'],
      [
        [
          '--access-mode',
          'cloudflare-access',
          '--cf-team',
          'northwind',
          '--cf-aud',
          'a'.repeat(64),
          '--cf-emails',
          'owner@example.com',
        ],
        'PANOPTES_ACCESS_AUDIENCE',
      ],
    ];
    for (const [flags, key] of conflicts) {
      const run = desk.setup(['--mode', 'docker', '--autoupdate', 'latest', ...flags]);
      await expect(run, key).rejects.toThrow(key);
      await expect(run, key).rejects.toThrow(join(desk.dir, '.env'));
      expect({ files: desk.files(), unit: desk.unit() }, key).toEqual(before);
      expect(desk.up(), key).toBe('');
    }
  });

  it('offers the saved settings in an interactive re-run and does not ask for access again', async () => {
    const desk = deskOn('9090');
    await desk.setup(cloudflare);
    // Accept all 12 defaults, then decline the first administrator.
    const accepted = await desk.setup([], [...Array<string>(12).fill(''), 'n']);
    expect(accepted.result).toMatchObject({
      exitCode: 0,
      port: 9090,
      clientPort: 9091,
      publicUrl: 'https://desk.example.com',
      accessMode: 'cloudflare-access',
    });
    expect(accepted.text).not.toContain('Access mode [1-7]');
    expect(new Set(desk.probes)).toEqual(new Set(['http://127.0.0.1:9090/healthz']));
    expect(desk.up()).toContain('-f compose.access.yaml');

    const before = desk.files();
    // Profile, runtime, directory, then a browser port that is not the saved one.
    await expect(
      desk.setup([], ['', '', '', '9191', ...Array<string>(40).fill('')])
    ).rejects.toThrow('PANOPTES_PORT');
    expect(desk.files()).toEqual(before);
  });

  it('keeps Cloudflare Access, added overlays and profiles when no flags are repeated', async () => {
    const desk = deskOn('9090');
    await desk.setup(cloudflare);
    const envPath = join(desk.dir, '.env');
    writeFileSync(
      envPath,
      readFileSync(envPath, 'utf8').replace(
        /^COMPOSE_FILE=.*$/m,
        'COMPOSE_FILE=docker-compose.yml:compose.access.yaml:compose.local.yaml:compose.models.yaml\nCOMPOSE_PROFILES=scanner,extra'
      )
    );
    const { result, text } = await desk.setup(['--mode', 'docker', '--mcp-config']);
    expect(desk.up()).toBe(
      'docker compose -f docker-compose.yml -f compose.access.yaml -f compose.local.yaml -f compose.models.yaml --profile scanner --profile extra up -d --wait'
    );
    expect(result).toMatchObject({
      exitCode: 0,
      accessMode: 'cloudflare-access',
      publicUrl: 'https://desk.example.com',
      mcpUrl: 'http://127.0.0.1:9091/mcp',
      scannerEnabled: true,
    });
    expect(text).toContain('cloudflare-access (kept from .env)');
  });

  it.each(['missing.yml:compose.local.yaml', 'docker-compose.yml:missing.yml'])(
    'hands a saved list with a missing file to Compose, which refuses it (%s)',
    async (list) => {
      const desk = deskOn('9090');
      await desk.setup(cloudflare);
      const envPath = join(desk.dir, '.env');
      writeFileSync(
        envPath,
        readFileSync(envPath, 'utf8').replace(/^COMPOSE_FILE=.*$/m, `COMPOSE_FILE=${list}`)
      );
      await desk.setup(['--mode', 'docker']);
      expect(desk.up()).toContain('-f missing.yml');
    }
  );

  it('recognizes every saved access mode without asking for its settings again', async () => {
    const secret = join(makeTempDir(), 'oidc-secret');
    writeFileSync(secret, 'synthetic-oidc-client-secret\n', { mode: 0o600 });
    const https = ['--public-url', 'https://desk.example.com'];
    const modes: Array<[string, string[], string]> = [
      ['localhost', [], '8080'],
      [
        'tailscale',
        ['--public-url', 'https://desk.tail1234.ts.net', '--trusted-proxy-domains', 'example.com'],
        '8081',
      ],
      [
        'tailscale',
        ['--public-url', 'https://desk.tail1234.ts.net', '--tailscale-auth', 'builtin'],
        '8080',
      ],
      ['reverse-proxy', https, '8080'],
      [
        'reverse-proxy',
        [...https, '--proxy-auth', 'authelia', '--trusted-proxy-domains', 'example.com'],
        '8081',
      ],
      [
        'oidc',
        [
          ...https,
          '--oidc-issuer',
          'https://idp.example.com',
          '--oidc-client-id',
          'panoptes',
          '--oidc-secret-file',
          secret,
          '--oidc-allowed-domains',
          'example.com',
        ],
        '8080',
      ],
      [
        'gateway-jwt',
        [
          ...https,
          '--gateway-jwt-provider',
          'pomerium',
          '--gateway-jwt-issuer',
          'https://auth.example.com',
          '--gateway-jwt-audience',
          'desk.example.com',
          '--gateway-jwt-domains',
          'example.com',
        ],
        '8081',
      ],
      ['vpn-lan', ['--bind', '10.8.0.1'], '8080'],
    ];
    for (const [mode, flags, mcpPort] of modes) {
      const name = [mode, ...flags].join(' ');
      const desk = deskOn('8080');
      const command = ['--mode', 'docker', '--access-mode', mode, ...flags];
      const first = await desk.setup(command);
      const again = await desk.setup(['--mode', 'docker']);
      expect(again.result.accessMode, name).toBe(mode);
      expect(again.result.publicUrl, name).toBe(first.result.publicUrl);
      expect(again.result.mcpUrl, name).toBe(`http://127.0.0.1:${mcpPort}/mcp`);
      expect(again.result.mcpUrl, name).toBe(first.result.mcpUrl);
      expect(again.result.oidcCallbackUrl, name).toBe(first.result.oidcCallbackUrl);
      expect((await desk.setup(command)).result.exitCode, name).toBe(0);
    }
  });

  it('compares an explicit access mode with .env, and needs the overlay to keep one', async () => {
    const gateway = [
      '--mode',
      'docker',
      '--access-mode',
      'gateway-jwt',
      '--public-url',
      'https://desk.example.com',
      '--gateway-jwt-provider',
      'pomerium',
      '--gateway-jwt-issuer',
      'https://auth.example.com',
      '--gateway-jwt-audience',
      'desk.example.com',
      '--gateway-jwt-domains',
      'example.com',
    ];
    const desk = deskOn('8080');
    await desk.setup(gateway);
    // An operator may add SSO by hand later. The first command must still work.
    const envPath = join(desk.dir, '.env');
    writeFileSync(
      envPath,
      `${readFileSync(envPath, 'utf8')}PANOPTES_OIDC_ISSUER=https://idp.example.com\n`
    );
    expect((await desk.setup(gateway)).result.exitCode).toBe(0);
    await expect(
      desk.setup(['--mode', 'docker', '--access-mode', 'localhost'])
    ).rejects.toMatchObject({ code: 'saved_setting_conflict' });

    rmSync(join(desk.dir, 'compose.local.yaml'));
    const before = desk.files();
    await expect(desk.setup(['--mode', 'docker'])).rejects.toMatchObject({
      code: 'saved_overlay_missing',
    });
    expect(desk.files()).toEqual(before);
    expect((await desk.setup(gateway)).result.files?.['compose.local.yaml']).toBe('created');

    const proxied = deskOn('8080');
    const proxy = (auth: string) => [
      '--mode',
      'docker',
      '--access-mode',
      'reverse-proxy',
      '--public-url',
      'https://desk.example.com',
      '--proxy-auth',
      auth,
      '--trusted-proxy-domains',
      'example.com',
    ];
    await proxied.setup(proxy('authelia'));
    await expect(proxied.setup(proxy('authentik'))).rejects.toThrow(
      'PANOPTES_TRUSTED_PROXY_PRESET'
    );
  });

  it('uses the defaults for saved values it cannot use', async () => {
    const desk = deskOn('8080');
    writeFileSync(
      join(desk.dir, '.env'),
      'PANOPTES_PORT=80800\nPANOPTES_DB_NAME=postgres\nPANOPTES_PUBLIC_URL=desk\n',
      { mode: 0o600 }
    );
    const { result } = await desk.setup(['--mode', 'docker']);
    expect(result).toMatchObject({
      exitCode: 0,
      port: 8080,
      dbName: 'panoptes',
      publicUrl: 'http://127.0.0.1:8080',
    });
  });
});

describe('install.sh syntax, shellcheck, end-to-end dry-run, and hygiene', () => {
  it('passes sh -n and strict shellcheck with zero warnings', () => {
    const syntax = spawnSync('sh', ['-n', join(REPO_ROOT, 'install.sh')], { encoding: 'utf8' });
    expect(syntax.status, syntax.stderr).toBe(0);
    if (POSIX) {
      expect((statSync(join(REPO_ROOT, 'install.sh')).mode & 0o111) !== 0).toBe(true);
    }
    if (HAS_SHELLCHECK) {
      const sc = spawnSync(
        'shellcheck',
        ['-s', 'sh', '-S', 'style', join(REPO_ROOT, 'install.sh')],
        {
          encoding: 'utf8',
        }
      );
      expect(sc.status, sc.stdout + sc.stderr).toBe(0);
    }
  });

  it('stages minimal runtime bundle and completes --non-interactive --dry-run from local checkout', () => {
    const dir = makeTempDir('panoptes-sh-e2e-');
    const result = spawnSync(
      'sh',
      [
        join(REPO_ROOT, 'install.sh'),
        '--non-interactive',
        '--yes',
        '--dry-run',
        '--mode',
        'bare-metal',
        '--dir',
        dir,
        '--mcp-config',
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, NO_COLOR: '1' },
        encoding: 'utf8',
        timeout: 30_000,
      }
    );
    expect(result.status, result.stderr).toBe(0);
    expect(existsSync(join(dir, 'docker-compose.yml'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'install-wizard.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'doctor.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'autoupdate.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'backup.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'restore.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'db-upgrade.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'demo-seed.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'panoptes-cli.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'scripts', 'panoptes-dogfood.mjs'))).toBe(true);
    expect(existsSync(join(dir, 'packages', 'db', 'migrations', '0001_access.sql'))).toBe(true);
    expect(existsSync(join(dir, 'infra', 'systemd', 'panoptes-autoupdate.timer'))).toBe(true);
    expect(existsSync(join(dir, 'mcp-quickstart.json'))).toBe(true);
    const stagedVault = readFileWithMode(join(dir, 'secrets', 'model-key-encryption.private'));
    const stagedEnv = readFileWithMode(join(dir, '.env'));
    expect(stagedVault.content.trim()).toMatch(/^[0-9a-f]{64}$/);
    expect(stagedEnv.content).toContain('PANOPTES_PORT=');
    if (POSIX) {
      expect(stagedVault.mode).toBe(0o400);
      expect(stagedEnv.mode).toBe(0o600);
    }
  });

  it.runIf(POSIX)(
    'runs POSIX sh fallback cleanly when host has no Node.js 24 binary in PATH',
    () => {
      const dir = makeTempDir('panoptes-posix-fallback-');
      const fakeBin = makeTempDir('panoptes-fakebin-');
      // Stub docker that accepts `compose ... config -q`, `compose version`, and `info` with no node binary in PATH.
      const fakeDocker = join(fakeBin, 'docker');
      writeFileSync(
        fakeDocker,
        [
          '#!/bin/sh',
          'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "Docker Compose v2.30.0"; exit 0; fi',
          'if [ "$1" = "info" ]; then echo "27.0.0"; exit 0; fi',
          'if [ "$1" = "compose" ]; then exit 0; fi',
          'exit 0',
          '',
        ].join('\n'),
        { mode: 0o755 }
      );
      // Force Node < 24 so check_host_node24 deterministically triggers the POSIX fallback even if /usr/bin/node exists.
      writeFileSync(join(fakeBin, 'node'), '#!/bin/sh\necho 20\n', { mode: 0o755 });
      const minimalPath = `${fakeBin}:/usr/bin:/bin`;
      const result = spawnSync(
        '/bin/sh',
        [
          join(REPO_ROOT, 'install.sh'),
          '--non-interactive',
          '--yes',
          '--dry-run',
          '--mode',
          'docker',
          '--enable-scanner',
          '--dir',
          dir,
        ],
        {
          cwd: REPO_ROOT,
          env: { HOME: process.env.HOME ?? tmpdir(), PATH: minimalPath, NO_COLOR: '1' },
          encoding: 'utf8',
          timeout: 30_000,
        }
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain('POSIX setup fallback');
      const vaultPath = join(dir, 'secrets', 'model-key-encryption.private');
      const envPath = join(dir, '.env');
      const overlayPath = join(dir, 'compose.local.yaml');
      const scannerEnvPath = join(dir, 'scanner.env');
      const vaultFile = readFileWithMode(vaultPath);
      const envFile = readFileWithMode(envPath);
      const overlayFile = readFileWithMode(overlayPath);
      const scannerEnvFile = readFileWithMode(scannerEnvPath);
      expect(vaultFile.mode).toBe(0o400);
      expect(envFile.mode).toBe(0o600);
      expect(overlayFile.mode).toBe(0o600);
      expect(scannerEnvFile.mode).toBe(0o600);
      const vaultKey = vaultFile.content.trim();
      expect(vaultKey).toMatch(/^[0-9a-f]{64}$/);
      expect(envFile.content).not.toContain(vaultKey);
      expect(parseEnv(scannerEnvFile.content).PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED).toBe(
        'false'
      );
      if (HAS_DOCKER) {
        const validate = spawnSync(
          'docker',
          [
            'compose',
            '-f',
            'docker-compose.yml',
            '-f',
            'compose.local.yaml',
            '--profile',
            'scanner',
            'config',
            '-q',
          ],
          { cwd: dir, encoding: 'utf8', timeout: 20_000 }
        );
        expect(validate.status, validate.stderr).toBe(0);
      }
    }
  );

  // Each run starts many short processes, which is slow on a busy machine.
  describe.runIf(POSIX)('on a host without Node.js 24', { timeout: 120_000 }, () => {
    interface StubHost {
      /** Exit codes of the stubbed runtime. Zero, the default, means the step works. */
      imagePull?: number;
      wizard?: number;
      up?: number;
      postgres17Data?: boolean;
      /** Exit code of the HTTP client that asks for /healthz, or null for a host without one. */
      health?: number | null;
      httpClient?: 'curl' | 'wget';
      /** More lines for the .env that the stubbed wizard writes. */
      savedEnv?: string;
    }

    const shells = ['/bin/sh', '/bin/dash'].filter((shell) => existsSync(shell));

    /** Every system tool except the HTTP clients, so a test decides which client exists. */
    function systemToolsWithoutHttpClient(): string {
      const bin = makeTempDir('panoptes-tools-');
      // On most Linux hosts both folders are the same one, and it can hold links to missing files.
      const seen = new Set(['curl', 'wget', 'node']);
      for (const source of ['/usr/bin', '/bin']) {
        for (const name of readdirSync(source)) {
          if (seen.has(name)) continue;
          seen.add(name);
          symlinkSync(join(source, name), join(bin, name));
        }
      }
      return bin;
    }

    /** Runs the real install.sh against a stub container runtime that records every call. */
    function installWithoutNode(host: StubHost = {}, args: string[] = [], shell = '/bin/sh') {
      const dir = makeTempDir('panoptes-no-node-');
      const bin = makeTempDir('panoptes-fakebin-');
      const log = join(bin, 'calls.log');
      const stub = (name: string, lines: string[]) =>
        writeFileSync(join(bin, name), ['#!/bin/sh', ...lines, ''].join('\n'), { mode: 0o755 });
      stub('docker', [
        `printf '%s\\n' "docker $*" >> '${log}'`,
        'case "$*" in',
        '  info*|"compose version"*) echo 27.0.0; exit 0 ;;',
        `  pull*) exit ${host.imagePull ?? 0} ;;`,
        // The wizard inside the container writes the saved settings, or fails before it can.
        `  run*) [ ${host.wizard ?? 0} -eq 0 ] || exit ${host.wizard ?? 0}`,
        `    printf 'PANOPTES_PORT=9090\\n${host.savedEnv ?? ''}' > '${dir}/.env'; : > '${dir}/compose.local.yaml'; exit 0 ;;`,
        // Exit 0 from this check means the volume holds PostgreSQL 17 data.
        `  *" run --rm --no-deps -T "*) exit ${host.postgres17Data ? 0 : 1} ;;`,
        `  *" up -d --wait") exit ${host.up ?? 0} ;;`,
        'esac',
        'exit 0',
      ]);
      stub('node', ['echo 20']);
      stub('sleep', ['exit 0']);
      const health = host.health === undefined ? 0 : host.health;
      if (health !== null) {
        const client = host.httpClient ?? 'curl';
        stub(client, [`printf '%s\\n' "${client} $*" >> '${log}'`, `exit ${health}`]);
      }
      const result = spawnSync(
        shell,
        [
          join(REPO_ROOT, 'install.sh'),
          '--non-interactive',
          '--yes',
          '--mode',
          'docker',
          '--dir',
          dir,
          ...args,
        ],
        {
          cwd: REPO_ROOT,
          env: {
            HOME: makeTempDir('panoptes-home-'),
            PATH: `${bin}:${systemToolsWithoutHttpClient()}`,
            NO_COLOR: '1',
          },
          encoding: 'utf8',
          timeout: 60_000,
        }
      );
      const calls = existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : [];
      return { status: result.status, text: result.stdout + result.stderr, calls };
    }
    const started = (calls: string[]) => calls.some((call) => call.endsWith(' up -d --wait'));

    it.each(shells)('exits non-zero when the services do not start (%s)', (shell) => {
      const run = installWithoutNode({ up: 1 }, [], shell);
      expect(started(run.calls), run.text).toBe(true);
      expect(run.status, run.text).toBe(1);
      expect(run.text).not.toContain('Services started');
      expect(run.text).not.toContain('is healthy at');
    });

    it.each(shells)('exits non-zero and starts nothing when the wizard fails (%s)', (shell) => {
      const run = installWithoutNode({ wizard: 1 }, [], shell);
      expect(run.status, run.text).toBe(1);
      expect(run.calls.some((call) => call.startsWith('docker run '))).toBe(true);
      expect(run.calls.filter((call) => call.startsWith('docker compose -f'))).toEqual([]);
      expect(run.text).not.toContain('Services started');
      expect(run.text).not.toContain('POSIX setup fallback');
    });

    it('stops once for PostgreSQL 17 data, without running setup a second time', () => {
      const run = installWithoutNode({ postgres17Data: true });
      expect(run.status, run.text).toBe(1);
      expect(started(run.calls)).toBe(false);
      expect(run.text.split('still holds PostgreSQL 17 data')).toHaveLength(2);
      expect(run.text).not.toContain('POSIX setup fallback');
    });

    it.each(['curl', 'wget'] as const)(
      'fails after a bounded wait when /healthz never answers (%s)',
      (httpClient) => {
        const run = installWithoutNode({ health: 7, httpClient });
        const probes = run.calls.filter((call) => call.startsWith(`${httpClient} `));
        expect(run.status, run.text).toBe(1);
        expect(run.text).toContain('did not become healthy');
        expect(probes.length).toBeGreaterThan(1);
        expect(probes.length).toBeLessThan(100);
        expect(probes.every((call) => call.endsWith('http://127.0.0.1:9090/healthz'))).toBe(true);
      }
    );

    it('confirms health on the saved port, and says so when it cannot check', () => {
      for (const httpClient of ['curl', 'wget'] as const) {
        const healthy = installWithoutNode({ httpClient });
        expect(healthy.status, healthy.text).toBe(0);
        expect(healthy.text).toContain('is healthy at http://127.0.0.1:9090/healthz');
      }
      // Compose accepts these forms in a hand-edited .env. The last line wins.
      const edited = installWithoutNode({
        savedEnv: 'export PANOPTES_PORT=9191 # browser port\\n',
      });
      expect(edited.text).toContain('is healthy at http://127.0.0.1:9191/healthz');
      const unusable = installWithoutNode({ savedEnv: 'PANOPTES_PORT=desk\\n' });
      expect(unusable.text).toContain('is healthy at http://127.0.0.1:8080/healthz');
      const unknown = installWithoutNode({ health: null });
      expect(unknown.status, unknown.text).toBe(0);
      expect(unknown.text).toContain('Health was not checked');
      expect(unknown.text).not.toContain('is healthy at');
    });

    it('starts with every Compose file and profile saved in .env', () => {
      const run = installWithoutNode({
        savedEnv:
          'COMPOSE_FILE=docker-compose.yml:compose.access.yaml:compose.local.yaml:compose.models.yaml\\nCOMPOSE_PROFILES=scanner,extra\\n',
      });
      expect(run.status, run.text).toBe(0);
      expect(run.calls).toContain(
        'docker compose -f docker-compose.yml -f compose.access.yaml -f compose.local.yaml -f compose.models.yaml --profile scanner --profile extra up -d --wait'
      );
    });

    it('keeps quotes and # inside a quoted value, and drops the comment behind it', () => {
      const lists: Array<[string, string]> = [
        ['"docker-compose.yml:owner\\047s.yaml"', "-f docker-compose.yml -f owner's.yaml"],
        ['"docker-compose.yml:local #1.yaml" # mine', '-f docker-compose.yml -f local #1.yaml'],
        ['\\047docker-compose.yml:a"b.yaml\\047', '-f docker-compose.yml -f a"b.yaml'],
        ['docker-compose.yml:c.yaml # mine', '-f docker-compose.yml -f c.yaml'],
      ];
      for (const [saved, files] of lists) {
        const run = installWithoutNode({ savedEnv: `COMPOSE_FILE=${saved}\\n` });
        expect(run.calls, run.text).toContain(
          `docker compose ${files} -f compose.local.yaml up -d --wait`
        );
      }
    });

    it('uses the POSIX setup only when the wizard image cannot be pulled', () => {
      const run = installWithoutNode({ imagePull: 1 }, ['--port', '9191']);
      expect(run.status, run.text).toBe(0);
      expect(run.text).toContain('POSIX setup fallback');
      expect(run.calls.some((call) => call.startsWith('docker run '))).toBe(false);
      expect(run.text).toContain('is healthy at http://127.0.0.1:9191/healthz');
    });

    it('says that --bootstrap-admin did not run and prints the command to run', () => {
      const run = installWithoutNode({}, [
        '--bootstrap-admin',
        '--admin-email',
        'owner@example.com',
        '--admin-name',
        'Desk Owner',
        '--admin-password-file',
        '/run/user/admin-password',
      ]);
      expect(run.status, run.text).toBe(0);
      expect(run.text).toContain('--bootstrap-admin needs Node.js 24');
      expect(run.text).toContain(
        `docker compose exec -T api node /opt/desk/api/bin/admin-create.js --email 'owner@example.com' --name 'Desk Owner' --password-stdin < '/run/user/admin-password'`
      );
      const wizard = run.calls.find((call) => call.startsWith('docker run ')) ?? '';
      expect(wizard).toContain('--admin-email owner@example.com --admin-name Desk Owner');
      expect(wizard).not.toContain('admin-password');
    });
  });

  it('finishes setup in a container that has no container runtime', () => {
    const dir = makeTempDir('panoptes-in-container-');
    stageComposeFiles(dir);
    const runWizardInContainer = (args: string[]) =>
      spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts', 'install-wizard.mjs'),
          '--dir',
          dir,
          '--host-dir',
          '/srv/panoptes',
          '--mode',
          'docker',
          '--no-launch',
          '--non-interactive',
          '--yes',
          '--autoupdate',
          'latest',
          '--daily-backup',
          '--mcp-config',
          ...args,
        ],
        {
          env: { PATH: '', HOME: dir, NO_COLOR: '1', PANOPTES_HOST_PLATFORM: 'Linux' },
          encoding: 'utf8',
          timeout: 30_000,
        }
      );

    const json = runWizardInContainer(['--json']);
    expect(json.status, json.stderr).toBe(0);
    const { doctor } = JSON.parse(json.stdout) as WizardResult;
    // The host has no Node.js 24, so a timer there cannot be reported as working.
    expect(doctor).toMatchObject({
      composeConfig: 'not_run',
      health: 'not_run',
      autoupdate: 'warn',
      dailyBackup: 'warn',
    });

    const card = runWizardInContainer([]);
    expect(card.status, card.stderr).toBe(0);
    expect(card.stdout).toContain('Panoptes Post-Install Doctor Summary');
    expect(card.stdout).toContain(
      'cp /srv/panoptes/systemd/panoptes-autoupdate.service /srv/panoptes/systemd/panoptes-autoupdate.timer'
    );
    expect(card.stdout).toContain('/srv/panoptes/mcp-quickstart.json');
    expect(card.stdout).toContain('Node.js 24');
    expect(card.stdout).not.toContain('dry-run skipped');
    const summary = card.stdout.slice(card.stdout.indexOf('Post-Install Doctor Summary'));
    expect(summary).not.toContain(dir);
  });

  it('still fails when Compose rejects the files, or is missing while the wizard must launch', async () => {
    const run = (noLaunch: boolean, configResult: ExecSyncResult) => {
      const dir = makeTempDir();
      stageComposeFiles(dir);
      return runWizard(
        {
          ...parseWizardArgs(
            ['--non-interactive', '--yes', '--mode', 'docker', '--dir', dir, '--no-mcp-config'],
            {}
          ),
          noLaunch,
        },
        {
          exec: (_file, args) => (args.includes('config') ? configResult : okExec('27.0.0')),
          output: captureOutput().stream,
          platform: 'linux',
          homeDir: makeTempDir('panoptes-home-'),
        }
      );
    };
    const missing: ExecSyncResult = {
      ...failExec('', 127),
      error: Object.assign(new Error('spawnSync docker ENOENT'), { code: 'ENOENT' }),
    };
    await expect(run(true, failExec('services.api is invalid'))).rejects.toThrow(
      'Compose configuration validation failed: services.api is invalid'
    );
    await expect(run(false, missing)).rejects.toThrow('Compose configuration validation failed');
    expect((await run(true, missing)).doctor?.composeConfig).toBe('not_run');
  });

  it('invokes scripts/doctor.mjs via install.sh --doctor and generates Helm values via install.sh --mode kubernetes', () => {
    const dir = makeTempDir('panoptes-sh-doctor-');
    const doc = spawnSync(
      'sh',
      [join(REPO_ROOT, 'install.sh'), '--doctor', '--dir', dir, '--no-health', '--json'],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, NO_COLOR: '1' },
        encoding: 'utf8',
        timeout: 20_000,
      }
    );
    expect(doc.status).toBe(1); // Missing .env -> fail
    const parsedDoc = JSON.parse(doc.stdout) as { ok: boolean; checks: Array<{ id: string }> };
    expect(parsedDoc.ok).toBe(false);
    expect(parsedDoc.checks.some((c) => c.id === 'runtime')).toBe(true);
    expect(parsedDoc.checks.some((c) => c.id === 'env.permissions')).toBe(true);

    const k8sDir = makeTempDir('panoptes-sh-k8s-');
    const k8s = spawnSync(
      'sh',
      [
        join(REPO_ROOT, 'install.sh'),
        '--non-interactive',
        '--yes',
        '--mode',
        'kubernetes',
        '--dir',
        k8sDir,
        '--k8s-db-mode',
        'cnpg',
        '--k8s-cnpg-cluster',
        'panoptes-pg',
        '--k8s-external-tls',
        '--k8s-egress-cidrs',
        '203.0.113.20/32',
        '--public-url',
        'https://panoptes.northwind.example',
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, NO_COLOR: '1' },
        encoding: 'utf8',
        timeout: 20_000,
      }
    );
    expect(k8s.status, k8s.stderr).toBe(0);
    expect(existsSync(join(k8sDir, 'panoptes-values.yaml'))).toBe(true);
    expect(existsSync(join(k8sDir, 'k8s-create-secrets.sh'))).toBe(true);
  });

  it('keeps install.sh and wizard files strictly ASCII-only with zero forbidden leak tokens', () => {
    const forbidden = ['eventools' + '.io', 'ev' + 'sec', 'cj-' + 'vps'];
    for (const rel of [
      'install.sh',
      'scripts/install-wizard.mjs',
      'scripts/install-wizard.d.mts',
    ]) {
      const content = readFileSync(join(REPO_ROOT, rel), 'utf8');
      const hasNonAscii = Array.from(content).some((ch) => (ch.codePointAt(0) ?? 0) > 0x7f);
      expect(hasNonAscii, `${rel} contains non-ASCII`).toBe(false);
      for (const token of forbidden) {
        expect(content.toLowerCase().includes(token), `${rel} contains ${token}`).toBe(false);
      }
    }
  });
});

describe('OIDC provider presets, safe --password-stdin admin bootstrap, and --mode kubernetes Helm generator', () => {
  it('generates exact PANOPTES_OIDC_* templates and callback URLs for all 7 presets with Authentik email_verified note', () => {
    expect(SUPPORTED_OIDC_PRESETS).toEqual([
      'authentik',
      'authelia',
      'keycloak',
      'okta',
      'google',
      'entra',
      'generic',
    ]);

    for (const preset of SUPPORTED_OIDC_PRESETS) {
      const tpl = renderOidcPresetTemplate({
        preset,
        publicUrl: 'https://desk.northwind.example',
        clientId: 'panoptes-client',
        allowedDomains: 'northwind.example',
      });
      expect(tpl.callbackUrl).toBe('https://desk.northwind.example/auth/oidc/callback');
      expect(tpl.envTemplate).toContain('PANOPTES_OIDC_ISSUER=');
      expect(tpl.envTemplate).toContain('PANOPTES_OIDC_CLIENT_ID=panoptes-client');
      expect(tpl.envTemplate).toContain('PANOPTES_OIDC_ALLOWED_DOMAINS=northwind.example');
      expect(tpl.envTemplate).not.toContain('PANOPTES_OIDC_CLIENT_SECRET=');
      if (preset === 'authentik') {
        expect(tpl.requiresEmailVerifiedHint).toBe(true);
        expect(tpl.notes.join(' ')).toContain('email_verified');
        expect(tpl.notes.join(' ')).toContain('Scope Mapping');
        expect(tpl.envTemplate).toContain('email_verified');
      }
    }
  });

  it('supports interactive Authentik OIDC preset without echoing secret and prints email_verified reminder', async () => {
    const dir = makeTempDir('panoptes-oidc-authentik-');
    stageComposeFiles(dir);
    const syntheticSecret = 'authentik-synthetic-client-secret-777';
    const answers = [
      // Step 1: prod, docker, dir, ports
      '1',
      '1',
      dir,
      '8080',
      '8081',
      '55432',
      // Step 2: standard scanner, access=5 (OIDC)
      '1',
      '5',
      'https://desk.northwind.example',
      '1', // Authentik preset
      'https://auth.northwind.example/application/o/panoptes/',
      'panoptes-web',
      syntheticSecret,
      'northwind.example',
      '', // allowed emails
      'secops-admins', // admin groups
      '', // default label (Authentik)
      '', // allowed hosts
      // Step 3-5
      '1',
      '0',
      '4',
      'n',
      'n',
    ];
    const out = captureOutput();
    const res = await runWizard(parseWizardArgs(['--dry-run', '--dir', dir]), {
      input: scriptedInput(answers),
      output: out.stream,
      env: { NO_COLOR: '1' },
      platform: 'linux',
      homeDir: makeTempDir('panoptes-home-'),
      exec: dockerComposeConfigExec(dir),
    });
    expect(res.exitCode).toBe(0);
    expect(res.oidcPreset).toBe('authentik');
    expect(res.oidcCallbackUrl).toBe('https://desk.northwind.example/auth/oidc/callback');
    expect(out.text()).toContain('https://desk.northwind.example/auth/oidc/callback');
    expect(out.text()).toContain('email_verified');
    expect(out.text()).toContain('Scope Mapping');
    expect(out.text()).not.toContain(syntheticSecret);

    const envMap = parseEnv(readFileSync(join(dir, '.env'), 'utf8'));
    expect(envMap.PANOPTES_OIDC_LABEL).toBe('Authentik');
    expect(envMap.PANOPTES_OIDC_ADMIN_GROUPS).toBe('secops-admins');
    expect(readFileSync(join(dir, '.env'), 'utf8')).not.toContain(syntheticSecret);
  });

  it('refuses raw passwords on argv and pipes local admin bootstrap password strictly via --password-stdin', async () => {
    expect(() => parseWizardArgs(['--admin-password', 'plaintext-on-argv-123'])).toThrow(
      /refused for security/
    );

    const captured: Array<{ file: string; args: string[]; input: string | undefined }> = [];
    const mockExec: ExecSyncFn = (file, args, options) => {
      captured.push({ file, args, input: options?.input });
      return okExec('Admin created\n');
    };
    const syntheticPassword = 'Correct-Horse-Battery-Staple-99!';
    const boot = bootstrapLocalAdmin(
      {
        mode: 'docker',
        runtime: {
          mode: 'docker',
          binary: 'docker',
          composeBinary: 'docker',
          composeArgs: ['compose'],
          rootless: false,
          version: '27',
          composeVersion: '2.30',
          diagnostics: [],
        },
        installDir: '/tmp/panoptes',
        email: 'owner@northwind.example',
        name: 'Desk Owner',
        password: syntheticPassword,
      },
      { exec: mockExec }
    );
    expect(boot.ok).toBe(true);
    expect(captured).toHaveLength(1);
    expect(captured[0]?.args).toContain('--password-stdin');
    expect(captured[0]?.args.join(' ')).not.toContain(syntheticPassword);
    expect(captured[0]?.input).toBe(`${syntheticPassword}\n`);

    // End-to-end non-interactive runWizard with --bootstrap-admin --admin-password-file
    const dir = makeTempDir('panoptes-boot-admin-');
    stageComposeFiles(dir);
    const pwFile = join(makeTempDir('panoptes-pw-'), 'admin.pw');
    writeFileSync(pwFile, `${syntheticPassword}\n`, { mode: 0o600 });
    const execCalls: Array<{ args: string[]; input: string | undefined }> = [];
    const out = captureOutput();

    const liveRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--dir',
        dir,
        '--mode',
        'docker',
        '--bootstrap-admin',
        '--admin-email',
        'owner@northwind.example',
        '--admin-name',
        'Desk Owner',
        '--admin-password-file',
        pwFile,
      ]),
      {
        output: out.stream,
        env: { NO_COLOR: '1' },
        platform: 'linux',
        homeDir: makeTempDir('panoptes-home-'),
        exec: (file, args, options) => {
          execCalls.push({ args, input: options?.input });
          if (file === 'docker' && args[0] === '--version') return okExec('Docker 27.0');
          if (file === 'docker' && args[0] === 'compose' && args[1] === 'version')
            return okExec('v2.30');
          if (file === 'docker' && args[0] === 'info') return okExec('27.0');
          return okExec('ok');
        },
        fetch: () =>
          Promise.resolve(
            new Response(JSON.stringify({ ok: true, migrations: ['0001_access.sql'] }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            })
          ),
      }
    );
    expect(liveRes.exitCode).toBe(0);
    expect(liveRes.adminBootstrap?.ok).toBe(true);
    const adminCall = execCalls.find((c) => c.args.includes('--password-stdin'));
    expect(adminCall).toBeTruthy();
    expect(adminCall?.args.join(' ')).not.toContain(syntheticPassword);
    expect(adminCall?.input).toBe(`${syntheticPassword}\n`);
    expect(out.text()).not.toContain(syntheticPassword);

    expect(
      renderAdminBootstrapCommand({
        mode: 'kubernetes',
        namespace: 'secops',
        releaseName: 'panoptes',
      })
    ).toContain(
      'kubectl -n secops exec -i deploy/panoptes-api -- node /opt/desk/api/bin/admin-create.js'
    );
    expect(renderAdminBootstrapCommand({ mode: 'bare-metal' })).toContain(
      'pnpm admin:create --email owner@example.com --name "Desk owner" --password-stdin'
    );
  });

  it('generates hardened --mode kubernetes Helm values (bundled + CNPG + external TLS + egress CIDRs + Authentik OIDC) that pass real helm template', async () => {
    expect(() => validateEgressCidrs('0.0.0.0/0')).toThrow(/wildcard/);
    expect(() => validateEgressCidrs('::/0')).toThrow(/wildcard/);
    expect(validateEgressCidrs('203.0.113.20, 198.51.100.0/24')).toEqual([
      '203.0.113.20/32',
      '198.51.100.0/24',
    ]);

    // Case 1: Bundled PostgreSQL 17
    const bundledDir = makeTempDir('panoptes-k8s-bundled-');
    const bundledOut = captureOutput();
    const bundledRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--mode',
        'kubernetes',
        '--dir',
        bundledDir,
        '--k8s-namespace',
        'panoptes',
        '--k8s-release',
        'panoptes',
        '--k8s-db-mode',
        'bundled',
        '--k8s-storage-size',
        '30Gi',
        '--public-url',
        'https://panoptes.northwind.example',
        '--k8s-ingress-class',
        'nginx',
        '--k8s-ingress-ns',
        'ingress-nginx',
      ]),
      { output: bundledOut.stream, env: { NO_COLOR: '1' } }
    );
    expect(bundledRes.exitCode).toBe(0);
    const bundledYaml = readFileSync(bundledRes.kubernetesValuesPath ?? '', 'utf8');
    const bundledSecrets = readFileSync(bundledRes.kubernetesSecretsScriptPath ?? '', 'utf8');
    expect(bundledYaml).toContain('serviceAccount:\n  create: true');
    expect(bundledYaml).toContain('postgresql:\n  enabled: true');
    expect(bundledYaml).toContain('size: "30Gi"');
    expect(bundledSecrets).toContain('openssl rand -hex 24');
    expect(bundledSecrets).not.toContain('openssl rand -base64');
    expect(spawnSync('sh', ['-n', bundledRes.kubernetesSecretsScriptPath ?? '']).status).toBe(0);

    // Case 2: External CloudNativePG internal DNS + external reverse-proxy TLS (ingress.tls: []) + Authentik OIDC + pinned egress CIDRs
    const cnpgDir = makeTempDir('panoptes-k8s-cnpg-');
    const cnpgOut = captureOutput();
    const cnpgRes = await runWizard(
      parseWizardArgs([
        '--non-interactive',
        '--yes',
        '--mode',
        'kubernetes',
        '--dir',
        cnpgDir,
        '--k8s-namespace',
        'secops',
        '--k8s-release',
        'panoptes',
        '--k8s-db-mode',
        'cnpg',
        '--k8s-cnpg-cluster',
        'panoptes-pg',
        '--k8s-cnpg-namespace',
        'cnpg-system',
        '--public-url',
        'https://desk.northwind.example',
        '--k8s-ingress-class',
        'traefik',
        '--k8s-ingress-ns',
        'kube-system',
        '--k8s-external-tls',
        '--k8s-egress-cidrs',
        '203.0.113.20/32',
        '--no-k8s-ipv6-egress',
        '--access-mode',
        'oidc',
        '--oidc-preset',
        'authentik',
        '--oidc-issuer',
        'https://auth.northwind.example/application/o/panoptes/',
        '--oidc-client-id',
        'panoptes-k8s',
        '--oidc-allowed-domains',
        'northwind.example',
      ]),
      { output: cnpgOut.stream, env: { NO_COLOR: '1' } }
    );
    expect(cnpgRes.exitCode).toBe(0);
    const cnpgYaml = readFileSync(cnpgRes.kubernetesValuesPath ?? '', 'utf8');
    const cnpgSecrets = readFileSync(cnpgRes.kubernetesSecretsScriptPath ?? '', 'utf8');
    expect(cnpgYaml).toContain('serviceAccount:\n  create: true');
    expect(cnpgYaml).toContain('postgresql:\n  enabled: false');
    expect(cnpgYaml).toContain('cnpg.io/cluster: "panoptes-pg"');
    expect(cnpgYaml).toContain('kubernetes.io/metadata.name: "cnpg-system"');
    expect(cnpgYaml).toContain('tls: []');
    expect(cnpgYaml).toContain('externalHttpsEgressCidrs:\n    - "203.0.113.20/32"');
    expect(cnpgYaml).toContain('enableIpv6Egress: false');
    expect(cnpgYaml).toContain('email_verified');
    expect(cnpgSecrets).toContain('panoptes-pg-rw.cnpg-system.svc.cluster.local:5432');
    expect(cnpgSecrets).toContain('panoptes-pg-superuser');
    expect(cnpgSecrets).toContain('--password-stdin');
    expect(spawnSync('sh', ['-n', cnpgRes.kubernetesSecretsScriptPath ?? '']).status).toBe(0);

    // Prove both generated panoptes-values.yaml files render cleanly through the REAL Helm chart!
    if (HAS_HELM) {
      const helmCases: Array<[string, string]> = [
        ['bundled', bundledRes.kubernetesValuesPath ?? ''],
        ['cnpg', cnpgRes.kubernetesValuesPath ?? ''],
      ];
      for (const [label, valuesPath] of helmCases) {
        const rendered = spawnSync(
          'helm',
          ['template', 'panoptes', join(REPO_ROOT, 'charts', 'panoptes'), '--values', valuesPath],
          { encoding: 'utf8', timeout: 20_000 }
        );
        expect(rendered.status, `${label} helm template failed: ${rendered.stderr}`).toBe(0);
        if (label === 'cnpg') {
          expect(rendered.stdout).toContain('203.0.113.20/32');
          expect(rendered.stdout).toContain('kind: ServiceAccount');
        }
      }
    }

    // Verify direct exported render helpers
    const directYaml = renderKubernetesValuesYaml({
      dbName: 'panoptes',
      publicUrl: 'https://desk.northwind.example',
      scanner: { enabled: false },
      access: { mode: 'localhost' },
      kubernetes: {
        namespace: 'panoptes',
        releaseName: 'panoptes',
        dbMode: 'bundled',
        externalTls: true,
        egressCidrs: ['198.51.100.10/32'],
        ipv6Egress: true,
        storageSize: '20Gi',
      },
    });
    expect(directYaml).toContain('tls: []');
    expect(directYaml).toContain('198.51.100.10/32');
    const directSecrets = renderKubernetesSecretsScript({
      dbName: 'panoptes',
      access: { mode: 'localhost' },
      kubernetes: {
        namespace: 'panoptes',
        releaseName: 'panoptes',
        dbMode: 'cnpg',
        cnpgCluster: 'pg-main',
        cnpgNamespace: 'panoptes',
      },
    });
    expect(directSecrets).toContain('pg-main-rw.panoptes.svc.cluster.local:5432');
  });

  it('supports interactive --mode kubernetes walkthrough generating CNPG values and secrets script', async () => {
    const dir = makeTempDir('panoptes-k8s-interactive-');
    const answers = [
      // Step 1: profile=1, mode=5 (kubernetes), dir
      '1',
      '5',
      dir,
      'secops', // namespace
      'panoptes', // release
      '2', // CNPG
      'panoptes-pg', // CNPG cluster
      'secops', // CNPG namespace
      'https://desk.northwind.example', // public URL
      'traefik', // ingress class
      'kube-system', // ingress controller ns
      'y', // external reverse proxy terminates TLS (ingress.tls: [])
      '203.0.113.20/32', // egress CIDRs
      'n', // disable IPv6 egress
      // Step 2: scanner=1 (standard), access=1 (localhost / local auth)
      '1',
      '1',
    ];
    const out = captureOutput();
    const res = await runWizard(parseWizardArgs(['--dir', dir]), {
      input: scriptedInput(answers),
      output: out.stream,
      env: { NO_COLOR: '1' },
      exec: dockerComposeConfigExec(dir),
    });
    expect(res.exitCode).toBe(0);
    expect(res.mode).toBe('kubernetes');
    expect(res.kubernetes?.dbMode).toBe('cnpg');
    expect(res.kubernetes?.externalTls).toBe(true);
    expect(res.kubernetes?.egressCidrs).toEqual(['203.0.113.20/32']);
    expect(out.text()).toContain('helm upgrade --install');
    expect(out.text()).toContain('--password-stdin');
  });
});
