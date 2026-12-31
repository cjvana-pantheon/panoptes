import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CLI_VERSION,
  DEFAULT_MCP_PORT,
  FORBIDDEN_ENV_SECRET_KEYS,
  MCP_PROTOCOL_VERSION,
  MCP_TOKEN_PLACEHOLDER,
  SUBCOMMAND_SCRIPTS,
  SUPPORTED_FIX_PREVIEW_FORMATS,
  SUPPORTED_MCP_FORMATS,
  SUPPORTED_MCP_TOPOLOGIES,
  SUPPORTED_REPLAY_FORMATS,
  SUPPORTED_WAF_SIMULATE_FORMATS,
  SUPPORTED_WAF_SIMULATE_PROVIDERS,
  SUPPORTED_WAF_SUGGEST_FORMATS,
  SUPPORTED_WAF_SUGGEST_PROVIDERS,
  checkNodeRuntime,
  detectContainerRuntime,
  dispatchSubcommand,
  extractEnvKeyNames,
  extractSafeBindHostFromEnv,
  extractSafePortFromEnv,
  formatDoctorReport,
  formatFixPreviewReport,
  formatMcpTestReport,
  formatReplayReport,
  formatStatusReport,
  formatWafSimulateReport,
  formatWafSuggestReport,
  renderMcpConfig,
  runCli,
  runDoctor,
  runFixPreview,
  runMcpTest,
  runReplay,
  runStatus,
  runWafSimulate,
  runWafSuggest,
  type DoctorReport,
  type ExecFn,
  type ExecResult,
  type FixPreviewReport,
  type McpTestReport,
  type ReplayCliReport,
  type StatusReport,
  type WafSimulateReport,
  type WafSuggestReport,
} from './panoptes-cli.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const CLI_PATH = resolve(import.meta.dirname, 'panoptes-cli.mjs');
const POSIX = process.platform !== 'win32';

const tempDirs: string[] = [];
const openServers: Server[] = [];

function makeTempDir(prefix = 'panoptes-cli-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function captureStream(): { write(chunk: string): void; text(): string } {
  const chunks: string[] = [];
  return {
    write(chunk: string) {
      chunks.push(chunk);
    },
    text() {
      return chunks.join('');
    },
  };
}

function okExec(stdout = ''): ExecResult {
  return { status: 0, stdout, stderr: '', errorCode: null };
}

function failExec(stderr = 'unavailable', status = 1, errorCode: string | null = null): ExecResult {
  return { status, stdout: '', stderr, errorCode };
}

function startHealthServer(
  handler: (url: string) => { status: number; body: unknown }
): Promise<{ url: string; port: number; close: () => Promise<void> }> {
  return new Promise((resolveServer, rejectServer) => {
    const server = createServer((req, res) => {
      const outcome = handler(req.url ?? '/');
      res.statusCode = outcome.status;
      res.setHeader('Content-Type', 'application/json');
      res.end(typeof outcome.body === 'string' ? outcome.body : JSON.stringify(outcome.body));
    });
    server.on('error', rejectServer);
    server.listen(0, '127.0.0.1', () => {
      openServers.push(server);
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        rejectServer(new Error('Failed to bind ephemeral loopback port.'));
        return;
      }
      resolveServer({
        url: `http://127.0.0.1:${addr.port}/healthz`,
        port: addr.port,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

function getUnusedPort(): Promise<number> {
  return new Promise((resolvePort, rejectPort) => {
    const server = createServer();
    server.on('error', rejectPort);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        server.close(() => rejectPort(new Error('No ephemeral port assigned.')));
        return;
      }
      const { port } = addr;
      server.close(() => resolvePort(port));
    });
  });
}

function createHealthyInstallDir(port = 8080): string {
  const dir = makeTempDir('panoptes-healthy-');
  const secretsDir = join(dir, 'secrets');
  mkdirSync(secretsDir, { mode: 0o700 });

  const envPath = join(dir, '.env');
  writeFileSync(
    envPath,
    [
      'COMPOSE_PROJECT_NAME=panoptes',
      'COMPOSE_FILE=docker-compose.yml:compose.local.yaml',
      `PANOPTES_PORT=${port}`,
      'PANOPTES_OPENROUTER_KEY_FILE=/run/secrets/openrouter_key',
      'PANOPTES_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret',
      'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE=/run/secrets/model_key_encryption_key',
      '',
    ].join('\n'),
    { mode: 0o600 }
  );
  if (POSIX) chmodSync(envPath, 0o600);

  const workerEnvPath = join(dir, 'worker.env');
  writeFileSync(workerEnvPath, 'PANOPTES_WORKER_POLL=true\n', { mode: 0o600 });
  if (POSIX) chmodSync(workerEnvPath, 0o600);

  const scannerEnvPath = join(dir, 'scanner.env');
  writeFileSync(scannerEnvPath, 'PANOPTES_SCANNER_CODE_ENABLED=false\n', { mode: 0o600 });
  if (POSIX) chmodSync(scannerEnvPath, 0o600);

  const vaultKeyPath = join(secretsDir, 'model-key-encryption.private');
  writeFileSync(vaultKeyPath, 'synthetic-32-byte-vault-fixture!\n', { mode: 0o400 });
  if (POSIX) chmodSync(vaultKeyPath, 0o400);

  const providerKeyPath = join(secretsDir, 'openrouter.key');
  writeFileSync(providerKeyPath, 'synthetic-provider-key-fixture\n', { mode: 0o400 });
  if (POSIX) chmodSync(providerKeyPath, 0o400);

  writeFileSync(
    join(dir, 'docker-compose.yml'),
    'services:\n  api:\n    image: ghcr.io/eventools-io/panoptes/desk:latest\n',
    'utf8'
  );
  writeFileSync(
    join(dir, 'compose.local.yaml'),
    'services:\n  api:\n    environment:\n      PANOPTES_PORT: "8080"\n',
    'utf8'
  );
  return dir;
}

function createHealthyDockerExec(
  options: {
    timerStates?: Record<string, string>;
    composeFail?: string;
    psJson?: string;
  } = {}
): { exec: ExecFn; calls: Array<{ binary: string; args: string[] }> } {
  const calls: Array<{ binary: string; args: string[] }> = [];
  const timerStates = options.timerStates ?? {
    'panoptes-autoupdate.timer': 'active',
    'panoptes-backup.timer': 'active',
  };

  const exec: ExecFn = (binary, args) => {
    calls.push({ binary, args: [...args] });
    if (binary === 'docker') {
      if (args[0] === '--version') return okExec('Docker version 27.5.1, build 123456');
      if (args[0] === 'compose' && args[1] === 'version') {
        return okExec('Docker Compose version v2.32.0');
      }
      if (args[0] === 'info') return okExec('27.5.1');
      if (args[0] === 'compose' && args.includes('config') && args.includes('-q')) {
        if (options.composeFail) return failExec(options.composeFail, 1);
        return okExec('');
      }
      if (args[0] === 'compose' && args.includes('ps')) {
        return okExec(
          options.psJson ??
            JSON.stringify([
              { Service: 'db', State: 'running' },
              { Service: 'api', State: 'running' },
              { Service: 'worker', State: 'running' },
            ])
        );
      }
    }
    if (binary === 'systemctl' && args[0] === '--user' && args[1] === 'is-active') {
      const unit = args[2] ?? '';
      const state = timerStates[unit] ?? 'inactive';
      return state === 'active' ? okExec('active\n') : failExec(`${state}\n`, 3);
    }
    return failExec('not found', 127, 'ENOENT');
  };

  return { exec, calls };
}

// One row of "docker compose ps --all --format json", with the fields Compose v5 prints.
function psRow(
  service: string,
  overrides: { State?: string; Health?: string; ExitCode?: number; oneoff?: boolean } = {}
): Record<string, unknown> {
  const { oneoff = false, ...fields } = overrides;
  const name = oneoff ? `panoptes-${service}-run-1a2b3c4d5e6f` : `panoptes-${service}-1`;
  return {
    Name: name,
    Names: name,
    Project: 'panoptes',
    Service: service,
    State: 'running',
    Health: 'healthy',
    ExitCode: 0,
    Labels: `com.docker.compose.oneoff=${oneoff ? 'True' : 'False'},com.docker.compose.project=panoptes,com.docker.compose.service=${service}`,
    ...fields,
  };
}

function psOutput(...rows: Array<Record<string, unknown>>): string {
  return rows.map((row) => JSON.stringify(row)).join('\n') + '\n';
}

const migrateDone = psRow('migrate', { State: 'exited', Health: '', ExitCode: 0 });

afterEach(async () => {
  while (openServers.length > 0) {
    const server = openServers.pop();
    if (server) {
      await new Promise<void>((res) => server.close(() => res()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('panoptes CLI help, version, and entrypoint safety', () => {
  it('prints usage for --help, -h, and empty argv', async () => {
    for (const argv of [[], ['--help'], ['-h'], ['help']]) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli(argv, { stdout, stderr });
      expect(code).toBe(0);
      expect(stderr.text()).toBe('');
      const out = stdout.text();
      expect(out).toContain('Panoptes operator CLI');
      for (const cmd of [
        'doctor',
        'status',
        'mcp-config',
        'fix-preview',
        'waf-suggest',
        'waf-simulate',
        'replay',
        'install',
        'autoupdate',
        'backup',
        'restore',
        'db-upgrade',
        'demo',
        'scan',
        'sarif',
      ]) {
        expect(out).toContain(cmd);
      }
    }
  });

  it('prints version for --version and -v', async () => {
    for (const flag of ['--version', '-v']) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli([flag], { stdout, stderr });
      expect(code).toBe(0);
      expect(stderr.text()).toBe('');
      expect(stdout.text().trim()).toBe(`panoptes ${CLI_VERSION}`);
    }
  });

  it('exits 2 on unknown commands and unknown options without stack traces', async () => {
    const stdout = captureStream();
    const stderr = captureStream();
    const code = await runCli(['unknown-subcmd'], { stdout, stderr });
    expect(code).toBe(2);
    expect(stdout.text()).toBe('');
    expect(stderr.text()).toContain('Unknown command "unknown-subcmd"');

    const badOptErr = captureStream();
    const badOptCode = await runCli(['doctor', '--bogus'], { stdout, stderr: badOptErr });
    expect(badOptCode).toBe(2);
    expect(badOptErr.text()).toContain('Unknown option "--bogus"');
  });

  it('executes directly and through a symlink without side effects on import', () => {
    const dir = makeTempDir('panoptes-link-');
    const linkPath = join(dir, 'panoptes');
    symlinkSync(CLI_PATH, linkPath);

    for (const target of [CLI_PATH, linkPath]) {
      const result = spawnSync(process.execPath, [target, '--version'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 15_000,
      });
      expect(result.status).toBe(0);
      expect(result.stdout.trim()).toBe(`panoptes ${CLI_VERSION}`);
      expect(result.stderr).toBe('');
    }
  });
});

describe('panoptes mcp-config', () => {
  it('renders all supported formats with the redacted placeholder and zero hardcoded tokens', async () => {
    const realTokenPatterns = [
      /\bpanoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}\b/,
      /\bsk-(?:or-v1-|ant-|proj-)[A-Za-z0-9_-]{12,}\b/,
      /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
      /\bAIza[0-9A-Za-z_-]{30,}\b/,
    ];

    for (const format of SUPPORTED_MCP_FORMATS) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli(['mcp-config', '--port', '58081', '--format', format], {
        stdout,
        stderr,
      });
      expect(code, format).toBe(0);
      expect(stderr.text(), format).toBe('');
      const output = stdout.text();
      expect(output, format).toContain('http://127.0.0.1:58081/mcp');
      expect(output, format).toContain(MCP_TOKEN_PLACEHOLDER);
      for (const pattern of realTokenPatterns) {
        expect(output, format).not.toMatch(pattern);
      }
    }

    const jsonPayload = JSON.parse(renderMcpConfig({ port: 8080, format: 'json' })) as {
      endpoint: string;
      placeholder: string;
      claude: { mcpServers: { panoptes: { url: string; headers: { Authorization: string } } } };
      codex: { mcp_servers: { panoptes: { url: string; bearer_token_env_var: string } } };
      cursor: { mcpServers: { panoptes: { url: string; headers: { Authorization: string } } } };
    };
    expect(jsonPayload.endpoint).toBe('http://127.0.0.1:8080/mcp');
    expect(jsonPayload.placeholder).toBe(MCP_TOKEN_PLACEHOLDER);
    expect(jsonPayload.claude.mcpServers.panoptes.headers.Authorization).toBe(
      `Bearer ${MCP_TOKEN_PLACEHOLDER}`
    );
    expect(jsonPayload.codex.mcp_servers.panoptes.bearer_token_env_var).toBe('PANOPTES_MCP_TOKEN');
    expect(jsonPayload.cursor.mcpServers.panoptes.url).toBe('http://127.0.0.1:8080/mcp');

    const cursorJson = JSON.parse(renderMcpConfig({ port: 9090, format: 'cursor' })) as {
      mcpServers: { panoptes: { url: string; headers: { Authorization: string } } };
    };
    expect(cursorJson.mcpServers.panoptes.url).toBe('http://127.0.0.1:9090/mcp');
    expect(cursorJson.mcpServers.panoptes.headers.Authorization).toBe(
      `Bearer ${MCP_TOKEN_PLACEHOLDER}`
    );

    const codexText = renderMcpConfig({ port: 8080, format: 'codex' });
    expect(codexText).toContain('[mcp_servers.panoptes]');
    expect(codexText).toContain('url = "http://127.0.0.1:8080/mcp"');
    expect(codexText).toContain('bearer_token_env_var = "PANOPTES_MCP_TOKEN"');

    const claudeText = renderMcpConfig({ port: 8080, format: 'claude' });
    expect(claudeText).toContain(
      `claude mcp add --transport http panoptes http://127.0.0.1:8080/mcp --header "Authorization: Bearer ${MCP_TOKEN_PLACEHOLDER}"`
    );
  });

  it('respects PANOPTES_PORT env default and rejects invalid port or format', async () => {
    const stdout = captureStream();
    const stderr = captureStream();
    const code = await runCli(['mcp-config', '--format', 'cursor'], {
      env: { PANOPTES_PORT: '58080' },
      stdout,
      stderr,
    });
    expect(code).toBe(0);
    expect(stdout.text()).toContain('http://127.0.0.1:58080/mcp');

    const badPortErr = captureStream();
    expect(await runCli(['mcp-config', '--port', '99999'], { stdout, stderr: badPortErr })).toBe(2);
    expect(badPortErr.text()).toContain('1 to 65535');

    const badFormatErr = captureStream();
    expect(
      await runCli(['mcp-config', '--format', 'invalid'], { stdout, stderr: badFormatErr })
    ).toBe(2);
    expect(badFormatErr.text()).toContain('Unsupported --format');
  });
});

describe('panoptes doctor diagnostics', () => {
  it('passes all checks on a healthy temp install with live /healthz 200 and emits structured --json', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql', '0002_cases.sql', '0003_scans.sql'] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const { exec, calls } = createHealthyDockerExec();

    const stdout = captureStream();
    const stderr = captureStream();
    const exitCode = await runCli(['doctor', '--dir', installDir, '--json'], {
      platform: 'linux',
      nodeVersion: '24.4.0',
      env: {},
      exec,
      stdout,
      stderr,
      now: () => new Date('2026-12-19T22:30:00.000Z'),
    });

    expect(exitCode).toBe(0);
    expect(stderr.text()).toBe('');

    const report = JSON.parse(stdout.text()) as DoctorReport;
    expect(report.command).toBe('doctor');
    expect(report.ok).toBe(true);
    expect(report.status).toBe('pass');
    expect(report.healthUrl).toBe(server.url);
    expect(report.counts).toEqual({ pass: 8, warn: 0, fail: 0, not_run: 0 });
    expect(report.checks.map((c) => c.id)).toEqual([
      'node-runtime',
      'container-runtime',
      'file-permissions',
      'secret-hygiene',
      'compose-config',
      'containers',
      'healthz',
      'timers',
    ]);
    expect(report.checks.find((c) => c.id === 'healthz')?.details.migrations).toBe(3);

    // Verify compose validation invoked docker compose config -q with exact argv array.
    const composeCall = calls.find(
      (c) => c.binary === 'docker' && c.args.includes('config') && c.args.includes('-q')
    );
    expect(composeCall?.args).toEqual([
      'compose',
      '-f',
      'docker-compose.yml',
      '-f',
      'compose.local.yaml',
      'config',
      '-q',
    ]);

    const human = formatDoctorReport(report);
    expect(human).toContain('Panoptes doctor');
    expect(human).toContain('[PASS]');
    expect(human).toContain('8 pass, 0 warn, 0 fail, 0 not_run');
  });

  it('exits 0 with warn overall status when timers are inactive', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql'] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const { exec } = createHealthyDockerExec({
      timerStates: {
        'panoptes-autoupdate.timer': 'inactive',
        'panoptes-backup.timer': 'inactive',
      },
    });

    const report = await runDoctor(
      { dir: installDir, healthUrl: server.url },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(report.exitCode).toBe(0);
    expect(report.ok).toBe(true);
    expect(report.status).toBe('warn');
    expect(report.checks.find((c) => c.id === 'timers')?.status).toBe('warn');
  });

  it('checks macOS LaunchAgent presence cleanly for both present and missing plists', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: [] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const fakeHome = makeTempDir('panoptes-home-');
    const launchAgents = join(fakeHome, 'Library', 'LaunchAgents');
    mkdirSync(launchAgents, { recursive: true });
    const { exec } = createHealthyDockerExec();

    const missingReport = await runDoctor(
      { dir: installDir, healthUrl: server.url },
      { platform: 'darwin', homeDir: fakeHome, nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(missingReport.checks.find((c) => c.id === 'timers')?.status).toBe('warn');
    expect(missingReport.exitCode).toBe(0);

    writeFileSync(join(launchAgents, 'io.eventools.panoptes.autoupdate.plist'), '<plist/>\n');
    writeFileSync(join(launchAgents, 'io.eventools.panoptes.backup.plist'), '<plist/>\n');

    const presentReport = await runDoctor(
      { dir: installDir, healthUrl: server.url },
      { platform: 'darwin', homeDir: fakeHome, nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(presentReport.checks.find((c) => c.id === 'timers')?.status).toBe('pass');
    expect(presentReport.exitCode).toBe(0);
  });

  it.skipIf(!POSIX)(
    'fails when a secret file under secrets/ or .env is world-readable or group-readable',
    async () => {
      const server = await startHealthServer(() => ({
        status: 200,
        body: { ok: true, migrations: ['0001_init.sql'] },
      }));
      const installDir = createHealthyInstallDir(server.port);
      const { exec } = createHealthyDockerExec();

      // Make secrets/openrouter.key world-readable (0644).
      chmodSync(join(installDir, 'secrets', 'openrouter.key'), 0o644);

      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli(
        ['doctor', '--dir', installDir, '--health-url', server.url, '--json'],
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec, stdout, stderr }
      );
      expect(code).toBe(1);
      const report = JSON.parse(stdout.text()) as DoctorReport;
      expect(report.ok).toBe(false);
      expect(report.status).toBe('fail');
      const permCheck = report.checks.find((c) => c.id === 'file-permissions');
      expect(permCheck?.status).toBe('fail');
      expect(permCheck?.summary).toContain('secrets/openrouter.key');
      expect(permCheck?.summary).toContain('0644');
      // Never reads or prints contents of files inside secrets/.
      expect(stdout.text()).not.toContain('synthetic-provider-key-fixture');

      // Fix secret file and instead weaken .env to 0640.
      chmodSync(join(installDir, 'secrets', 'openrouter.key'), 0o400);
      chmodSync(join(installDir, '.env'), 0o640);
      const envPermReport = await runDoctor(
        { dir: installDir, healthUrl: server.url },
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
      );
      expect(envPermReport.exitCode).toBe(1);
      const envCheck = envPermReport.checks.find((c) => c.id === 'file-permissions');
      expect(envCheck?.status).toBe('fail');
      expect(envCheck?.summary).toContain('.env has mode 0640');

      // Restore .env and test symlink inside secrets/ and group-readable secrets/ dir.
      chmodSync(join(installDir, '.env'), 0o600);
      symlinkSync(join(installDir, '.env'), join(installDir, 'secrets', 'linked.key'));
      chmodSync(join(installDir, 'secrets'), 0o755);
      const symReport = await runDoctor(
        { dir: installDir, healthUrl: server.url },
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
      );
      expect(symReport.exitCode).toBe(1);
      const symCheck = symReport.checks.find((c) => c.id === 'file-permissions');
      expect(symCheck?.status).toBe('fail');
      expect(symCheck?.summary).toContain('secrets/ directory has mode 0755');
      expect(symCheck?.summary).toContain('secrets/linked.key must be a regular file');
    }
  );

  it.skipIf(!POSIX)(
    'warns on non-0400 files under secrets/ (such as 0600) and checks autoupdate.env permissions and secret hygiene',
    async () => {
      const server = await startHealthServer(() => ({
        status: 200,
        body: { ok: true, migrations: ['0001_init.sql'] },
      }));
      const installDir = createHealthyInstallDir(server.port);
      const { exec } = createHealthyDockerExec();

      // Write secrets/trusted_proxy_secret with mode 0600 (should warn vs 0400 contract).
      const proxySecretPath = join(installDir, 'secrets', 'trusted_proxy_secret');
      writeFileSync(proxySecretPath, 'synthetic-proxy-secret-value\n', { mode: 0o600 });
      chmodSync(proxySecretPath, 0o600);

      const warnReport = await runDoctor(
        { dir: installDir, healthUrl: server.url },
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
      );
      expect(warnReport.exitCode).toBe(0);
      const permCheck = warnReport.checks.find((c) => c.id === 'file-permissions');
      expect(permCheck?.status).toBe('warn');
      expect(permCheck?.summary).toContain(
        'secrets/trusted_proxy_secret has mode 0600; expected 0400'
      );

      // Lock trusted_proxy_secret to 0400 and plant a forbidden secret + loose mode in autoupdate.env.
      chmodSync(proxySecretPath, 0o400);
      const autoupdateEnvPath = join(installDir, 'autoupdate.env');
      const sentinel = 'DO_NOT_LEAK_AUTOUPDATE_SECRET_12345';
      writeFileSync(autoupdateEnvPath, `PANOPTES_TRUSTED_PROXY_SECRET=${sentinel}\n`, {
        mode: 0o644,
      });
      chmodSync(autoupdateEnvPath, 0o644);

      const autoReport = await runDoctor(
        { dir: installDir, healthUrl: server.url },
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
      );
      expect(autoReport.exitCode).toBe(1);
      expect(JSON.stringify(autoReport)).not.toContain(sentinel);
      expect(autoReport.checks.find((c) => c.id === 'file-permissions')?.summary).toContain(
        'autoupdate.env has mode 0644'
      );
      const hygiene = autoReport.checks.find((c) => c.id === 'secret-hygiene');
      expect(hygiene?.status).toBe('fail');
      expect(hygiene?.summary).toContain('PANOPTES_TRUSTED_PROXY_SECRET in autoupdate.env');
    }
  );

  it('includes all hardened secret env keys in FORBIDDEN_ENV_SECRET_KEYS and honors PANOPTES_BIND_ADDRESS/PANOPTES_BIND in health URL', async () => {
    for (const key of [
      'PANOPTES_TRUSTED_PROXY_SECRET',
      'PANOPTES_SCANNER_GITHUB_TOKEN',
      'PANOPTES_OLLAMA_KEY',
      'PANOPTES_LLAMACPP_KEY',
      'PANOPTES_LITELLM_KEY',
      'PANOPTES_PROXY_SECRET',
    ]) {
      expect(FORBIDDEN_ENV_SECRET_KEYS).toContain(key);
    }

    expect(extractSafeBindHostFromEnv('PANOPTES_BIND_ADDRESS=10.8.0.1\n')).toBe('10.8.0.1');
    expect(extractSafeBindHostFromEnv('PANOPTES_BIND=192.168.10.2\n')).toBe('192.168.10.2');
    expect(extractSafeBindHostFromEnv('PANOPTES_BIND=0.0.0.0\n')).toBe('127.0.0.1');
    expect(extractSafeBindHostFromEnv('PANOPTES_BIND=::1\n')).toBe('[::1]');
    expect(
      extractSafeBindHostFromEnv('PANOPTES_BIND=10.0.0.2\nPANOPTES_BIND_ADDRESS=10.8.0.5\n')
    ).toBe('10.8.0.5');

    const installDir = createHealthyInstallDir(9443);
    writeFileSync(
      join(installDir, '.env'),
      ['PANOPTES_PORT=9443', 'PANOPTES_BIND_ADDRESS=10.8.0.1', ''].join('\n'),
      { mode: 0o600 }
    );
    if (POSIX) chmodSync(join(installDir, '.env'), 0o600);
    const { exec } = createHealthyDockerExec();
    let probedUrl = '';
    const mockFetch: typeof fetch = (input) => {
      probedUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      return Promise.resolve(
        new Response(JSON.stringify({ ok: true, migrations: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      );
    };

    const dotenvBindReport = await runDoctor(
      { dir: installDir },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec, fetch: mockFetch }
    );
    expect(dotenvBindReport.healthUrl).toBe('http://10.8.0.1:9443/healthz');
    expect(probedUrl).toBe('http://10.8.0.1:9443/healthz');

    const envBindReport = await runDoctor(
      { dir: installDir },
      {
        platform: 'linux',
        nodeVersion: '24.2.0',
        env: { PANOPTES_BIND: '100.64.1.9', PANOPTES_PORT: '9444' },
        exec,
        fetch: mockFetch,
      }
    );
    expect(envBindReport.healthUrl).toBe('http://100.64.1.9:9444/healthz');
  });

  it('handles missing install directory honestly with fail permissions and not_run secret/compose checks', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: [] },
    }));
    const missingDir = join(makeTempDir('panoptes-missing-'), 'does-not-exist');
    const { exec } = createHealthyDockerExec();

    const report = await runDoctor(
      { dir: missingDir, healthUrl: server.url },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(report.exitCode).toBe(1);
    expect(report.checks.find((c) => c.id === 'file-permissions')?.status).toBe('fail');
    expect(report.checks.find((c) => c.id === 'secret-hygiene')?.status).toBe('not_run');
    expect(report.checks.find((c) => c.id === 'compose-config')?.status).toBe('not_run');
  });

  it('resolves health probe URL from PANOPTES_PORT env and rejects credentialed --health-url', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql'] },
    }));
    const installDir = createHealthyInstallDir(8080);
    const { exec } = createHealthyDockerExec();

    const report = await runDoctor(
      { dir: installDir },
      {
        platform: 'linux',
        nodeVersion: '24.2.0',
        env: { PANOPTES_PORT: String(server.port) },
        exec,
      }
    );
    expect(report.healthUrl).toBe(server.url);
    expect(report.checks.find((c) => c.id === 'healthz')?.status).toBe('pass');

    const stderr = captureStream();
    const code = await runCli(
      ['doctor', '--health-url', 'http://user:pass@127.0.0.1:8080/healthz'],
      { stdout: captureStream(), stderr }
    );
    expect(code).toBe(2);
    expect(stderr.text()).toContain('must not include embedded credentials');
  });

  it('fails Secret Hygiene Guard for every forbidden raw secret key in .env and NEVER prints values', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql'] },
    }));
    const { exec } = createHealthyDockerExec();

    for (const forbiddenKey of FORBIDDEN_ENV_SECRET_KEYS) {
      const installDir = createHealthyInstallDir(server.port);
      const sentinelValue = `DO_NOT_EVER_PRINT_SENTINEL_${forbiddenKey}_987654321`;
      const envPath = join(installDir, '.env');
      writeFileSync(
        envPath,
        [`PANOPTES_PORT=${server.port}`, `${forbiddenKey}=${sentinelValue}`, ''].join('\n'),
        { mode: 0o600 }
      );
      if (POSIX) chmodSync(envPath, 0o600);

      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli(
        ['doctor', '--dir', installDir, '--health-url', server.url, '--json'],
        { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec, stdout, stderr }
      );

      expect(code, forbiddenKey).toBe(1);
      const jsonOut = stdout.text();
      expect(jsonOut, forbiddenKey).not.toContain(sentinelValue);
      expect(stderr.text(), forbiddenKey).not.toContain(sentinelValue);

      const report = JSON.parse(jsonOut) as DoctorReport;
      const hygieneCheck = report.checks.find((c) => c.id === 'secret-hygiene');
      expect(hygieneCheck?.status, forbiddenKey).toBe('fail');
      expect(hygieneCheck?.summary, forbiddenKey).toContain(forbiddenKey);

      const formatted = formatDoctorReport(report);
      expect(formatted, forbiddenKey).not.toContain(sentinelValue);
      expect(formatted, forbiddenKey).toContain(forbiddenKey);
    }
  });

  it('reports live /healthz 503 failure and unreachable port failure cleanly', async () => {
    const unhealthyServer = await startHealthServer(() => ({
      status: 503,
      body: { ok: false, error: 'database_unavailable' },
    }));
    const installDir = createHealthyInstallDir(unhealthyServer.port);
    const { exec } = createHealthyDockerExec();

    const serverErrReport = await runDoctor(
      { dir: installDir, healthUrl: unhealthyServer.url },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(serverErrReport.exitCode).toBe(1);
    const health503 = serverErrReport.checks.find((c) => c.id === 'healthz');
    expect(health503?.status).toBe('fail');
    expect(health503?.summary).toContain('HTTP 503');

    const closedPort = await getUnusedPort();
    const unreachableReport = await runDoctor(
      { dir: installDir, healthUrl: `http://127.0.0.1:${closedPort}/healthz` },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(unreachableReport.exitCode).toBe(1);
    const healthDown = unreachableReport.checks.find((c) => c.id === 'healthz');
    expect(healthDown?.status).toBe('fail');
    expect(healthDown?.summary).toContain('unreachable');
  });

  it('fails Node.js versions below 24 and detects podman, nerdctl, and bare-metal runtimes', async () => {
    const oldNode = checkNodeRuntime('22.14.0');
    expect(oldNode.status).toBe('fail');

    const podman = detectContainerRuntime({
      exec: (binary, args) => {
        if (binary === 'podman' && args[0] === '--version') return okExec('podman version 5.3.0');
        if (binary === 'podman' && args[0] === 'info') return okExec('rootless: true\n');
        if (binary === 'podman' && args[0] === 'compose') return okExec('podman-compose 1.2.0');
        return failExec('not found', 127, 'ENOENT');
      },
    });
    expect(podman.mode).toBe('podman');
    expect(podman.rootless).toBe(true);

    const nerdctl = detectContainerRuntime({
      exec: (binary, args) => {
        if (binary === 'nerdctl' && args[0] === '--version') return okExec('nerdctl version 2.0.0');
        if (binary === 'nerdctl' && args[0] === 'compose') return okExec('nerdctl compose');
        if (binary === 'nerdctl' && args[0] === 'info') return okExec('Rootless: false');
        return failExec('not found', 127, 'ENOENT');
      },
    });
    expect(nerdctl.mode).toBe('nerdctl');

    const bare = detectContainerRuntime({ exec: () => failExec('not found', 127, 'ENOENT') });
    expect(bare.mode).toBe('bare-metal');

    // In bare-metal mode, compose-config must report not_run (never falsely pass).
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: [] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const report = await runDoctor(
      { dir: installDir, healthUrl: server.url },
      {
        platform: 'linux',
        nodeVersion: '24.2.0',
        env: {},
        exec: () => failExec('not found', 127, 'ENOENT'),
      }
    );
    expect(report.checks.find((c) => c.id === 'compose-config')?.status).toBe('not_run');
  });

  it('fails Compose validation when compose config -q fails and redacts stray tokens in stderr', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql'] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const { exec } = createHealthyDockerExec({
      composeFail: 'invalid yaml near Bearer synthetic_secret_bearer_token_value',
    });

    const report = await runDoctor(
      { dir: installDir, healthUrl: server.url },
      { platform: 'linux', nodeVersion: '24.2.0', env: {}, exec }
    );
    expect(report.exitCode).toBe(1);
    const composeCheck = report.checks.find((c) => c.id === 'compose-config');
    expect(composeCheck?.status).toBe('fail');
    expect(composeCheck?.summary).toContain('Bearer [REDACTED]');
    expect(composeCheck?.summary).not.toContain('synthetic_secret_bearer_token_value');
  });
});

describe('panoptes status snapshot', () => {
  it('returns runtime, containers, and /healthz snapshot as JSON and formatted text', async () => {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql', '0002_cases.sql'] },
    }));
    const installDir = createHealthyInstallDir(server.port);
    const { exec } = createHealthyDockerExec();

    const stdout = captureStream();
    const stderr = captureStream();
    const code = await runCli(['status', '--dir', installDir, '--json'], {
      env: {},
      nodeVersion: '24.2.0',
      exec,
      stdout,
      stderr,
    });
    expect(code).toBe(0);
    expect(stderr.text()).toBe('');

    const report = JSON.parse(stdout.text()) as StatusReport;
    expect(report.command).toBe('status');
    expect(report.ok).toBe(true);
    expect(report.containers.services).toHaveLength(3);
    expect(report.health.status).toBe('pass');

    const text = formatStatusReport(report);
    expect(text).toContain('Panoptes status');
    expect(text).toContain('3 Compose container(s)');
    expect(text).toContain('[PASS]');

    const closedPort = await getUnusedPort();
    const failStatus = await runStatus(
      { dir: installDir, healthUrl: `http://127.0.0.1:${closedPort}/healthz` },
      { env: {}, nodeVersion: '24.2.0', exec }
    );
    expect(failStatus.exitCode).toBe(1);
    expect(failStatus.ok).toBe(false);
  });
});

describe('Compose service state in status and doctor', () => {
  async function inspect(
    psJson: string,
    options: {
      env?: NodeJS.ProcessEnv;
      wrapExec?: (exec: ExecFn) => ExecFn;
      dotenv?: string;
      extraFiles?: string[];
    } = {}
  ) {
    const server = await startHealthServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_init.sql'] },
    }));
    const dir = createHealthyInstallDir(server.port);
    if (options.dotenv !== undefined) {
      writeFileSync(join(dir, '.env'), options.dotenv, { mode: 0o600 });
    }
    for (const file of options.extraFiles ?? []) {
      writeFileSync(join(dir, file), 'services: {}\n');
    }
    const { exec: baseExec, calls } = createHealthyDockerExec({ psJson });
    const exec = options.wrapExec ? options.wrapExec(baseExec) : baseExec;
    const deps = {
      env: options.env ?? {},
      platform: 'linux' as const,
      nodeVersion: '26.0.0',
      exec,
    };
    const target = { dir, healthUrl: server.url };
    const status = await runStatus(target, deps);
    const doctor = await runDoctor(target, deps);
    const check = doctor.checks.find((c) => c.id === 'containers');
    return { status, doctor, check, calls };
  }

  it.each([
    ['unhealthy', [psRow('worker', { Health: 'unhealthy' })], 'worker is unhealthy'],
    [
      'restarting',
      [psRow('worker', { State: 'restarting', Health: '' })],
      'worker keeps restarting',
    ],
    [
      'exited',
      [psRow('worker', { State: 'exited', Health: '', ExitCode: 143 })],
      'worker exited with code 143',
    ],
    ['dead', [psRow('worker', { State: 'dead', Health: '' })], 'worker is dead'],
    ['paused', [psRow('worker', { State: 'paused', Health: '' })], 'worker is paused'],
    ['missing', [], 'worker has no container'],
  ])(
    'fails both commands when the worker is %s although /healthz passes',
    async (_name, workerRows, problem) => {
      const { status, doctor, check } = await inspect(
        psOutput(psRow('db'), migrateDone, psRow('api'), ...workerRows)
      );
      expect(status.health.status).toBe('pass');
      expect(status.containers.status).toBe('fail');
      expect(status.containers.summary).toContain(problem);
      expect(status.status).toBe('fail');
      expect(status.ok).toBe(false);
      expect(status.exitCode).toBe(1);
      const text = formatStatusReport(status);
      expect(text).toContain(`Containers:  [FAIL] ${problem}`);
      expect(text).toContain('docker compose');

      expect(check?.status).toBe('fail');
      expect(check?.summary).toContain(problem);
      expect(doctor.ok).toBe(false);
      expect(doctor.exitCode).toBe(1);
    }
  );

  it('names the log command for a sick service and the start command for a missing one', async () => {
    const sick = await inspect(
      psOutput(psRow('db'), psRow('api'), psRow('worker', { Health: 'unhealthy' }))
    );
    expect(sick.check?.remediation).toContain(
      'docker compose -f docker-compose.yml -f compose.local.yaml logs --tail 60 worker'
    );
    expect(sick.check?.remediation).not.toContain('up -d');

    const missing = await inspect(psOutput(psRow('db'), psRow('api')));
    expect(missing.check?.remediation).toContain(
      'docker compose -f docker-compose.yml -f compose.local.yaml up -d --no-deps --no-recreate worker"'
    );
    expect(missing.check?.remediation).not.toContain('logs');
  });

  it('starts a missing service from the files the installation runs on', async () => {
    const withoutWorker = psOutput(psRow('db'), psRow('api'));
    const start = 'up -d --no-deps --no-recreate worker';
    const pins = 'compose.autoupdate.override.yaml';

    const updated = await inspect(withoutWorker, { extraFiles: [pins] });
    expect(updated.check?.remediation).toContain(
      `docker compose -f docker-compose.yml -f compose.local.yaml -f ${pins} ${start}`
    );
    expect(updated.status.containers.remediation).toBe(updated.check?.remediation);

    // Without COMPOSE_FILE, Compose starts a source checkout from compose.yaml.
    const checkout = await inspect(withoutWorker, { extraFiles: ['compose.yaml'], dotenv: '' });
    expect(checkout.check?.remediation).toContain(`"docker compose ${start}"`);
  });

  it('leaves out --no-deps for nerdctl, which does not have it', async () => {
    const { check } = await inspect(psOutput(psRow('db'), psRow('api')), {
      wrapExec: (exec) => (binary, args, options) => {
        if (binary === 'docker') return failExec('not found', 127, 'ENOENT');
        return exec(binary === 'nerdctl' ? 'docker' : binary, args, options);
      },
    });
    expect(check?.remediation).toContain('nerdctl compose');
    expect(check?.remediation).toContain('up -d --no-recreate worker"');
  });

  it('passes with healthy services, a finished migrate task and stopped one-off containers', async () => {
    const { status, doctor, check, calls } = await inspect(
      psOutput(
        psRow('db'),
        migrateDone,
        psRow('api'),
        psRow('worker'),
        psRow('worker', { State: 'exited', Health: '', ExitCode: 4, oneoff: true })
      )
    );
    expect(status.status).toBe('pass');
    expect(status.exitCode).toBe(0);
    expect(status.containers.services.map((s) => s.name)).toEqual([
      'db',
      'migrate',
      'api',
      'worker',
    ]);
    expect(status.containers.services.find((s) => s.name === 'migrate')).toEqual({
      name: 'migrate',
      state: 'exited',
      health: '',
      exitCode: 0,
    });
    expect(check?.status).toBe('pass');
    expect(doctor.exitCode).toBe(0);
    expect(calls.find((c) => c.args.includes('ps'))?.args.slice(-4)).toEqual([
      'ps',
      '--all',
      '--format',
      'json',
    ]);
  });

  it('does not let a running one-off container stand in for a stopped worker', async () => {
    const { check } = await inspect(
      psOutput(
        psRow('db'),
        psRow('api'),
        psRow('worker', { Health: '', oneoff: true }),
        psRow('worker', { State: 'exited', Health: '', ExitCode: 1 })
      )
    );
    expect(check?.status).toBe('fail');
    expect(check?.summary).toContain('worker exited with code 1');
  });

  it('prefers the running row when a service also has an old stopped container', async () => {
    const { check } = await inspect(
      JSON.stringify([
        { Service: 'db', State: 'running' },
        { Service: 'api', State: 'running' },
        { Service: 'worker', State: 'exited', ExitCode: 1 },
        { Service: 'worker', State: 'running' },
      ])
    );
    expect(check?.status).toBe('pass');
  });

  it('warns without failing while a service is starting or only created', async () => {
    for (const [worker, problem] of [
      [psRow('worker', { Health: 'starting' }), 'worker is still starting'],
      [psRow('worker', { State: 'created', Health: '' }), 'worker was created but never started'],
      [psRow('worker', { State: 'removing', Health: '' }), 'worker is in state removing'],
    ] as const) {
      const { status, doctor, check } = await inspect(psOutput(psRow('db'), psRow('api'), worker));
      expect(check?.status, problem).toBe('warn');
      expect(check?.summary).toContain(problem);
      expect(status.status, problem).toBe('warn');
      expect(status.exitCode, problem).toBe(0);
      expect(doctor.exitCode, problem).toBe(0);
    }
  });

  it('fails when the migrate task ended with an error', async () => {
    const { check } = await inspect(
      psOutput(
        psRow('db'),
        psRow('migrate', { State: 'exited', Health: '', ExitCode: 1 }),
        psRow('api'),
        psRow('worker')
      )
    );
    expect(check?.status).toBe('fail');
    expect(check?.summary).toContain('migrate exited with code 1');
  });

  it.skipIf(!POSIX)('expects the scanner only when it is enabled or running', async () => {
    const core = [psRow('db'), psRow('api'), psRow('worker')];
    const stopped = psRow('scanner', { State: 'exited', Health: '', ExitCode: 0 });

    expect((await inspect(psOutput(...core))).check?.status).toBe('pass');
    // Left behind after the profile was switched off.
    expect((await inspect(psOutput(...core, stopped))).check?.status).toBe('pass');
    // Started with --profile scanner on the command line.
    const active = await inspect(psOutput(...core, psRow('scanner', { Health: 'unhealthy' })));
    expect(active.check?.summary).toContain('scanner is unhealthy');
    expect(active.check?.status).toBe('fail');

    const fromEnv = await inspect(psOutput(...core), { env: { COMPOSE_PROFILES: 'scanner' } });
    expect(fromEnv.check?.summary).toContain('scanner has no container');
    const fromDotenv = await inspect(psOutput(...core, stopped), {
      dotenv: 'COMPOSE_FILE=docker-compose.yml\nCOMPOSE_PROFILES=scanner\n',
    });
    expect(fromDotenv.check?.summary).toContain('scanner exited with code 0');
    expect(fromDotenv.status.exitCode).toBe(1);
  });

  it('never calls services missing on a host whose API and worker run outside Compose', async () => {
    const none = await inspect('');
    expect(none.status.status).toBe('warn');
    expect(none.status.exitCode).toBe(0);
    expect(none.check?.status).toBe('warn');

    const databaseOnly = await inspect(psOutput(psRow('db')));
    expect(databaseOnly.check?.status).toBe('warn');
    expect(databaseOnly.check?.summary).toContain('not checked');
    expect(databaseOnly.doctor.exitCode).toBe(0);

    // podman ps rows can carry a container name but no Service key.
    const unnamed = await inspect(JSON.stringify([{ Name: 'panoptes_api_1', State: 'running' }]));
    expect(unnamed.check?.status).toBe('warn');
    expect(unnamed.status.exitCode).toBe(0);
  });

  it('retries without --all and warns when Compose output cannot be read', async () => {
    const withoutAll = (exec: ExecFn): ExecFn => {
      return (binary, args, options) =>
        args.includes('--all')
          ? failExec('error: unrecognized arguments: --all', 2)
          : exec(binary, args, options);
    };
    const healthy = await inspect(psOutput(psRow('db'), psRow('api'), psRow('worker')), {
      wrapExec: withoutAll,
    });
    expect(healthy.check?.status).toBe('pass');
    const gone = await inspect(psOutput(psRow('db'), psRow('api')), { wrapExec: withoutAll });
    expect(gone.check?.status).toBe('fail');

    const dotenvError =
      'failed to read /srv/panoptes/.env: line 2: unterminated quoted value "Zq9synthetic7value8example';
    const garbled = await inspect('CONTAINER ID  IMAGE  STATUS\n');
    expect(garbled.check?.status).toBe('warn');
    expect(garbled.check?.summary).toContain('could not be read');
    expect(garbled.status.exitCode).toBe(0);

    const broken = await inspect('', {
      wrapExec: (exec) => (binary, args, options) =>
        args.includes('ps') || args.includes('config')
          ? failExec(dotenvError, 1)
          : exec(binary, args, options),
    });
    expect(broken.check?.status).toBe('warn');
    expect(broken.check?.summary).toContain('Could not query Compose containers');
    expect(broken.check?.remediation).toContain('compose.local.yaml ps"');
    // Compose quotes the .env text it could not parse.
    expect(broken.doctor.checks.find((c) => c.id === 'compose-config')?.summary).toContain(
      'line 2: unterminated quoted value [REDACTED]'
    );
    expect(JSON.stringify([broken.status, broken.doctor])).not.toContain('Zq9synthetic');
  });

  it('reports not_run in doctor when no container runtime is reachable', async () => {
    const { check, status } = await inspect('', {
      wrapExec: () => () => failExec('not found', 127, 'ENOENT'),
    });
    expect(check?.status).toBe('not_run');
    expect(status.status).toBe('pass');
  });
});

describe('subcommand dispatch argv safety and env key parsing', () => {
  it('forwards every allowlisted subcommand with literal argv arrays and zero shell interpolation', () => {
    const trickyArgs = [
      '--channel',
      '$(echo should-not-run)',
      '--note',
      'a; rm -rf / && b',
      'with spaces',
    ];

    for (const [subcommand, expectedScript] of Object.entries(SUBCOMMAND_SCRIPTS)) {
      let capturedBin = '';
      let capturedArgs: string[] = [];

      const outcome = dispatchSubcommand(subcommand, trickyArgs, {
        nodeExecPath: '/usr/local/bin/node',
        scriptsDir: '/opt/panoptes/scripts',
        spawn: (bin, args) => {
          capturedBin = bin;
          capturedArgs = [...args];
          return { status: 0, errorCode: null };
        },
      });

      expect(outcome.exitCode).toBe(0);
      expect(capturedBin).toBe('/usr/local/bin/node');
      expect(capturedArgs).toEqual([
        resolve('/opt/panoptes/scripts', expectedScript),
        ...trickyArgs,
      ]);
    }
  });

  it('rejects prototype keys and unknown commands safely', async () => {
    for (const bad of ['__proto__', 'constructor', 'toString', '../setup']) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli([bad], { stdout, stderr });
      expect(code, bad).toBe(2);
      expect(stderr.text(), bad).toContain('Unknown command');
    }
  });

  it('forwards real --help invocations cleanly to underlying scripts', () => {
    const checks: Array<[string, string]> = [
      ['backup', 'pnpm backup'],
      ['restore', 'pnpm restore'],
      ['db-upgrade', 'pnpm db:upgrade'],
      ['autoupdate', 'scripts/autoupdate.mjs'],
      ['install', 'install-wizard.mjs'],
      ['sarif', 'panoptes-sarif-gate'],
      ['scan', 'panoptes scan'],
      ['dogfood', 'panoptes-dogfood'],
    ];

    for (const [subcommand, expectedText] of checks) {
      const res = spawnSync(process.execPath, [CLI_PATH, subcommand, '--help'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 20_000,
      });
      expect(res.status, subcommand).toBe(0);
      expect(res.stdout + res.stderr, subcommand).toContain(expectedText);
    }
  });

  it('extracts dotenv key names and PANOPTES_PORT without retaining secret values', () => {
    const sample = [
      '# comment line',
      'export PANOPTES_PORT="58080" # trailing comment',
      'PANOPTES_OPENROUTER_KEY_FILE=/run/secrets/openrouter_key',
      'PANOPTES_OPENROUTER_KEY=never_return_this_value',
      'INVALID KEY=ignored',
      '',
    ].join('\n');

    const keys = extractEnvKeyNames(sample);
    expect(keys).toEqual([
      'PANOPTES_PORT',
      'PANOPTES_OPENROUTER_KEY_FILE',
      'PANOPTES_OPENROUTER_KEY',
    ]);
    expect(JSON.stringify(keys)).not.toContain('never_return_this_value');
    expect(extractSafePortFromEnv(sample)).toBe(58080);
  });
});

interface MockMcpRequestRecord {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: Record<string, unknown>;
}

function startMockMcpServer(
  handler: (req: MockMcpRequestRecord) => {
    status: number;
    contentType?: string;
    headers?: Record<string, string>;
    body: unknown;
  }
): Promise<{
  baseUrl: string;
  mcpUrl: string;
  port: number;
  requests: MockMcpRequestRecord[];
  close: () => Promise<void>;
}> {
  return new Promise((resolveServer, rejectServer) => {
    const requests: MockMcpRequestRecord[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let body: Record<string, unknown>;
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {};
        }
        const record: MockMcpRequestRecord = {
          method: req.method ?? 'GET',
          url: req.url ?? '/',
          headers: req.headers,
          body,
        };
        requests.push(record);
        const outcome = handler(record);
        res.statusCode = outcome.status;
        res.setHeader('Content-Type', outcome.contentType ?? 'application/json');
        if (outcome.headers) {
          for (const [k, v] of Object.entries(outcome.headers)) {
            res.setHeader(k, v);
          }
        }
        res.end(typeof outcome.body === 'string' ? outcome.body : JSON.stringify(outcome.body));
      });
    });
    server.on('error', rejectServer);
    server.listen(0, '127.0.0.1', () => {
      openServers.push(server);
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        rejectServer(new Error('Failed to bind ephemeral mock MCP server port.'));
        return;
      }
      resolveServer({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        mcpUrl: `http://127.0.0.1:${addr.port}/mcp`,
        port: addr.port,
        requests,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

describe('panoptes mcp test (read-only live MCP probe)', () => {
  it('succeeds against an ephemeral local MCP server over JSON and SSE, reports tool breakdown, and never prints tokens', async () => {
    const secretToken = 'synthetic_mcp_bearer_token_do_not_print_987654321';
    const expectedOrigin = 'http://127.0.0.1:8090';
    let sseMode = false;

    const server = await startMockMcpServer((req) => {
      if (req.url !== '/mcp' || req.method !== 'POST') {
        return { status: 404, body: { error: 'Not found' } };
      }
      if (req.headers.authorization !== `Bearer ${secretToken}`) {
        return { status: 401, body: { error: 'Unauthorized' } };
      }
      const rpcMethod = typeof req.body.method === 'string' ? req.body.method : '';
      if (rpcMethod === 'initialize') {
        const payload = {
          jsonrpc: '2.0',
          id: 1,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: { name: 'panoptes', version: '2.4.0' },
          },
        };
        if (sseMode) {
          return {
            status: 200,
            contentType: 'text/event-stream',
            headers: { 'Mcp-Session-Id': 'sess-northwind-1' },
            body: `event: message\ndata: ${JSON.stringify(payload)}\n\n`,
          };
        }
        return { status: 200, body: payload };
      }
      if (rpcMethod === 'tools/list') {
        const payload = {
          jsonrpc: '2.0',
          id: 2,
          result: {
            tools: [
              { name: 'findings_list', annotations: { readOnlyHint: true } },
              { name: 'cases_list', annotations: { readOnlyHint: true } },
              { name: 'assets_summary', annotations: { readOnlyHint: true } },
              { name: 'cases_triage_update', annotations: { readOnlyHint: false } },
            ],
          },
        };
        if (sseMode) {
          return {
            status: 200,
            contentType: 'text/event-stream',
            body: `data: ${JSON.stringify(payload)}\n\n`,
          };
        }
        return { status: 200, body: payload };
      }
      return { status: 400, body: { error: `Unexpected method ${rpcMethod}` } };
    });

    // 1. JSON transport via PANOPTES_MCP_TOKEN and --origin + --json
    const stdout = captureStream();
    const stderr = captureStream();
    const exitCode = await runCli(
      ['mcp', 'test', '--url', server.baseUrl, '--origin', expectedOrigin, '--json'],
      {
        env: { PANOPTES_MCP_TOKEN: secretToken },
        stdout,
        stderr,
      }
    );

    expect(exitCode).toBe(0);
    expect(stderr.text()).toBe('');
    expect(stdout.text()).not.toContain(secretToken);

    const report = JSON.parse(stdout.text()) as McpTestReport;
    expect(report.command).toBe('mcp test');
    expect(report.ok).toBe(true);
    expect(report.status).toBe('pass');
    expect(report.endpoint).toBe(server.mcpUrl);
    expect(report.tokenSource).toBe('PANOPTES_MCP_TOKEN');
    expect(report.originSent).toBe(expectedOrigin);
    expect(report.server).toEqual({ name: 'panoptes', version: '2.4.0' });
    expect(report.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(report.tools).toEqual({
      total: 4,
      readOnly: 3,
      write: 1,
      unspecified: 0,
      readOnlyNames: ['assets_summary', 'cases_list', 'findings_list'],
      writeNames: ['cases_triage_update'],
      unspecifiedNames: [],
    });
    expect(report.latencyMs).toBeGreaterThanOrEqual(0);
    expect(report.steps.initialize.ok).toBe(true);
    expect(report.steps.toolsList.ok).toBe(true);

    // Strictly read-only: only initialize and tools/list were invoked (never tools/call).
    expect(server.requests.map((r) => r.body.method)).toEqual(['initialize', 'tools/list']);
    expect(server.requests[0]?.headers['mcp-protocol-version']).toBe(MCP_PROTOCOL_VERSION);
    expect(server.requests[0]?.headers.accept).toBe('application/json, text/event-stream');
    expect(server.requests[0]?.headers.origin).toBe(expectedOrigin);

    const formatted = formatMcpTestReport(report);
    expect(formatted).toContain('[PASS]');
    expect(formatted).toContain('panoptes 2.4.0');
    expect(formatted).toContain('4 total (3 read-only, 1 write)');
    expect(formatted).not.toContain(secretToken);

    // 2. SSE transport + --token-file (with trailing newline)
    sseMode = true;
    const tokenDir = makeTempDir('panoptes-mcp-token-');
    const tokenFile = join(tokenDir, 'mcp.token');
    writeFileSync(tokenFile, `${secretToken}\n`, { mode: 0o600 });
    const sseOut = captureStream();
    const sseErr = captureStream();
    const sseCode = await runCli(
      ['mcp', 'test', '--url', server.mcpUrl, '--token-file', tokenFile],
      { env: {}, stdout: sseOut, stderr: sseErr }
    );
    expect(sseCode).toBe(0);
    expect(sseErr.text()).toBe('');
    expect(sseOut.text()).toContain('Token source: token-file');
    expect(sseOut.text()).toContain('4 total (3 read-only, 1 write)');
    expect(sseOut.text()).not.toContain(secretToken);
    expect(server.requests[3]?.headers['mcp-session-id']).toBe('sess-northwind-1');
  });

  it('reports actionable 403 origin mismatch troubleshooting and never prints the secret token', async () => {
    const secretToken = 'synthetic_origin_fail_token_99887766';
    const server = await startMockMcpServer((req) => {
      if (req.headers.origin && req.headers.origin !== `http://127.0.0.1:${server.port}`) {
        return {
          status: 403,
          body: {
            error: 'forbidden',
            message: `Unexpected request origin. Echoed header Bearer ${secretToken}`,
          },
        };
      }
      return { status: 200, body: { jsonrpc: '2.0', id: 1, result: {} } };
    });

    const stdout = captureStream();
    const stderr = captureStream();
    const code = await runCli(
      [
        'mcp',
        'test',
        '--url',
        server.baseUrl,
        '--origin',
        'https://panoptes.example.com',
        '--json',
      ],
      { env: { PANOPTES_TOKEN: secretToken }, stdout, stderr }
    );

    expect(code).toBe(1);
    expect(stderr.text()).toBe('');
    expect(stdout.text()).not.toContain(secretToken);

    const report = JSON.parse(stdout.text()) as McpTestReport;
    expect(report.ok).toBe(false);
    expect(report.httpStatus).toBe(403);
    expect(report.errorKind).toBe('origin_rejected');
    expect(report.tokenSource).toBe('PANOPTES_TOKEN');
    expect(report.summary).toContain('Unexpected request origin');
    expect(report.summary).not.toContain(secretToken);
    expect(report.troubleshooting.join(' ')).toContain('PANOPTES_ACCESS_CLIENT_PORT');
    expect(report.troubleshooting.join(' ')).toContain(String(DEFAULT_MCP_PORT));
  });

  it('reports actionable 401 unauthorized troubleshooting and rejects raw --token CLI arguments', async () => {
    const secretToken = 'synthetic_unauthorized_token_55443322';
    const server = await startMockMcpServer(() => ({
      status: 401,
      body: { error: 'unauthorized', message: 'Invalid or expired bearer token.' },
    }));

    const report = await runMcpTest(
      { url: server.baseUrl },
      { env: { PANOPTES_MCP_TOKEN: secretToken } }
    );
    expect(report.ok).toBe(false);
    expect(report.exitCode).toBe(1);
    expect(report.httpStatus).toBe(401);
    expect(report.errorKind).toBe('unauthorized');
    expect(JSON.stringify(report)).not.toContain(secretToken);
    expect(report.troubleshooting.join(' ')).toContain('/tokens');
    expect(report.troubleshooting.join(' ')).toContain(String(DEFAULT_MCP_PORT));

    const human = formatMcpTestReport(report);
    expect(human).toContain('[FAIL] HTTP 401');
    expect(human).toContain('Troubleshooting:');
    expect(human).not.toContain(secretToken);

    // Explicitly reject raw --token on argv (exit 2)
    for (const badArgv of [
      ['mcp', 'test', '--url', server.baseUrl, '--token', secretToken],
      ['mcp', 'test', '--url', server.baseUrl, `--token=${secretToken}`],
      ['mcp', 'config', '--token', secretToken],
    ]) {
      const out = captureStream();
      const err = captureStream();
      const rc = await runCli(badArgv, { stdout: out, stderr: err });
      expect(rc, badArgv.join(' ')).toBe(2);
      expect(out.text()).toBe('');
      expect(err.text()).toContain('not accepted on --token');
      expect(err.text()).not.toContain(secretToken);
    }

    // Missing token fails cleanly with exit 2 and actionable recovery guidance
    const noTokErr = captureStream();
    const noTokCode = await runCli(['mcp', 'test', '--url', server.baseUrl], {
      env: {},
      stdout: captureStream(),
      stderr: noTokErr,
    });
    expect(noTokCode).toBe(2);
    expect(noTokErr.text()).toContain('No bearer token supplied');
    expect(noTokErr.text()).toContain('/tokens');

    // Positional URL argument works identically to --url and rejects duplicate URL inputs
    const posOut = captureStream();
    const posErr = captureStream();
    const posCode = await runCli(['mcp', 'test', server.mcpUrl, '--json'], {
      env: { PANOPTES_MCP_TOKEN: secretToken },
      stdout: posOut,
      stderr: posErr,
    });
    expect(posCode).toBe(1);
    expect(posErr.text()).toBe('');
    expect(posOut.text()).not.toContain(secretToken);
    const posReport = JSON.parse(posOut.text()) as McpTestReport;
    expect(posReport.endpoint).toBe(server.mcpUrl);
    expect(posReport.httpStatus).toBe(401);
    expect(posReport.troubleshooting.join(' ')).toContain('replacement');

    const dupUrlErr = captureStream();
    const dupUrlCode = await runCli(
      ['mcp', 'test', server.mcpUrl, '--url', server.baseUrl, '--json'],
      { env: { PANOPTES_MCP_TOKEN: secretToken }, stdout: captureStream(), stderr: dupUrlErr }
    );
    expect(dupUrlCode).toBe(2);
    expect(dupUrlErr.text()).toContain('at most one MCP URL');
  });
});

describe('panoptes mcp config topologies and secret-store guidance', () => {
  it('supports local, tailscale, kubernetes, and ssh topologies with default dual-listener port 8090 and OS secret-store recipes', async () => {
    expect(DEFAULT_MCP_PORT).toBe(8090);
    expect(SUPPORTED_MCP_TOPOLOGIES).toEqual(['local', 'tailscale', 'kubernetes', 'ssh']);

    const expectedEndpoints: Record<string, string> = {
      local: 'http://127.0.0.1:8090/mcp',
      tailscale: 'http://<tailscale-ip>:8090/mcp',
      kubernetes: 'http://panoptes-api.<namespace>.svc.cluster.local:8090/mcp',
      ssh: 'http://127.0.0.1:8090/mcp',
    };

    for (const topology of SUPPORTED_MCP_TOPOLOGIES) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runCli(
        [
          'mcp',
          'config',
          '--topology',
          topology,
          '--public-url',
          'https://desk.northwind.example',
          '--format',
          'json',
        ],
        { env: {}, stdout, stderr }
      );
      expect(code, topology).toBe(0);
      expect(stderr.text(), topology).toBe('');
      const parsed = JSON.parse(stdout.text()) as {
        topology: string;
        publicUrl: string;
        privateClientPort: number;
        endpoint: string;
        tunnelCommand: string | null;
        placeholder: string;
        secretStores: Array<{ id: string; label: string; commands: string[] }>;
      };
      expect(parsed.topology).toBe(topology);
      expect(parsed.publicUrl).toBe('https://desk.northwind.example');
      expect(parsed.privateClientPort).toBe(8090);
      expect(parsed.endpoint).toBe(expectedEndpoints[topology]);
      expect(parsed.placeholder).toBe(MCP_TOKEN_PLACEHOLDER);
      expect(parsed.secretStores.map((s) => s.id)).toEqual([
        'keychain',
        'secret-tool',
        'onepassword',
        'env-file',
      ]);
      if (topology === 'ssh') {
        expect(parsed.tunnelCommand).toContain('127.0.0.1:8090:127.0.0.1:8090');
      } else {
        expect(parsed.tunnelCommand).toBeNull();
      }
    }

    // Claude and Codex text formats include public-vs-private port distinction and OS secret-store commands
    const claudeSsh = renderMcpConfig({
      topology: 'ssh',
      port: 8090,
      format: 'claude',
      publicUrl: 'https://desk.northwind.example',
    });
    expect(claudeSsh).toContain('Public browser URL:  https://desk.northwind.example');
    expect(claudeSsh).toContain('Private client port: 8090');
    expect(claudeSsh).toContain('ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no');
    expect(claudeSsh).toContain('security find-generic-password');
    expect(claudeSsh).toContain('secret-tool lookup');
    expect(claudeSsh).toContain("op read 'op://Security/Panoptes MCP/token'");
    expect(claudeSsh).toContain('chmod 600 ~/.config/panoptes/mcp.env');
    expect(claudeSsh).toContain(MCP_TOKEN_PLACEHOLDER);

    const codexK8s = renderMcpConfig({
      topology: 'kubernetes',
      port: 58081,
      format: 'codex',
    });
    expect(codexK8s).toContain('http://panoptes-api.<namespace>.svc.cluster.local:58081/mcp');
    expect(codexK8s).toContain('bearer_token_env_var = "PANOPTES_MCP_TOKEN"');
    expect(codexK8s).toContain('secret-tool lookup');

    // Invalid topology exits 2
    const badTopoErr = captureStream();
    expect(
      await runCli(['mcp', 'config', '--topology', 'ftp'], {
        stdout: captureStream(),
        stderr: badTopoErr,
      })
    ).toBe(2);
    expect(badTopoErr.text()).toContain('Unsupported --topology');
  });
});

describe('panoptes fix-preview (offline deterministic remediation playbook)', () => {
  it('renders grouped Markdown and JSON remediation playbooks from SARIF 2.1.0 preserving all affected paths', async () => {
    expect(SUPPORTED_FIX_PREVIEW_FORMATS).toEqual(['markdown', 'json']);

    const dir = makeTempDir('panoptes-fix-preview-');
    const sarifPath = join(dir, 'northwind-scan.sarif');
    const sarifDoc = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Panoptes',
              version: '1.0.0',
              rules: [
                {
                  id: 'osv:GHSA-35jh-r3h4-6jhm',
                  shortDescription: { text: 'GHSA-35jh-r3h4-6jhm in lodash@4.17.20' },
                },
                {
                  id: 'pqc:tls_1_2_classical',
                  shortDescription: { text: 'TLS 1.2 classical-only listener' },
                },
                {
                  id: 'gitleaks:github-pat',
                  shortDescription: { text: 'Exposed GitHub personal access token' },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'osv:GHSA-35jh-r3h4-6jhm',
              level: 'error',
              message: { text: 'Command injection in npm lodash@4.17.20' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'apps/api/pnpm-lock.yaml' },
                    region: { startLine: 1 },
                  },
                },
              ],
              properties: {
                severity: 'high',
                package: 'lodash',
                package_version: '4.17.20',
                fixed_version: '4.17.21',
                ecosystem: 'npm',
              },
            },
            {
              ruleId: 'osv:GHSA-35jh-r3h4-6jhm',
              level: 'error',
              message: { text: 'Command injection in npm lodash@4.17.20' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'services/ledger/package-lock.json' },
                    region: { startLine: 1 },
                  },
                },
              ],
              properties: {
                severity: 'high',
                package: 'lodash',
                package_version: '4.17.20',
                fixed_version: '4.17.21',
                ecosystem: 'npm',
              },
            },
            {
              ruleId: 'pqc:tls_1_2_classical',
              level: 'warning',
              message: { text: 'Classical TLS 1.2 configured without hybrid PQC KEX' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'deploy/nginx.conf' },
                    region: { startLine: 27 },
                  },
                },
              ],
              properties: { severity: 'medium' },
            },
            {
              ruleId: 'gitleaks:github-pat',
              level: 'error',
              message: { text: 'Secret detected in deploy script' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'scripts/deploy.env' },
                    region: { startLine: 4 },
                  },
                },
              ],
              properties: { severity: 'critical' },
            },
          ],
        },
      ],
    };
    writeFileSync(sarifPath, JSON.stringify(sarifDoc, null, 2), 'utf8');

    // 1. Default Markdown mode
    const mdOut = captureStream();
    const mdErr = captureStream();
    const mdCode = await runCli(['fix-preview', '--sarif', sarifPath], {
      stdout: mdOut,
      stderr: mdErr,
    });
    expect(mdCode).toBe(0);
    expect(mdErr.text()).toBe('');
    const markdown = mdOut.text();
    expect(markdown).toContain('# Panoptes Deterministic Remediation Playbook');
    expect(markdown).toContain('Read-only advisory:');
    expect(markdown).toContain('apps/api/pnpm-lock.yaml');
    expect(markdown).toContain('services/ledger/package-lock.json');
    expect(markdown).toContain('pnpm up lodash@4.17.21');
    expect(markdown).toContain('npm install lodash@4.17.21');
    expect(markdown).toContain('X25519MLKEM768');
    expect(markdown).toContain('[SAFE DROP-IN]');
    expect(markdown).toContain('[REQUIRES MIGRATION TESTING]');
    expect(markdown).toContain('Manual verification required');
    for (let i = 0; i < markdown.length; i += 1) {
      expect(markdown.charCodeAt(i)).toBeLessThanOrEqual(127);
    }

    // 2. JSON mode via --format json
    const jsonOut = captureStream();
    const jsonErr = captureStream();
    const jsonCode = await runCli(['fix-preview', '--sarif', sarifPath, '--format', 'json'], {
      stdout: jsonOut,
      stderr: jsonErr,
    });
    expect(jsonCode).toBe(0);
    expect(jsonErr.text()).toBe('');
    const report = JSON.parse(jsonOut.text()) as FixPreviewReport;
    expect(report.command).toBe('fix-preview');
    expect(report.advisoryOnly).toBe(true);
    expect(report.inputFormat).toBe('sarif');
    expect(report.plan.total_findings).toBe(4);
    expect(report.plan.group_count).toBe(3);
    expect(report.plan.shared_fix_group_count).toBe(1);
    expect(report.plan.affected_path_count).toBe(4);

    const depGroup = report.plan.groups.find((g) => g.recipe.category === 'dependency');
    expect(depGroup?.finding_count).toBe(2);
    expect(depGroup?.affected_paths).toEqual([
      'apps/api/pnpm-lock.yaml',
      'services/ledger/package-lock.json',
    ]);
    const secretGroup = report.plan.groups.find((g) => g.recipe.category === 'secrets');
    expect(secretGroup?.recipe.auto_closable_after_fix).toBe(false);

    // 3. Direct standalone Node.js execution (zero tsx required)
    const directRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'fix-preview', '--sarif', sarifPath, '--format', 'json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 }
    );
    expect(directRes.status).toBe(0);
    expect(directRes.stderr).toBe('');
    const directParsed = JSON.parse(directRes.stdout) as FixPreviewReport;
    expect(directParsed.plan.total_findings).toBe(4);
  });

  it('supports --json <findings.json> input in Markdown and JSON modes and rejects invalid usage with exit 2', async () => {
    const dir = makeTempDir('panoptes-fix-preview-json-');
    const jsonPath = join(dir, 'findings.json');
    writeFileSync(
      jsonPath,
      JSON.stringify({
        findings: [
          {
            rule_id: 'attack-delta:pg-rls-disabled',
            severity: 'high',
            path: 'db/migrations/0004_ledger.sql',
            start_line: 12,
          },
          {
            rule_id: 'mcp-launcher-unpinned-package',
            severity: 'high',
            path: '.mcp.json',
            start_line: 6,
          },
        ],
      }),
      'utf8'
    );

    const report = await runFixPreview({ jsonInput: jsonPath });
    expect(report.inputFormat).toBe('json');
    expect(report.plan.total_findings).toBe(2);
    expect(report.plan.group_count).toBe(2);

    const formatted = await formatFixPreviewReport(report);
    expect(formatted).toContain('ENABLE ROW LEVEL SECURITY');
    expect(formatted).toContain('@example/mcp-docs@1.4.2');

    const cliOut = captureStream();
    const cliErr = captureStream();
    const code = await runCli(['fix-preview', '--json', jsonPath, '--format', 'json'], {
      stdout: cliOut,
      stderr: cliErr,
    });
    expect(code).toBe(0);
    expect(cliErr.text()).toBe('');
    const parsed = JSON.parse(cliOut.text()) as FixPreviewReport;
    expect(parsed.inputFormat).toBe('json');
    expect(parsed.plan.group_count).toBe(2);

    // Usage errors return exit 2 cleanly without stack traces.
    const missingErr = captureStream();
    expect(await runCli(['fix-preview'], { stdout: captureStream(), stderr: missingErr })).toBe(2);
    expect(missingErr.text()).toContain('--sarif <file> or --json <findings.json>');

    const bothErr = captureStream();
    expect(
      await runCli(['fix-preview', '--sarif', jsonPath, '--json', jsonPath], {
        stdout: captureStream(),
        stderr: bothErr,
      })
    ).toBe(2);
    expect(bothErr.text()).toContain('not both');

    const badFmtErr = captureStream();
    expect(
      await runCli(['fix-preview', '--json', jsonPath, '--format', 'xml'], {
        stdout: captureStream(),
        stderr: badFmtErr,
      })
    ).toBe(2);
    expect(badFmtErr.text()).toContain('Unsupported --format');

    const invalidSarifErr = captureStream();
    expect(
      await runCli(['fix-preview', '--sarif', jsonPath], {
        stdout: captureStream(),
        stderr: invalidSarifErr,
      })
    ).toBe(2);
    expect(invalidSarifErr.text()).toContain('Invalid SARIF input');
  });
});

describe('panoptes vex import and vex list', () => {
  it('validates OpenVEX and CycloneDX VEX files offline (--dry-run and standalone Node.js) with zero network calls', async () => {
    const dir = makeTempDir('panoptes-vex-cli-');
    const vexPath = join(dir, 'advisory.openvex.json');
    const openVexDoc = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://northwind.example/vex/cli-1',
      author: 'Northwind Security',
      timestamp: '2026-12-20T10:00:00Z',
      statements: [
        {
          vulnerability: { name: 'CVE-2026-1001' },
          products: ['pkg:npm/acme-xml@2.1.0'],
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    };
    writeFileSync(vexPath, JSON.stringify(openVexDoc, null, 2), 'utf8');

    const neverFetch: typeof fetch = () => {
      throw new Error('Network should not be called during --dry-run');
    };

    const out = captureStream();
    const err = captureStream();
    const code = await runCli(['vex', 'import', vexPath, '--dry-run', '--json'], {
      stdout: out,
      stderr: err,
      fetch: neverFetch,
      env: {
        PANOPTES_URL: 'http://127.0.0.1:58080',
        PANOPTES_TOKEN: 'panoptes_test_secret_123456',
      },
    });
    expect(code).toBe(0);
    expect(err.text()).toBe('');
    const parsed = JSON.parse(out.text()) as {
      mode: string;
      format: string;
      statement_count: number;
      advisory_note: string;
    };
    expect(parsed.mode).toBe('dry-run');
    expect(parsed.format).toBe('openvex');
    expect(parsed.statement_count).toBe(1);
    expect(parsed.advisory_note).toContain('never auto-close findings');

    // Direct standalone Node.js invocation without tsx
    const directRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'vex', 'import', vexPath, '--dry-run'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 }
    );
    expect(directRes.status).toBe(0);
    expect(directRes.stderr).toBe('');
    expect(directRes.stdout).toContain('offline validation (dry-run)');
    expect(directRes.stdout).toContain('never auto-close findings');

    // Invalid VEX fails locally with exit 2 and never calls fetch
    const badPath = join(dir, 'invalid.vex.json');
    writeFileSync(
      badPath,
      JSON.stringify({
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': 'https://northwind.example/vex/bad',
        author: 'Northwind Security',
        timestamp: '2026-12-20T10:00:00Z',
        statements: [
          {
            vulnerability: 'CVE-2026-1001',
            products: ['pkg:npm/acme@1.0.0'],
            status: 'not_affected',
          },
        ],
      }),
      'utf8'
    );
    const badErr = captureStream();
    expect(
      await runCli(['vex', 'import', badPath, '--url', 'http://127.0.0.1:58080'], {
        stdout: captureStream(),
        stderr: badErr,
        fetch: neverFetch,
        env: { PANOPTES_TOKEN: 'panoptes_test_secret_123456' },
      })
    ).toBe(2);
    expect(badErr.text()).toContain('requires either justification or impact_statement');
  });

  it('uploads validated VEX to vex.import and queries vex.list with scrubbed secrets and rejects --token', async () => {
    const dir = makeTempDir('panoptes-vex-remote-');
    const vexPath = join(dir, 'cdx.vex.json');
    writeFileSync(
      vexPath,
      JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
        metadata: {
          timestamp: '2026-12-20T12:00:00Z',
          authors: [{ name: 'Acme Security' }],
        },
        vulnerabilities: [
          {
            id: 'CVE-2026-2002',
            analysis: { state: 'exploitable' },
            affects: [{ ref: 'pkg:npm/acme@1.0.0' }],
          },
        ],
      }),
      'utf8'
    );

    const secretToken = 'panoptes_12345678_abcdefghijklmnopqrstuvwxyz123456';
    const requests: Array<{ url: string; body: string; auth: string | null }> = [];
    const mockFetch: typeof fetch = (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);
      requests.push({
        url,
        body: typeof init?.body === 'string' ? init.body : '',
        auth: headers.get('authorization'),
      });
      if (url.endsWith('/api/v1/capabilities/vex.import')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              result: {
                format: 'cyclonedx',
                document_id: {
                  untrusted: true,
                  text: 'urn:uuid:11111111-2222-4333-8444-555555555555',
                },
                imported: 1,
                skipped_duplicates: 0,
                matched_findings_count: 2,
                matched_finding_ids: [
                  '11111111-1111-4111-8111-111111111111',
                  '22222222-2222-4222-8222-222222222222',
                ],
                advisory_note:
                  'Vendor VEX statements are advisory provenance and never auto-close findings; verify locally before triaging.',
                statements: [],
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            result: {
              items: [
                {
                  id: '33333333-3333-4333-8333-333333333333',
                  format: 'cyclonedx',
                  vuln_id: 'CVE-2026-2002',
                  status: 'affected',
                  author: { untrusted: true, text: 'Acme Security' },
                  product_id: { untrusted: true, text: 'pkg:npm/acme@1.0.0' },
                  matched_findings_count: 2,
                  revoked_at: null,
                },
              ],
              next_cursor: null,
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
      );
    };

    const impOut = captureStream();
    const impErr = captureStream();
    expect(
      await runCli(['vex', 'import', vexPath, '--url', 'http://127.0.0.1:58080'], {
        stdout: impOut,
        stderr: impErr,
        fetch: mockFetch,
        env: { PANOPTES_TOKEN: secretToken },
      })
    ).toBe(0);
    expect(impErr.text()).toBe('');
    expect(impOut.text()).toContain('Imported:    1 new, 0 duplicate(s) skipped');
    expect(impOut.text()).toContain('Correlated:  2 active finding(s)');
    expect(impOut.text()).not.toContain(secretToken);

    const listOut = captureStream();
    const listErr = captureStream();
    expect(
      await runCli(
        [
          'vex',
          'list',
          '--url',
          'http://127.0.0.1:58080',
          '--vuln-id',
          'CVE-2026-2002',
          '--limit',
          '10',
        ],
        {
          stdout: listOut,
          stderr: listErr,
          fetch: mockFetch,
          env: { PANOPTES_TOKEN: secretToken },
        }
      )
    ).toBe(0);
    expect(listErr.text()).toBe('');
    expect(listOut.text()).toContain('CVE-2026-2002 | affected | cyclonedx | active findings: 2');
    expect(listOut.text()).not.toContain(secretToken);

    expect(requests).toHaveLength(2);
    expect(requests[0]?.url).toBe('http://127.0.0.1:58080/api/v1/capabilities/vex.import');
    expect(requests[0]?.auth).toBe(`Bearer ${secretToken}`);
    expect(requests[1]?.url).toBe('http://127.0.0.1:58080/api/v1/capabilities/vex.list');
    expect(JSON.parse(requests[1]!.body)).toEqual({ vuln_id: 'CVE-2026-2002', limit: 10 });

    // Refuses raw --token on argv
    const tokenErr = captureStream();
    expect(
      await runCli(['vex', 'list', '--url', 'http://127.0.0.1:58080', '--token', 'raw'], {
        stdout: captureStream(),
        stderr: tokenErr,
      })
    ).toBe(2);
    expect(tokenErr.text()).toContain('not accepted on --token');
  });
});

describe('panoptes waf-suggest (offline deterministic temporary WAF mitigations)', () => {
  it('renders pure-ASCII Markdown and JSON temporary WAF rules from SARIF with honest Not Applicable reasons and mandatory follow-ups', async () => {
    expect(SUPPORTED_WAF_SUGGEST_FORMATS).toEqual(['markdown', 'json']);
    expect(SUPPORTED_WAF_SUGGEST_PROVIDERS).toEqual([
      'all',
      'cloudflare',
      'aws_waf',
      'modsecurity',
      'nginx',
      'cloud_armor',
      'fastly',
      'envoy',
    ]);

    const dir = makeTempDir('panoptes-waf-suggest-sarif-');
    const sarifPath = join(dir, 'northwind-web.sarif');
    const sarifDoc = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'OpenGrep',
              version: '1.0.0',
              rules: [
                {
                  id: 'opengrep:sql-injection',
                  shortDescription: {
                    text: 'SQL injection via order_id parameter on POST /api/v1/orders',
                  },
                },
                {
                  id: 'gitleaks:generic-api-key',
                  shortDescription: { text: 'Committed API token in deploy script' },
                },
                {
                  id: 'pqc:rsa-2048-signing',
                  shortDescription: { text: 'RSA-2048 long-lived receipt signing key' },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'opengrep:sql-injection',
              level: 'error',
              message: {
                text: 'User-controlled query parameter order_id concatenated into SQL on POST /api/v1/orders at api.acme.example.',
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'apps/ledger-api/src/routes/orders.ts' },
                    region: { startLine: 44 },
                  },
                },
              ],
              properties: {
                severity: 'critical',
                hostname: 'api.acme.example',
                route: '/api/v1/orders',
                method: 'POST',
                parameter: 'order_id',
              },
            },
            {
              ruleId: 'gitleaks:generic-api-key',
              level: 'error',
              message: { text: 'Hardcoded secret committed in scripts/local-settlement.sh' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'scripts/local-settlement.sh' },
                    region: { startLine: 19 },
                  },
                },
              ],
              properties: { severity: 'critical' },
            },
            {
              ruleId: 'pqc:rsa-2048-signing',
              level: 'warning',
              message: {
                text: 'Classical RSA-2048 signing key used for archival ledger receipts.',
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/crypto/receipt-signer.ts' },
                    region: { startLine: 42 },
                  },
                },
              ],
              properties: { severity: 'high' },
            },
          ],
        },
      ],
    };
    writeFileSync(sarifPath, JSON.stringify(sarifDoc, null, 2), 'utf8');

    const neverFetch: typeof fetch = () => {
      throw new Error('panoptes waf-suggest must never perform network calls');
    };

    // 1. Default Markdown mode across all 5 native providers
    const mdOut = captureStream();
    const mdErr = captureStream();
    const mdCode = await runCli(['waf-suggest', '--sarif', sarifPath], {
      stdout: mdOut,
      stderr: mdErr,
      fetch: neverFetch,
    });
    expect(mdCode).toBe(0);
    expect(mdErr.text()).toBe('');
    const markdown = mdOut.text();
    expect(markdown).toContain('# Panoptes Temporary WAF Mitigation Suggestions');
    expect(markdown).toContain('Temporary Mitigation Only (Not a Remediation):');
    expect(markdown).toContain('Not Applicable (non-HTTP / unsuitable for WAF):** 2');
    expect(markdown).toContain('Mandatory Root-Cause Remediation Follow-Ups:** 3');
    expect(markdown).toContain('Audit-First Rule');
    expect(markdown).toContain('Enforce Rule');
    expect(markdown).toContain('False-Positive Risk:');
    expect(markdown).toContain('Coverage Gaps:');
    expect(markdown).toContain('Bounded TTL:');
    expect(markdown).toContain('Mandatory Root-Cause Remediation Follow-Up');
    expect(markdown).toContain('gitleaks:generic-api-key');
    expect(markdown).toContain('pqc:rsa-2048-signing');
    for (const provider of [
      'cloudflare',
      'aws_waf',
      'modsecurity',
      'nginx',
      'cloud_armor',
      'fastly',
      'envoy',
    ]) {
      expect(markdown).toContain(`(\`${provider}\`)`);
    }
    for (let i = 0; i < markdown.length; i += 1) {
      const code = markdown.charCodeAt(i);
      expect(code === 0x0a || (code >= 0x20 && code <= 0x7e)).toBe(true);
    }

    // 2. JSON mode with --provider cloudflare filter
    const jsonOut = captureStream();
    const jsonErr = captureStream();
    const jsonCode = await runCli(
      ['waf-suggest', '--sarif', sarifPath, '--provider', 'cloudflare', '--format', 'json'],
      { stdout: jsonOut, stderr: jsonErr, fetch: neverFetch }
    );
    expect(jsonCode).toBe(0);
    expect(jsonErr.text()).toBe('');
    const report = JSON.parse(jsonOut.text()) as WafSuggestReport;
    expect(report.command).toBe('waf-suggest');
    expect(report.classification).toBe('temporary_mitigation');
    expect(report.is_remediation).toBe(false);
    expect(report.remediation_required).toBe(true);
    expect(report.advisoryOnly).toBe(true);
    expect(report.inputFormat).toBe('sarif');
    expect(report.provider).toBe('cloudflare');
    expect(report.summary).toEqual({
      total_findings: 3,
      waf_applicable_count: 1,
      not_applicable_count: 2,
      total_rules: 1,
      followup_count: 3,
    });
    expect(report.not_applicable_reasons).toHaveLength(2);
    const sqliItem = report.items.find((i) => i.finding.rule_id === 'opengrep:sql-injection');
    expect(sqliItem?.suggestion.waf_applicable).toBe(true);
    expect(sqliItem?.suggestion.rules).toHaveLength(1);
    expect(sqliItem?.suggestion.rules[0]?.provider).toBe('cloudflare');
    expect(sqliItem?.suggestion.recommended_followup.waf_cleanup_required).toBe(true);
    for (const item of report.items) {
      expect(item.suggestion.recommended_followup.title.length).toBeGreaterThan(0);
      expect(item.suggestion.recommended_followup.fix_plan.length).toBeGreaterThan(0);
    }

    // 3. Standalone Node.js invocation without Vitest/tsx CLI wrapper
    const directRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'waf-suggest', '--sarif', sarifPath, '--provider', 'nginx', '--format', 'json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 }
    );
    expect(directRes.status, directRes.stderr).toBe(0);
    expect(directRes.stderr).toBe('');
    const directParsed = JSON.parse(directRes.stdout) as WafSuggestReport;
    expect(directParsed.provider).toBe('nginx');
    expect(directParsed.summary.total_rules).toBe(1);
    expect(directParsed.items[0]?.suggestion.rules[0]?.provider).toBe('nginx');
  });

  it('supports --json <findings.json>, --help, provider filters, and rejects --token and invalid options with exit 2', async () => {
    const dir = makeTempDir('panoptes-waf-suggest-json-');
    const jsonPath = join(dir, 'findings.json');
    writeFileSync(
      jsonPath,
      JSON.stringify({
        findings: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            rule_id: 'opengrep:panoptes-ts-ssrf',
            source: 'scanner',
            severity: 'critical',
            title: 'Unvalidated settlement callback URL reaches outbound fetch',
            description:
              'POST /v1/webhooks/dispatch accepts arbitrary callback URL on api.acme.example',
            location: {
              hostname: 'api.acme.example',
              route: '/v1/webhooks/dispatch',
              method: 'POST',
              parameter: 'callback',
              path: 'src/webhooks/dispatch.ts',
            },
          },
          {
            rule_id: 'zizmor:unpinned-uses',
            source: 'scanner',
            severity: 'high',
            title: 'GitHub Actions workflow uses mutable tag',
            location: { path: '.github/workflows/deploy.yml' },
          },
        ],
      }),
      'utf8'
    );

    const report = await runWafSuggest({ jsonInput: jsonPath, provider: 'aws_waf' });
    expect(report.inputFormat).toBe('json');
    expect(report.provider).toBe('aws_waf');
    expect(report.summary.waf_applicable_count).toBe(1);
    expect(report.summary.not_applicable_count).toBe(1);
    expect(report.summary.total_rules).toBe(1);
    expect(report.items[0]?.suggestion.rules[0]?.provider).toBe('aws_waf');

    const rendered = formatWafSuggestReport(report);
    expect(rendered).toContain('AWS WAFv2');
    expect(rendered).toContain('Temporary Mitigation Only (Not a Remediation):');
    expect(rendered).toContain('zizmor:unpinned-uses');
    expect(rendered).toContain('Mandatory Root-Cause Remediation Follow-Up');

    // --help exits 0 and prints usage mentioning waf-suggest
    const helpOut = captureStream();
    expect(
      await runCli(['waf-suggest', '--help'], { stdout: helpOut, stderr: captureStream() })
    ).toBe(0);
    expect(helpOut.text()).toContain('waf-suggest');

    // --token and --token=... are rejected with CliUsageError (exit 2)
    for (const badTokenArgv of [
      ['waf-suggest', '--json', jsonPath, '--token', 'panoptes_secret_value'],
      ['waf-suggest', '--json', jsonPath, '--token=panoptes_secret_value'],
    ]) {
      const tokErr = captureStream();
      expect(await runCli(badTokenArgv, { stdout: captureStream(), stderr: tokErr })).toBe(2);
      expect(tokErr.text()).toContain('not accepted on --token');
      expect(tokErr.text()).not.toContain('panoptes_secret_value');
    }

    // Invalid usage errors exit 2 cleanly
    const missingErr = captureStream();
    expect(await runCli(['waf-suggest'], { stdout: captureStream(), stderr: missingErr })).toBe(2);
    expect(missingErr.text()).toContain('--sarif <file> or --json <findings.json>');

    const bothErr = captureStream();
    expect(
      await runCli(['waf-suggest', '--sarif', jsonPath, '--json', jsonPath], {
        stdout: captureStream(),
        stderr: bothErr,
      })
    ).toBe(2);
    expect(bothErr.text()).toContain('not both');

    const badProviderErr = captureStream();
    expect(
      await runCli(['waf-suggest', '--json', jsonPath, '--provider', 'akamai'], {
        stdout: captureStream(),
        stderr: badProviderErr,
      })
    ).toBe(2);
    expect(badProviderErr.text()).toContain('Unsupported --provider');

    const badFormatErr = captureStream();
    expect(
      await runCli(['waf-suggest', '--json', jsonPath, '--format', 'yaml'], {
        stdout: captureStream(),
        stderr: badFormatErr,
      })
    ).toBe(2);
    expect(badFormatErr.text()).toContain('Unsupported --format');

    // Supports fastly & envoy providers plus --ticket copyable remediation ticket Markdown
    for (const v2Provider of ['fastly', 'envoy'] as const) {
      const ticketOut = captureStream();
      const ticketErr = captureStream();
      expect(
        await runCli(
          [
            'waf-suggest',
            '--json',
            jsonPath,
            '--provider',
            v2Provider,
            '--ticket',
            '--tracker',
            'github',
          ],
          { stdout: ticketOut, stderr: ticketErr }
        )
      ).toBe(0);
      expect(ticketErr.text()).toBe('');
      const md = ticketOut.text();
      expect(md).toContain(`(\`${v2Provider}\`)`);
      expect(md).toContain('#### Copyable Root-Cause Remediation Ticket Markdown');
      expect(md).toContain('# [Security Remediation]');
      expect(md).toContain('Post-Fix WAF Retirement Checklist');
    }

    const ticketJsonOut = captureStream();
    expect(
      await runCli(
        ['waf-suggest', '--json', jsonPath, '--provider', 'fastly', '--ticket', '--format', 'json'],
        { stdout: ticketJsonOut, stderr: captureStream() }
      )
    ).toBe(0);
    const ticketReport = JSON.parse(ticketJsonOut.text()) as WafSuggestReport;
    expect(ticketReport.includeTicket).toBe(true);
    expect(ticketReport.provider).toBe('fastly');
    expect(ticketReport.items[0]?.ticket_markdown).toContain('# [Security Remediation]');
  });

  it('normalizes SARIF numeric security-severity scores, standard SARIF levels, and named severities in both waf-suggest and waf-simulate', async () => {
    const dir = makeTempDir('panoptes-waf-sarif-severity-');
    const sarifPath = join(dir, 'severity-matrix.sarif');
    const sarifDoc = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'CodeQL',
              version: '2.18.0',
              rules: [
                {
                  id: 'rule-score-9.8',
                  shortDescription: { text: 'SQLi numeric 9.8' },
                  properties: { 'security-severity': '9.8' },
                },
                {
                  id: 'rule-score-7.0',
                  shortDescription: { text: 'SQLi numeric 7.0' },
                  properties: { 'security-severity': '7.0' },
                },
                {
                  id: 'rule-score-4.0',
                  shortDescription: { text: 'XSS numeric 4.0' },
                  properties: { 'security-severity': '4.0' },
                },
                {
                  id: 'rule-score-2.5',
                  shortDescription: { text: 'Open redirect numeric 2.5' },
                  properties: { 'security-severity': '2.5' },
                },
                {
                  id: 'rule-score-0',
                  shortDescription: { text: 'Info numeric 0.0' },
                  properties: { 'security-severity': '0.0' },
                },
                {
                  id: 'rule-num-prop',
                  shortDescription: { text: 'SQLi numeric number prop' },
                },
                {
                  id: 'rule-level-error',
                  shortDescription: { text: 'SQLi SARIF error level' },
                },
                {
                  id: 'rule-level-warning',
                  shortDescription: { text: 'SQLi SARIF warning level' },
                },
                {
                  id: 'rule-level-note',
                  shortDescription: { text: 'SQLi SARIF note level' },
                },
                {
                  id: 'rule-level-none',
                  shortDescription: { text: 'SQLi SARIF none level' },
                },
                {
                  id: 'rule-named-critical',
                  shortDescription: { text: 'SQLi explicit critical' },
                },
                {
                  id: 'rule-named-info',
                  shortDescription: { text: 'SQLi explicit info' },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'rule-score-9.8',
              level: 'warning',
              message: {
                text: 'SQL injection on POST /api/v1/orders at api.acme.example via order_id',
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/orders.ts' },
                    region: { startLine: 10 },
                  },
                },
              ],
              properties: {
                hostname: 'api.acme.example',
                route: '/api/v1/orders',
                method: 'POST',
                parameter: 'order_id',
              },
            },
            {
              ruleId: 'rule-score-7.0',
              level: 'note',
              message: {
                text: 'SQL injection on POST /api/v1/invoices at api.acme.example via inv_id',
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/invoices.ts' },
                    region: { startLine: 20 },
                  },
                },
              ],
              properties: {
                hostname: 'api.acme.example',
                route: '/api/v1/invoices',
                method: 'POST',
                parameter: 'inv_id',
              },
            },
            {
              ruleId: 'rule-score-4.0',
              level: 'error',
              message: {
                text: 'Reflected XSS on GET /api/v1/search at api.acme.example via q',
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/search.ts' },
                    region: { startLine: 30 },
                  },
                },
              ],
              properties: {
                hostname: 'api.acme.example',
                route: '/api/v1/search',
                method: 'GET',
                parameter: 'q',
              },
            },
            {
              ruleId: 'rule-score-2.5',
              level: 'error',
              message: { text: 'Low numeric severity finding' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/redirect.ts' },
                    region: { startLine: 40 },
                  },
                },
              ],
            },
            {
              ruleId: 'rule-score-0',
              level: 'warning',
              message: { text: 'Zero numeric severity finding' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/info.ts' },
                    region: { startLine: 50 },
                  },
                },
              ],
            },
            {
              ruleId: 'rule-num-prop',
              level: 'warning',
              message: { text: 'Numeric JSON number security-severity 9.5' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/num.ts' },
                    region: { startLine: 55 },
                  },
                },
              ],
              properties: { 'security-severity': 9.5 },
            },
            {
              ruleId: 'rule-level-error',
              level: 'error',
              message: { text: 'SQL injection with SARIF error level only' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/err.ts' },
                    region: { startLine: 60 },
                  },
                },
              ],
              properties: {
                hostname: 'api.acme.example',
                route: '/api/v1/err',
                method: 'POST',
                parameter: 'id',
              },
            },
            {
              ruleId: 'rule-level-warning',
              level: 'warning',
              message: { text: 'Finding with SARIF warning level only' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/warn.ts' },
                    region: { startLine: 70 },
                  },
                },
              ],
            },
            {
              ruleId: 'rule-level-note',
              level: 'note',
              message: { text: 'Finding with SARIF note level only' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/note.ts' },
                    region: { startLine: 80 },
                  },
                },
              ],
            },
            {
              ruleId: 'rule-level-none',
              level: 'none',
              message: { text: 'Finding with SARIF none level only' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/none.ts' },
                    region: { startLine: 90 },
                  },
                },
              ],
            },
            {
              ruleId: 'rule-named-critical',
              level: 'warning',
              message: { text: 'Finding with explicit named critical severity' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/crit.ts' },
                    region: { startLine: 100 },
                  },
                },
              ],
              properties: { severity: 'CRITICAL' },
            },
            {
              ruleId: 'rule-named-info',
              level: 'error',
              message: { text: 'Finding with explicit named info severity' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/routes/named-info.ts' },
                    region: { startLine: 110 },
                  },
                },
              ],
              properties: { severity: 'info' },
            },
          ],
        },
      ],
    };
    writeFileSync(sarifPath, JSON.stringify(sarifDoc, null, 2), 'utf8');

    const expectedByRule: Record<string, string> = {
      'rule-score-9.8': 'critical',
      'rule-score-7.0': 'high',
      'rule-score-4.0': 'medium',
      'rule-score-2.5': 'low',
      'rule-score-0': 'info',
      'rule-num-prop': 'critical',
      'rule-level-error': 'high',
      'rule-level-warning': 'medium',
      'rule-level-note': 'low',
      'rule-level-none': 'info',
      'rule-named-critical': 'critical',
      'rule-named-info': 'info',
    };

    const suggestReport = await runWafSuggest({ sarif: sarifPath, provider: 'cloudflare' });
    expect(suggestReport.items).toHaveLength(Object.keys(expectedByRule).length);
    for (const [ruleId, expectedSeverity] of Object.entries(expectedByRule)) {
      const item = suggestReport.items.find((entry) => entry.finding.rule_id === ruleId);
      expect(item?.finding.severity, `waf-suggest finding ${ruleId}`).toBe(expectedSeverity);
      expect(item?.suggestion.severity, `waf-suggest suggestion ${ruleId}`).toBe(expectedSeverity);
    }

    const simulateReport = await runWafSimulate({ sarif: sarifPath, provider: 'cloudflare' });
    expect(simulateReport.items).toHaveLength(Object.keys(expectedByRule).length);
    for (const [ruleId, expectedSeverity] of Object.entries(expectedByRule)) {
      const item = simulateReport.items.find((entry) => entry.finding.rule_id === ruleId);
      expect(item?.finding.severity, `waf-simulate finding ${ruleId}`).toBe(expectedSeverity);
      expect(item?.suggestion.severity, `waf-simulate suggestion ${ruleId}`).toBe(expectedSeverity);
    }
  });
});

describe('panoptes waf-simulate (offline WAF rule dry-run simulation & consolidation)', () => {
  it('simulates and consolidates SARIF and JSON findings across all 7 native providers offline', async () => {
    expect(SUPPORTED_WAF_SIMULATE_FORMATS).toEqual(['markdown', 'json']);
    expect(SUPPORTED_WAF_SIMULATE_PROVIDERS).toEqual([
      'cloudflare',
      'aws_waf',
      'modsecurity',
      'nginx',
      'cloud_armor',
      'fastly',
      'envoy',
    ]);

    const dir = makeTempDir('panoptes-waf-simulate-');
    const jsonPath = join(dir, 'northwind-findings.json');
    writeFileSync(
      jsonPath,
      JSON.stringify({
        findings: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            rule_id: 'opengrep:sql-injection',
            severity: 'critical',
            title: 'SQL injection on /api/v1/orders search parameter',
            description: 'POST /api/v1/orders parameter q reaches SQL query on api.acme.example',
            location: {
              hostname: 'api.acme.example',
              route: '/api/v1/orders/search',
              method: 'POST',
              parameter: 'q',
              path: 'apps/ledger-api/src/routes/orders.ts',
            },
          },
          {
            id: '22222222-2222-4222-8222-222222222222',
            rule_id: 'opengrep:sql-injection',
            severity: 'high',
            title: 'SQL injection on /api/v1/orders export parameter',
            description: 'POST /api/v1/orders/export parameter filter reaches SQL query',
            location: {
              hostname: 'api.acme.example',
              route: '/api/v1/orders/export',
              method: 'POST',
              parameter: 'filter',
              path: 'apps/ledger-api/src/routes/orders-export.ts',
            },
          },
          {
            id: '33333333-3333-4333-8333-333333333333',
            rule_id: 'gitleaks:generic-api-key',
            severity: 'critical',
            title: 'Committed token in deploy script',
            location: { path: 'scripts/local-settlement.sh' },
          },
        ],
      }),
      'utf8'
    );

    const neverFetch: typeof fetch = () => {
      throw new Error('panoptes waf-simulate must never perform network calls');
    };

    // 1. Markdown simulation with --input and --provider fastly
    const mdOut = captureStream();
    const mdErr = captureStream();
    expect(
      await runCli(['waf-simulate', '--input', jsonPath, '--provider', 'fastly'], {
        stdout: mdOut,
        stderr: mdErr,
        fetch: neverFetch,
      })
    ).toBe(0);
    expect(mdErr.text()).toBe('');
    const markdown = mdOut.text();
    expect(markdown).toContain(
      '# Panoptes Offline WAF Rule Dry-Run Simulation & Consolidation Report'
    );
    expect(markdown).toContain('Temporary Mitigation Only (Not a Remediation):');
    expect(markdown).toContain('Provider:** `fastly`');
    expect(markdown).toContain('Consolidated Rule Groups:** 1 (saves 1 duplicate rule(s)');
    expect(markdown).toContain('Consolidated Paired Root-Cause Remediation Sprint Plan');
    for (let i = 0; i < markdown.length; i += 1) {
      const code = markdown.charCodeAt(i);
      expect(code === 0x0a || (code >= 0x20 && code <= 0x7e)).toBe(true);
    }

    // 2. JSON simulation with --provider envoy
    const jsonOut = captureStream();
    expect(
      await runCli(
        ['waf-simulate', '--input', jsonPath, '--provider', 'envoy', '--format', 'json'],
        { stdout: jsonOut, stderr: captureStream(), fetch: neverFetch }
      )
    ).toBe(0);
    const report = JSON.parse(jsonOut.text()) as WafSimulateReport;
    expect(report.command).toBe('waf-simulate');
    expect(report.classification).toBe('temporary_mitigation');
    expect(report.is_remediation).toBe(false);
    expect(report.remediation_required).toBe(true);
    expect(report.provider).toBe('envoy');
    expect(report.summary.total_findings).toBe(3);
    expect(report.summary.waf_applicable_count).toBe(2);
    expect(report.summary.not_applicable_count).toBe(1);
    expect(report.summary.consolidated_groups_count).toBe(1);
    expect(report.summary.rules_saved_count).toBe(1);
    expect(report.summary.average_attack_coverage_pct).toBeGreaterThan(0);

    // 3. Direct helper & SARIF auto-detection via --input
    const sarifPath = join(dir, 'northwind.sarif');
    writeFileSync(
      sarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'OpenGrep', version: '1.0.0' } },
            results: [
              {
                ruleId: 'opengrep:panoptes-ts-ssrf',
                level: 'error',
                message: { text: 'SSRF on POST /v1/webhooks/dispatch at api.acme.example' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/webhooks/dispatch.ts' },
                      region: { startLine: 44 },
                    },
                  },
                ],
                properties: {
                  severity: 'critical',
                  hostname: 'api.acme.example',
                  route: '/v1/webhooks/dispatch',
                  method: 'POST',
                  parameter: 'callback',
                },
              },
            ],
          },
        ],
      }),
      'utf8'
    );
    const sarifSim = await runWafSimulate({ input: sarifPath, provider: 'cloudflare' });
    expect(sarifSim.inputFormat).toBe('sarif');
    expect(sarifSim.summary.waf_applicable_count).toBe(1);
    expect(formatWafSimulateReport(sarifSim)).toContain('cloudflare');

    // 4. Standalone Node.js execution
    const directRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'waf-simulate', '--input', sarifPath, '--provider', 'fastly', '--format', 'json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 }
    );
    expect(directRes.status, directRes.stderr).toBe(0);
    expect(directRes.stderr).toBe('');
    const directReport = JSON.parse(directRes.stdout) as WafSimulateReport;
    expect(directReport.provider).toBe('fastly');
    expect(directReport.is_remediation).toBe(false);

    // 5. Usage guards (exit 2)
    const missingErr = captureStream();
    expect(await runCli(['waf-simulate'], { stdout: captureStream(), stderr: missingErr })).toBe(2);
    expect(missingErr.text()).toContain('--input <file>');

    const badProvErr = captureStream();
    expect(
      await runCli(['waf-simulate', '--input', jsonPath, '--provider', 'all'], {
        stdout: captureStream(),
        stderr: badProvErr,
      })
    ).toBe(2);
    expect(badProvErr.text()).toContain('Unsupported --provider');

    const tokErr = captureStream();
    expect(
      await runCli(['waf-simulate', '--input', jsonPath, '--token', 'secret'], {
        stdout: captureStream(),
        stderr: tokErr,
      })
    ).toBe(2);
    expect(tokErr.text()).toContain('not accepted on --token');
  });
});

describe('panoptes replay (offline cross-layer purple-team validation scorecard)', () => {
  it('runs all 10 scenarios offline in Markdown and JSON modes with 100% TPR and 0% FPR', async () => {
    expect(SUPPORTED_REPLAY_FORMATS).toEqual(['markdown', 'json']);

    const neverFetch: typeof fetch = () => {
      throw new Error('panoptes replay must never perform network calls');
    };

    // 1. Default Markdown mode
    const mdOut = captureStream();
    const mdErr = captureStream();
    expect(await runCli(['replay'], { stdout: mdOut, stderr: mdErr, fetch: neverFetch })).toBe(0);
    expect(mdErr.text()).toBe('');
    const markdown = mdOut.text();
    expect(markdown).toContain('# Panoptes Purple-Team Detection Replay & Regression Scorecard');
    expect(markdown).toContain('panoptes-behavioral-v2.0.0');
    expect(markdown).toContain('100.0% (8/8)');
    expect(markdown).toContain('0.0% (0/2)');
    for (let i = 0; i < markdown.length; i += 1) {
      const code = markdown.charCodeAt(i);
      expect(code === 0x0a || (code >= 0x20 && code <= 0x7e)).toBe(true);
    }

    // 2. JSON mode with --scenario filter
    const jsonOut = captureStream();
    expect(
      await runCli(
        [
          'replay',
          '--scenario',
          'sqli_waf_bypass_to_edr_shell',
          '--scenario',
          'ci_bot_benign_hard_negative',
          '--format',
          'json',
        ],
        { stdout: jsonOut, stderr: captureStream(), fetch: neverFetch }
      )
    ).toBe(0);
    const cliReport = JSON.parse(jsonOut.text()) as ReplayCliReport;
    expect(cliReport.command).toBe('replay');
    expect(cliReport.exitCode).toBe(0);
    expect(cliReport.report.total_scenarios).toBe(2);
    expect(cliReport.report.true_positive_rate).toBe(1);
    expect(cliReport.report.false_positive_rate).toBe(0);
    expect(cliReport.report.overall_verdict).toBe('pass');

    // 3. Direct helper invocation
    const directHelper = await runReplay({ scenario: 'sre_break_glass_benign_hard_negative' });
    expect(directHelper.report.false_positive_rate).toBe(0);
    const rendered = await formatReplayReport(directHelper);
    expect(rendered).toContain('sre_break_glass_benign_hard_negative');

    // 4. Standalone Node.js invocation without Vitest/tsx CLI wrapper
    const directRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'replay', '--scenario', 'imds_ssrf_to_cloud_iam_takeover', '--format', 'json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 25_000 }
    );
    expect(directRes.status, directRes.stderr).toBe(0);
    expect(directRes.stderr).toBe('');
    const parsedStandalone = JSON.parse(directRes.stdout) as ReplayCliReport;
    expect(parsedStandalone.report.overall_verdict).toBe('pass');
    expect(parsedStandalone.report.true_positives).toBe(1);

    // 5. Usage guards (exit 2)
    const unknownScenarioErr = captureStream();
    expect(
      await runCli(['replay', '--scenario', 'bogus_scenario'], {
        stdout: captureStream(),
        stderr: unknownScenarioErr,
      })
    ).toBe(2);
    expect(unknownScenarioErr.text()).toContain('Unknown --scenario');

    const badFmtErr = captureStream();
    expect(
      await runCli(['replay', '--format', 'xml'], {
        stdout: captureStream(),
        stderr: badFmtErr,
      })
    ).toBe(2);
    expect(badFmtErr.text()).toContain('Unsupported --format');

    const tokErr = captureStream();
    expect(
      await runCli(['replay', '--token', 'secret'], {
        stdout: captureStream(),
        stderr: tokErr,
      })
    ).toBe(2);
    expect(tokErr.text()).toContain('not accepted on --token');
  });
});
