// End-to-end verification of clean first-time read-only MCP onboarding, keyboard-only
// accessibility (WCAG 2.2 AA), missing/malformed/expired/revoked/origin-mismatch credentials,
// live panoptes-cli MCP verification against the compiled Panoptes API + real Postgres 17,
// and keyboard-driven credential recovery.
import { spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page } from '@playwright/test';
import { mintToken } from '@panoptes/capabilities';
import { setAdminPassword } from '@panoptes/capabilities/bootstrap';
import { expect, test } from './desk.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const API_BIN = path.resolve(REPO_ROOT, 'apps', 'api', 'dist', 'bin', 'main.js');
const SITE_DIR = path.resolve(REPO_ROOT, 'apps', 'site', 'dist');
const CLI_PATH = path.resolve(REPO_ROOT, 'scripts', 'panoptes-cli.mjs');
const MCP_PROTOCOL_VERSION = '2025-11-25';
const TOKEN_PATTERN = /^panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/;

const OPERATOR_EMAIL = 'operator@example.test';
const OPERATOR_PASSWORD = 'Panoptes-Mcp-Onboarding-2026';

interface CliMcpTestReport {
  command: string;
  endpoint: string;
  tokenSource: string;
  originSent: string | null;
  ok: boolean;
  status: string;
  exitCode: number;
  httpStatus: number | null;
  errorKind: string | null;
  server: { name: string; version: string } | null;
  protocolVersion: string | null;
  tools: {
    total: number;
    readOnly: number;
    write: number;
    unspecified: number;
    readOnlyNames: string[];
    writeNames: string[];
    unspecifiedNames: string[];
  } | null;
  summary: string;
  troubleshooting: string[];
}

function resolveExpectedPanoptesVersion(): string {
  for (const manifest of [
    path.resolve(REPO_ROOT, 'package.json'),
    path.resolve(REPO_ROOT, 'apps', 'api', 'package.json'),
  ]) {
    try {
      const parsed = JSON.parse(readFileSync(manifest, 'utf8')) as { version?: unknown };
      if (typeof parsed.version === 'string' && parsed.version.trim().length > 0) {
        return parsed.version.trim();
      }
    } catch {
      // Fall through to next manifest candidate.
    }
  }
  return '1.0.0';
}

async function allocateLoopbackPort(preferred?: number): Promise<number> {
  if (preferred !== undefined) {
    const probe = createServer();
    try {
      await new Promise<void>((resolvePort, rejectPort) => {
        probe.once('error', rejectPort);
        probe.listen(preferred, '127.0.0.1', () => resolvePort());
      });
      probe.close();
      await once(probe, 'close');
      return preferred;
    } catch {
      probe.close();
    }
  }
  const socket = createServer().listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const addr = socket.address();
  socket.close();
  await once(socket, 'close');
  if (!addr || typeof addr === 'string') {
    throw new Error('No loopback test port available.');
  }
  return addr.port;
}

async function waitForHealth(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, {
        headers: { connection: 'close' },
        signal: AbortSignal.timeout(1_500),
      });
      await res.body?.cancel();
      if (res.ok) return;
    } catch {
      // Retry until ready.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for compiled API health endpoint ${url}`);
}

async function startCompiledDualListenerApi(options: {
  appDbUrl: string;
  apiPort: number;
  mcpClientPort: number;
}): Promise<{
  browserOrigin: string;
  mcpOrigin: string;
  mcpUrl: string;
  stop: () => Promise<void>;
}> {
  const secretDir = mkdtempSync(path.join(tmpdir(), 'panoptes-mcp-e2e-'));
  const oidcSecretFile = path.join(secretDir, 'oidc-client-secret');
  writeFileSync(oidcSecretFile, 'synthetic-oidc-dual-listener-secret-2026\n', { mode: 0o400 });
  if (process.platform !== 'win32') {
    chmodSync(secretDir, 0o700);
    chmodSync(oidcSecretFile, 0o400);
  }

  const browserOrigin = `http://127.0.0.1:${options.apiPort}`;
  const mcpOrigin = `http://127.0.0.1:${options.mcpClientPort}`;
  const mcpUrl = `${mcpOrigin}/mcp`;

  const stderrLines: string[] = [];
  const child = spawn(process.execPath, [API_BIN], {
    cwd: REPO_ROOT,
    env: {
      PATH: process.env.PATH ?? '',
      NODE_ENV: 'test',
      PANOPTES_APP_DATABASE_URL: options.appDbUrl,
      PANOPTES_BIND: '127.0.0.1',
      PANOPTES_PORT: String(options.apiPort),
      PANOPTES_PUBLIC_URL: browserOrigin,
      PANOPTES_SITE_DIR: SITE_DIR,
      PANOPTES_LOCAL_AUTH_ENABLED: 'true',
      // Configuring OIDC with local auth enables the dedicated dual-listener private client port
      // while allowing local password sign-in on /signin with zero external network calls.
      PANOPTES_OIDC_ISSUER: 'https://auth.example.test/realms/panoptes',
      PANOPTES_OIDC_CLIENT_ID: 'panoptes-local-qa',
      PANOPTES_OIDC_CLIENT_SECRET_FILE: oidcSecretFile,
      PANOPTES_OIDC_ALLOWED_DOMAINS: 'example.test',
      PANOPTES_ACCESS_CLIENT_PORT: String(options.mcpClientPort),
      PANOPTES_ACCESS_CLIENT_BIND: '127.0.0.1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stderr.on('data', (chunk: Buffer) => {
    stderrLines.push(chunk.toString('utf8'));
  });

  const stop = async () => {
    try {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGTERM');
        await Promise.race([
          once(child, 'exit'),
          new Promise<void>((resolveWait) => setTimeout(resolveWait, 5_000)),
        ]);
        if (child.exitCode === null && child.signalCode === null) {
          child.kill('SIGKILL');
          await once(child, 'exit').catch(() => {});
        }
      }
    } finally {
      rmSync(secretDir, { recursive: true, force: true });
    }
  };

  try {
    await waitForHealth(`${browserOrigin}/healthz`);
    await waitForHealth(`${mcpOrigin}/healthz`);
  } catch (error) {
    await stop();
    throw new Error(
      `${error instanceof Error ? error.message : String(error)}\nAPI stderr:\n${stderrLines.join('')}`,
      { cause: error }
    );
  }

  return { browserOrigin, mcpOrigin, mcpUrl, stop };
}

async function runPanoptesCliMcpTest(
  args: string[],
  envOverrides: Record<string, string | undefined>
): Promise<{ status: number; stdout: string; stderr: string }> {
  const childEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? '' };
  for (const [key, value] of Object.entries(envOverrides)) {
    if (value !== undefined) childEnv[key] = value;
  }
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(process.execPath, [CLI_PATH, 'mcp', 'test', ...args], {
      cwd: REPO_ROOT,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rejectRun(new Error('panoptes mcp test CLI timed out'));
    }, 20_000);
    child.stdout.on('data', (chunk: Buffer) => outChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => errChunks.push(chunk));
    child.once('error', (err) => {
      clearTimeout(timer);
      rejectRun(err);
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      resolveRun({
        status: typeof code === 'number' ? code : 1,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    });
  });
}

async function postMcpRpc(options: {
  mcpUrl: string;
  method: 'initialize' | 'tools/list';
  id: number;
  token?: string;
  origin?: string;
}): Promise<{ status: number; text: string; json: Record<string, unknown> | null }> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': MCP_PROTOCOL_VERSION,
    connection: 'close',
  };
  if (options.token !== undefined) headers.authorization = `Bearer ${options.token}`;
  if (options.origin !== undefined) headers.origin = options.origin;

  const body =
    options.method === 'initialize'
      ? {
          jsonrpc: '2.0',
          id: options.id,
          method: 'initialize',
          params: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: 'panoptes-e2e-probe', version: '1.0.0' },
          },
        }
      : {
          jsonrpc: '2.0',
          id: options.id,
          method: 'tools/list',
          params: {},
        };

  const res = await fetch(options.mcpUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });
  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object') json = parsed as Record<string, unknown>;
  } catch {
    json = null;
  }
  return { status: res.status, text, json };
}

async function expectZeroAxeViolations(page: Page, label: string): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {})));
  });
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const problems = results.violations.map((v) => ({
    rule: v.id,
    affected: v.nodes.length,
    first: v.nodes[0]?.target,
    reason: v.nodes[0]?.failureSummary,
  }));
  expect(problems, label).toEqual([]);
}

async function tabUntilFocused(page: Page, target: Locator, maxTabs = 80): Promise<void> {
  for (let i = 0; i < maxTabs; i += 1) {
    const isFocused = await target
      .evaluate((el) => document.activeElement === el)
      .catch(() => false);
    if (isFocused) return;
    await page.keyboard.press('Tab');
  }
  await expect(target).toBeFocused();
}

async function assertNoLiveRegionLeaksSecret(page: Page, rawToken: string): Promise<void> {
  const liveTexts = await page.evaluate(() => {
    const nodes = document.querySelectorAll(
      '[role="status"], [role="alert"], [aria-live]:not([aria-live="off"])'
    );
    return Array.from(nodes).map((n) => n.textContent ?? '');
  });
  for (const text of liveTexts) {
    expect(text).not.toContain(rawToken);
    expect(text).not.toContain('panoptes_');
  }
}

async function mintReadTokenViaKeyboard(options: {
  page: Page;
  name: string;
  expiryDays: string;
  checkAxeAndReveal?: boolean;
}): Promise<string> {
  const { page, name, expiryDays, checkAxeAndReveal = false } = options;
  const dialog = page.getByRole('dialog', { name: 'Create an API token' });

  const createBtn = page
    .getByRole('main')
    .getByRole('button', { name: 'Create token', exact: true });
  await tabUntilFocused(page, createBtn, 100);
  await page.keyboard.press('Enter');
  await expect(dialog).toBeVisible();

  const nameInput = dialog.getByLabel('Name', { exact: true });
  await expect(nameInput).toBeFocused();
  if (checkAxeAndReveal) {
    await expectZeroAxeViolations(page, 'create-token-dialog-initial');
  }

  await page.keyboard.type(name);

  // Tab to Purpose select and switch to Custom permissions strictly via keyboard.
  await page.keyboard.press('Tab');
  const purposeSelect = dialog.getByLabel('Purpose', { exact: true });
  await expect(purposeSelect).toBeFocused();
  // On macOS Chromium, typing the option prefix selects it directly without a native OS menu popup.
  await page.keyboard.type('Custom');
  if ((await purposeSelect.inputValue()) !== 'custom') {
    for (let i = 0; i < 4; i += 1) {
      if ((await purposeSelect.inputValue()) === 'custom') break;
      await page.keyboard.press('ArrowDown');
    }
    await page.keyboard.press('Enter');
  }
  await expect(purposeSelect).toHaveValue('custom');

  // Tab through Read, Triage, Run checkboxes and confirm least-privilege read-only default.
  await page.keyboard.press('Tab');
  const readBox = dialog.getByLabel('Read', { exact: true });
  await expect(readBox).toBeFocused();
  await expect(readBox).toBeChecked();

  await page.keyboard.press('Tab');
  const triageBox = dialog.getByLabel('Triage', { exact: true });
  await expect(triageBox).toBeFocused();
  await expect(triageBox).not.toBeChecked();

  await page.keyboard.press('Tab');
  const runBox = dialog.getByLabel('Run', { exact: true });
  await expect(runBox).toBeFocused();
  await expect(runBox).not.toBeChecked();

  // Tab to Expiry field and set duration strictly via keyboard.
  await page.keyboard.press('Tab');
  const daysInput = dialog.getByLabel('Expires after (days)', { exact: true });
  await expect(daysInput).toBeFocused();
  await page.keyboard.press('ControlOrMeta+a');
  await page.keyboard.type(expiryDays);
  await expect(daysInput).toHaveValue(expiryDays);

  // Tab past Cancel to Create token submit button and press Enter.
  await page.keyboard.press('Tab');
  await expect(dialog.getByRole('button', { name: 'Cancel', exact: true })).toBeFocused();
  await page.keyboard.press('Tab');
  const submitBtn = dialog.getByRole('button', { name: 'Create token', exact: true });
  await expect(submitBtn).toBeFocused();
  await expect(submitBtn).toBeEnabled();
  await page.keyboard.press('Enter');

  // Verify One-Time Token panel masked-by-default and focus handling.
  const tokenDisplay = dialog.getByTestId('token-value');
  await expect(tokenDisplay).toBeVisible();
  await expect(tokenDisplay).toHaveText('panoptes_...****');
  await expect(tokenDisplay).toHaveAttribute('data-masked', 'true');
  await expect(tokenDisplay).toHaveAttribute('aria-live', 'off');

  const copyBtn = dialog.getByRole('button', { name: 'Copy token', exact: true });
  const showBtn = dialog.getByRole('button', { name: 'Show token', exact: true });
  const hideBtn = dialog.getByRole('button', { name: 'Hide token', exact: true });
  const doneBtn = dialog.getByRole('button', { name: 'Done', exact: true });

  await expect(copyBtn).toBeFocused();
  await expect(showBtn).toHaveAttribute('aria-pressed', 'false');

  if (checkAxeAndReveal) {
    await expectZeroAxeViolations(page, 'one-time-token-reveal-masked');
  }

  // Activate Copy token via keyboard Enter and verify status announcement without secret leak.
  await page.keyboard.press('Enter');
  await expect(dialog.getByRole('status')).toHaveText('Token copied to clipboard');

  const secret = await page.evaluate(async () => {
    const text = await navigator.clipboard.readText();
    await navigator.clipboard.writeText('');
    return text;
  });
  expect(TOKEN_PATTERN.test(secret)).toBe(true);
  await assertNoLiveRegionLeaksSecret(page, secret);

  // Tab to Show token and toggle via Space + Enter strictly via keyboard.
  await page.keyboard.press('Tab');
  await expect(showBtn).toBeFocused();
  await page.keyboard.press('Space');
  await expect(hideBtn).toBeVisible();
  await expect(hideBtn).toHaveAttribute('aria-pressed', 'true');
  await expect(tokenDisplay).toHaveAttribute('data-masked', 'false');
  await expect(tokenDisplay).toHaveText(secret);
  await assertNoLiveRegionLeaksSecret(page, secret);

  if (checkAxeAndReveal) {
    await expectZeroAxeViolations(page, 'one-time-token-reveal-unmasked');
  }

  await page.keyboard.press('Enter');
  await expect(showBtn).toBeVisible();
  await expect(showBtn).toHaveAttribute('aria-pressed', 'false');
  await expect(tokenDisplay).toHaveAttribute('data-masked', 'true');
  await expect(tokenDisplay).toHaveText('panoptes_...****');

  // Tab to Done and press Enter to dismiss dialog and clear token from DOM.
  await page.keyboard.press('Tab');
  await expect(doneBtn).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(tokenDisplay).toHaveCount(0);
  await expect(dialog).toHaveCount(0);

  return secret;
}

test('clean keyboard-only MCP onboarding, live CLI verification, credential failure modes, and recovery', async ({
  page,
  context,
  runJourney,
}, testInfo) => {
  test.setTimeout(120_000);

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  let signedIn = false;
  page.on('console', (msg) => {
    if (msg.type() === 'error' && signedIn) consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  await runJourney(async (app, _owner, appDbUrl) => {
    const admin = await setAdminPassword(app, () => new Date(), {
      email: OPERATOR_EMAIL,
      display_name: 'Operator',
      password: OPERATOR_PASSWORD,
    });
    const account = { id: admin.account_id };

    const apiPort = await allocateLoopbackPort(testInfo.parallelIndex === 0 ? 58801 : undefined);
    const mcpClientPort = await allocateLoopbackPort(
      testInfo.parallelIndex === 0 ? 58802 : undefined
    );
    const compiled = await startCompiledDualListenerApi({
      appDbUrl,
      apiPort,
      mcpClientPort,
    });

    const expectedVersion = resolveExpectedPanoptesVersion();

    try {
      await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
        origin: compiled.browserOrigin,
      });

      // 1. Sign in via /signin strictly via keyboard.
      await page.goto(`${compiled.browserOrigin}/signin`);
      const emailField = page.getByLabel('Email', { exact: true });
      const passwordField = page.getByLabel('Password', { exact: true });
      const signInBtn = page.getByRole('button', { name: 'Sign in', exact: true });
      await expect(emailField).toBeVisible();
      await expectZeroAxeViolations(page, 'signin-screen');

      await tabUntilFocused(page, emailField, 20);
      await page.keyboard.type(OPERATOR_EMAIL);
      await page.keyboard.press('Tab');
      await expect(passwordField).toBeFocused();
      await page.keyboard.type(OPERATOR_PASSWORD);
      await page.keyboard.press('Tab');
      await expect(signInBtn).toBeFocused();
      await page.keyboard.press('Enter');

      await expect(
        page.getByRole('heading', { level: 1, name: 'Rundown', exact: true })
      ).toBeVisible();
      signedIn = true;

      // 2. Navigate to /tokens strictly via keyboard (Command Palette Ctrl+K -> API tokens -> Enter).
      await page.keyboard.press('Control+k');
      const palette = page.getByRole('dialog', { name: 'Find a page' });
      const combobox = palette.getByRole('combobox', { name: 'Filter pages' });
      await expect(combobox).toBeFocused();
      await page.keyboard.type('API tokens');
      const tokensOption = palette.getByRole('option', { name: 'API tokens', exact: true });
      await expect(tokensOption).toHaveAttribute('aria-selected', 'true');
      await page.keyboard.press('Enter');

      await expect(page).toHaveURL(`${compiled.browserOrigin}/tokens`);
      await expect(
        page.getByRole('heading', { level: 1, name: 'API tokens', exact: true })
      ).toBeVisible();

      // Verify MCP onboarding panel renders live private client port, non-SSH topologies,
      // Origin rules, and OS secret-store recipes with zero WCAG 2.2 AA violations.
      const onboarding = page.getByRole('region', { name: 'Connect an MCP client' });
      await expect(onboarding).toBeVisible();
      await expect(onboarding).toContainText(`Private port ${mcpClientPort}`);
      await expect(onboarding).toContainText(`panoptes ${expectedVersion}`);
      await expect(onboarding).toContainText(`http://127.0.0.1:${mcpClientPort}/mcp`);
      await expect(onboarding).toContainText('Local / loopback direct');
      await expect(onboarding).toContainText('Private network / Tailscale / VPN');
      await expect(onboarding).toContainText('Kubernetes in-cluster Service');
      await expect(onboarding).toContainText('No SSH');
      await expect(onboarding).toContainText('SSH local port-forward');
      await expect(onboarding).toContainText(`http://<tailscale-ip>:${mcpClientPort}/mcp`);
      await expect(onboarding).toContainText(
        `http://panoptes-api.<namespace>.svc.cluster.local:${mcpClientPort}/mcp`
      );
      await expect(onboarding).toContainText('403');
      await expect(onboarding).toContainText('Unexpected request origin');
      await expect(onboarding).toContainText(compiled.browserOrigin);
      await expect(onboarding).toContainText('macOS Keychain');
      await expect(onboarding).toContainText('Linux Secret Service (secret-tool)');
      await expect(onboarding).toContainText('1Password CLI (op)');
      await expect(onboarding).toContainText('Restricted env file (chmod 600)');
      await expect(onboarding).toContainText('PANOPTES_MCP_TOKEN');
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      ).toBeLessThanOrEqual(1);
      await expectZeroAxeViolations(page, 'tokens-onboarding-initial');

      // 3. Create a read-scoped token strictly via keyboard & verify one-time reveal accessibility.
      const primaryToken = await mintReadTokenViaKeyboard({
        page,
        name: 'MCP Read Primary',
        expiryDays: '30',
        checkAxeAndReveal: true,
      });

      const primaryRow = page.getByRole('row', { name: /MCP Read Primary/ });
      await expect(primaryRow).toContainText('Read');
      await expect(primaryRow).toContainText('Active');

      // 4. Live Read-Only MCP Verification via real panoptes-cli.mjs + direct /mcp HTTP.
      const cliPass = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {
        PANOPTES_MCP_TOKEN: primaryToken,
      });
      expect(cliPass.status, cliPass.stderr || cliPass.stdout).toBe(0);
      expect(cliPass.stderr).toBe('');
      expect(cliPass.stdout).not.toContain(primaryToken);

      const passReport = JSON.parse(cliPass.stdout) as CliMcpTestReport;
      expect(passReport.ok).toBe(true);
      expect(passReport.status).toBe('pass');
      expect(passReport.httpStatus).toBe(200);
      expect(passReport.endpoint).toBe(compiled.mcpUrl);
      expect(passReport.tokenSource).toBe('PANOPTES_MCP_TOKEN');
      expect(passReport.server).toEqual({ name: 'panoptes', version: expectedVersion });
      expect(passReport.tools).not.toBeNull();
      expect(passReport.tools!.readOnly).toBeGreaterThanOrEqual(100);
      expect(passReport.tools!.write).toBe(0);
      expect(passReport.tools!.unspecified).toBe(0);
      expect(passReport.tools!.total).toBe(passReport.tools!.readOnly);

      const directInit = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 1,
        token: primaryToken,
      });
      expect(directInit.status).toBe(200);
      expect(directInit.json).toMatchObject({
        jsonrpc: '2.0',
        id: 1,
        result: {
          serverInfo: {
            name: 'panoptes',
            version: expectedVersion,
          },
        },
      });

      const directTools = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'tools/list',
        id: 2,
        token: primaryToken,
      });
      expect(directTools.status).toBe(200);
      const listedTools = (
        directTools.json?.result as {
          tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }>;
        }
      ).tools;
      expect(listedTools.length).toBeGreaterThanOrEqual(100);
      expect(listedTools.every((tool) => tool.annotations?.readOnlyHint === true)).toBe(true);

      // 5a. Failure mode: Missing credential.
      const cliMissing = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {});
      expect(cliMissing.status).toBe(2);
      expect(cliMissing.stdout).toBe('');
      expect(cliMissing.stderr).toContain('No bearer token supplied');
      expect(cliMissing.stderr).toContain('PANOPTES_MCP_TOKEN');
      expect(cliMissing.stderr).toContain('/tokens');

      // On the isolated dual-listener private client port, omitting Authorization fails closed
      // at the listener guard (HTTP 403); an empty Authorization header fails authentication (HTTP 401).
      const directMissingHeader = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 3,
      });
      expect(directMissingHeader.status).toBe(403);
      expect(directMissingHeader.json).toMatchObject({ error: { code: 'forbidden' } });

      const directEmptyAuth = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 31,
        token: '',
      });
      expect(directEmptyAuth.status).toBe(401);

      // 5b. Failure mode: Malformed / invalid credential.
      const randomBadToken = 'panoptes_BadRand1_00000000000000000000000000000000';
      const directMalformed = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 4,
        token: randomBadToken,
      });
      expect(directMalformed.status).toBe(401);

      const cliMalformed = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {
        PANOPTES_MCP_TOKEN: randomBadToken,
      });
      expect(cliMalformed.status).toBe(1);
      expect(cliMalformed.stdout).not.toContain(randomBadToken);
      expect(cliMalformed.stderr).not.toContain(randomBadToken);
      const malformedReport = JSON.parse(cliMalformed.stdout) as CliMcpTestReport;
      expect(malformedReport.ok).toBe(false);
      expect(malformedReport.httpStatus).toBe(401);
      expect(malformedReport.errorKind).toBe('unauthorized');
      expect(malformedReport.troubleshooting.join(' ')).toContain('/tokens');

      // 5c. Failure mode: Origin mismatch on private client listener.
      const badOriginRes = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 5,
        token: primaryToken,
        origin: 'https://untrusted.example',
      });
      expect(badOriginRes.status).toBe(403);
      expect(badOriginRes.text).toContain('Unexpected request origin');

      const browserOriginOnPrivateRes = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 6,
        token: primaryToken,
        origin: compiled.browserOrigin,
      });
      expect(browserOriginOnPrivateRes.status).toBe(403);
      expect(browserOriginOnPrivateRes.text).toContain('Unexpected request origin');

      const cliBadOrigin = await runPanoptesCliMcpTest(
        [compiled.mcpUrl, '--origin', 'https://untrusted.example', '--json'],
        { PANOPTES_MCP_TOKEN: primaryToken }
      );
      expect(cliBadOrigin.status).toBe(1);
      expect(cliBadOrigin.stdout).not.toContain(primaryToken);
      const badOriginReport = JSON.parse(cliBadOrigin.stdout) as CliMcpTestReport;
      expect(badOriginReport.ok).toBe(false);
      expect(badOriginReport.httpStatus).toBe(403);
      expect(badOriginReport.errorKind).toBe('origin_rejected');
      expect(badOriginReport.summary).toContain('Unexpected request origin');

      // 5d. Failure mode: Expired read-scoped credential (UI badge + /mcp 401 + CLI 401).
      const expiredMint = mintToken();
      await app`
        insert into api_tokens (name, owner_account_id, token_hash, prefix, scopes, expires_at)
        values (
          'MCP Read Expired',
          ${account.id},
          ${expiredMint.hash},
          ${expiredMint.prefix},
          array['read'],
          now() - interval '2 hours'
        )`;

      const refreshBtn = page
        .getByRole('main')
        .getByRole('button', { name: 'Refresh', exact: true });
      await tabUntilFocused(page, refreshBtn, 100);
      await page.keyboard.press('Enter');

      const expiredRow = page.getByRole('row', { name: /MCP Read Expired/ });
      await expect(expiredRow).toBeVisible();
      await expect(expiredRow).toContainText('Expired');
      await expect(expiredRow).toContainText('Expired - rotate or revoke');
      await expect(page.getByText('Token rotation reminder', { exact: true })).toBeVisible();
      await expect(page.getByText('1 token has expired.')).toBeVisible();
      await expectZeroAxeViolations(page, 'tokens-with-expired-reminder');

      const directExpired = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 7,
        token: expiredMint.token,
      });
      expect(directExpired.status).toBe(401);

      const cliExpired = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {
        PANOPTES_MCP_TOKEN: expiredMint.token,
      });
      expect(cliExpired.status).toBe(1);
      expect(cliExpired.stdout).not.toContain(expiredMint.token);
      expect(cliExpired.stderr).not.toContain(expiredMint.token);
      const expiredReport = JSON.parse(cliExpired.stdout) as CliMcpTestReport;
      expect(expiredReport.ok).toBe(false);
      expect(expiredReport.httpStatus).toBe(401);
      expect(expiredReport.errorKind).toBe('unauthorized');

      // 5e. Failure mode: Revoke the active primary token strictly via keyboard.
      const revokePrimaryBtn = page.getByRole('button', {
        name: 'Revoke MCP Read Primary',
        exact: true,
      });
      await tabUntilFocused(page, revokePrimaryBtn, 100);
      await page.keyboard.press('Enter');

      const revokeDialog = page.getByRole('dialog', { name: 'Revoke this token?' });
      await expect(revokeDialog).toBeVisible();
      await expectZeroAxeViolations(page, 'revoke-token-dialog');
      await expect(revokeDialog.getByRole('button', { name: 'Cancel', exact: true })).toBeFocused();

      await page.keyboard.press('Tab');
      const confirmRevokeBtn = revokeDialog.getByRole('button', {
        name: 'Revoke token',
        exact: true,
      });
      await expect(confirmRevokeBtn).toBeFocused();
      await page.keyboard.press('Enter');

      await expect(revokeDialog).toHaveCount(0);
      await expect(primaryRow).toContainText('Revoked');
      await expect(revokePrimaryBtn).toHaveCount(0);
      // Focus must remain on a meaningful control (never dropped onto document.body)
      // and status announcement confirms revocation without leaking secret material.
      await expect
        .poll(() => page.evaluate(() => document.activeElement?.tagName ?? 'BODY'))
        .not.toBe('BODY');
      await assertNoLiveRegionLeaksSecret(page, primaryToken);

      const directRevoked = await postMcpRpc({
        mcpUrl: compiled.mcpUrl,
        method: 'initialize',
        id: 8,
        token: primaryToken,
      });
      expect(directRevoked.status).toBe(401);

      const cliRevoked = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {
        PANOPTES_MCP_TOKEN: primaryToken,
      });
      expect(cliRevoked.status).toBe(1);
      expect(cliRevoked.stdout).not.toContain(primaryToken);
      const revokedReport = JSON.parse(cliRevoked.stdout) as CliMcpTestReport;
      expect(revokedReport.ok).toBe(false);
      expect(revokedReport.httpStatus).toBe(401);
      expect(revokedReport.errorKind).toBe('unauthorized');

      // 6. Recovery path: Mint a replacement read-scoped token strictly via keyboard and verify immediate recovery.
      const recoveryToken = await mintReadTokenViaKeyboard({
        page,
        name: 'MCP Read Recovery',
        expiryDays: '60',
      });
      expect(recoveryToken).not.toBe(primaryToken);

      const recoveryRow = page.getByRole('row', { name: /MCP Read Recovery/ });
      await expect(recoveryRow).toContainText('Read');
      await expect(recoveryRow).toContainText('Active');

      const cliRecovered = await runPanoptesCliMcpTest([compiled.mcpUrl, '--json'], {
        PANOPTES_MCP_TOKEN: recoveryToken,
      });
      expect(cliRecovered.status, cliRecovered.stderr || cliRecovered.stdout).toBe(0);
      expect(cliRecovered.stderr).toBe('');
      expect(cliRecovered.stdout).not.toContain(recoveryToken);

      const recoveredReport = JSON.parse(cliRecovered.stdout) as CliMcpTestReport;
      expect(recoveredReport.ok).toBe(true);
      expect(recoveredReport.status).toBe('pass');
      expect(recoveredReport.httpStatus).toBe(200);
      expect(recoveredReport.server).toEqual({ name: 'panoptes', version: expectedVersion });
      expect(recoveredReport.tools).not.toBeNull();
      expect(recoveredReport.tools!.readOnly).toBeGreaterThanOrEqual(100);
      expect(recoveredReport.tools!.write).toBe(0);
      expect(recoveredReport.tools!.total).toBe(recoveredReport.tools!.readOnly);
    } finally {
      await compiled.stop();
    }
  });

  expect(consoleErrors, 'browser console errors').toEqual([]);
  expect(pageErrors, 'browser page errors').toEqual([]);
});

test('single-listener /mcp fails closed with HTTP 401 on missing credentials and HTTP 403 on origin mismatch', async ({
  page,
  desk,
}) => {
  const mcpUrl = `${desk.origin}/mcp`;
  const expectedVersion = resolveExpectedPanoptesVersion();

  await page.goto(`${desk.origin}/tokens`);
  const onboarding = page.getByRole('region', { name: 'Connect an MCP client' });
  await expect(onboarding).toBeVisible();
  await expect(onboarding).toContainText(`Listener port ${new URL(desk.origin).port}`);
  await expect(onboarding).toContainText(mcpUrl);
  await expectZeroAxeViolations(page, 'single-listener-tokens-onboarding');

  // Unauthenticated POST /mcp without Authorization fails closed with HTTP 401.
  const unauthRes = await postMcpRpc({
    mcpUrl,
    method: 'initialize',
    id: 101,
  });
  expect(unauthRes.status).toBe(401);

  // Missing token in panoptes-cli fails closed with exit 2 and actionable guidance.
  const cliNoTok = await runPanoptesCliMcpTest([mcpUrl, '--json'], {});
  expect(cliNoTok.status).toBe(2);
  expect(cliNoTok.stderr).toContain('No bearer token supplied');
  expect(cliNoTok.stderr).toContain('/tokens');

  // Seed a read-scoped token and verify origin mismatch (HTTP 403) + live read-only pass (HTTP 200).
  const minted = mintToken();
  await desk.app`
    insert into api_tokens (name, owner_account_id, token_hash, prefix, scopes, expires_at)
    values (
      'Single Listener MCP Read',
      ${desk.accountId},
      ${minted.hash},
      ${minted.prefix},
      array['read'],
      now() + interval '7 days'
    )`;

  const badOrigin = await postMcpRpc({
    mcpUrl,
    method: 'initialize',
    id: 102,
    token: minted.token,
    origin: 'https://untrusted.example',
  });
  expect(badOrigin.status).toBe(403);
  expect(badOrigin.text).toContain('Unexpected request origin');

  const cliPass = await runPanoptesCliMcpTest([mcpUrl, '--json'], {
    PANOPTES_MCP_TOKEN: minted.token,
  });
  expect(cliPass.status, cliPass.stderr || cliPass.stdout).toBe(0);
  expect(cliPass.stdout).not.toContain(minted.token);
  const report = JSON.parse(cliPass.stdout) as CliMcpTestReport;
  expect(report.ok).toBe(true);
  expect(report.httpStatus).toBe(200);
  expect(report.server).toEqual({ name: 'panoptes', version: expectedVersion });
  expect(report.tools!.readOnly).toBeGreaterThanOrEqual(100);
  expect(report.tools!.write).toBe(0);
});
