import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';

const fits = () => document.documentElement.scrollWidth <= window.innerWidth + 1;

async function expectZeroAxeViolations(page: Page, label: string) {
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

test('local password lifecycle: set, sign out, wrong password preserves email, sign in, rotate, remove', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/');
  await expect(page.getByRole('heading', { level: 1, name: 'Rundown', exact: true })).toBeVisible();

  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Account security', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Account security' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText('No local password set')).toBeVisible();

  // Client-side password policy check before submitting.
  await dialog.getByLabel('New password', { exact: true }).fill('short');
  await dialog.getByLabel('Confirm password', { exact: true }).fill('short');
  await dialog.getByRole('button', { name: 'Set password', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('12 and 128 characters');

  const initialPassword = 'Panoptes-Initial-Password-2026';
  const rotatedPassword = 'Panoptes-Rotated-Password-2026';

  await dialog.getByLabel('New password', { exact: true }).fill(initialPassword);
  await dialog.getByLabel('Confirm password', { exact: true }).fill(initialPassword);
  await dialog.getByRole('button', { name: 'Set password', exact: true }).click();
  await expect(dialog.getByRole('status')).toContainText('Local password set.');
  await expect(dialog.getByText('Password set', { exact: true })).toBeVisible();

  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(dialog).not.toBeVisible();

  // Sign out and test email + password sign-in on /signin.
  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();

  const emailField = page.getByLabel('Email', { exact: true });
  const passwordField = page.getByLabel('Password', { exact: true });
  const signInButton = page.getByRole('button', { name: 'Sign in', exact: true });

  await emailField.fill('operator@example.test');
  await passwordField.fill('Wrong-Password-Attempt-2026');
  await signInButton.click();
  await expect(page.getByRole('alert')).toContainText('Invalid email or password.');
  await expect(emailField).toHaveValue('operator@example.test');

  await passwordField.fill(initialPassword);
  await signInButton.click();
  await expect(page.getByRole('heading', { level: 1, name: 'Rundown', exact: true })).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/');

  // Change password (wrong current password keeps the user signed in).
  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Account security', exact: true }).click();
  await expect(dialog).toBeVisible();

  await dialog.getByLabel('Current password', { exact: true }).fill('Incorrect-Current-2026');
  await dialog.getByLabel('New password', { exact: true }).fill(rotatedPassword);
  await dialog.getByLabel('Confirm password', { exact: true }).fill(rotatedPassword);
  await dialog.getByRole('button', { name: 'Change password', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('Current password is incorrect.');
  await expect(dialog).toBeVisible();

  await dialog.getByLabel('Current password', { exact: true }).fill(initialPassword);
  await dialog.getByRole('button', { name: 'Change password', exact: true }).click();
  await expect(dialog.getByRole('status')).toContainText('Password updated.');

  // Remove local password and verify it can no longer sign in.
  await dialog.getByText('Remove local password', { exact: true }).click();
  await dialog.getByLabel('Current password to remove', { exact: true }).fill(rotatedPassword);
  await dialog.getByRole('button', { name: 'Remove password', exact: true }).click();
  await expect(dialog.getByRole('status')).toContainText('Local password removed.');
  await expect(dialog.getByText('No local password set')).toBeVisible();

  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();

  await emailField.fill('operator@example.test');
  await passwordField.fill(rotatedPassword);
  await signInButton.click();
  await expect(page.getByRole('alert')).toContainText('Invalid email or password.');
  expect(await page.evaluate(fits)).toBe(true);
});

test('real WebAuthn passkey lifecycle via Chromium CDP virtual authenticator', async ({
  page,
  desk,
}) => {
  // WebAuthn requires a domain rpId such as localhost rather than an IP literal like 127.0.0.1.
  const localhostOrigin = desk.origin.replace('127.0.0.1', 'localhost');
  const issued = await page.request.post(
    desk.origin + '/api/v1/capabilities/accounts.create_signin_link',
    {
      headers: { origin: desk.origin },
      data: { account_id: desk.accountId },
    }
  );
  expect(issued.status()).toBe(200);
  const { signin_token } = z
    .object({ result: z.object({ signin_token: z.string() }) })
    .parse(await issued.json()).result;
  const exchanged = await page.request.post(localhostOrigin + '/api/v1/session', {
    headers: { origin: localhostOrigin, connection: 'close' },
    data: { signin_token },
  });
  expect(exchanged.ok()).toBe(true);

  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  try {
    await page.goto(localhostOrigin + '/');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Rundown', exact: true })
    ).toBeVisible();

    await page.getByRole('button', { name: /Account menu for Operator/ }).click();
    await page.getByRole('button', { name: 'Account security', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: 'Account security' });
    await expect(dialog).toBeVisible();

    await dialog.getByLabel('Passkey label', { exact: true }).fill('MacBook Touch ID');
    await dialog.getByRole('button', { name: 'Register passkey', exact: true }).click();
    await expect(dialog.getByRole('status')).toContainText(
      'Passkey "MacBook Touch ID" registered.'
    );
    await expect(dialog.getByText('MacBook Touch ID', { exact: true })).toBeVisible();

    await dialog.getByRole('button', { name: 'Close', exact: true }).click();
    await page.getByRole('button', { name: /Account menu for Operator/ }).click();
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();

    const signinBefore = await desk.owner<{ n: number }[]>`
      select count(*)::int as n from audit_log where capability = 'auth.signin'`;
    const beforeCount = signinBefore[0]?.n ?? 0;

    const passkeyButton = page.getByRole('button', { name: 'Sign in with Passkey', exact: true });
    await expect(passkeyButton).toBeEnabled();
    await passkeyButton.click();

    await expect(
      page.getByRole('heading', { level: 1, name: 'Rundown', exact: true })
    ).toBeVisible();
    await expect(page).toHaveURL(localhostOrigin + '/');

    const signinAfter = await desk.owner<{ n: number }[]>`
      select count(*)::int as n from audit_log where capability = 'auth.signin'`;
    expect(signinAfter[0]?.n ?? 0).toBe(beforeCount + 1);

    const passkeyRows = await desk.owner<{ label: string; last_used_at: Date | null }[]>`
      select label, last_used_at from account_passkeys where account_id = ${desk.accountId}`;
    expect(passkeyRows).toHaveLength(1);
    expect(passkeyRows[0]?.label).toBe('MacBook Touch ID');
    expect(passkeyRows[0]?.last_used_at).not.toBeNull();

    // Delete the passkey from Account Security.
    await page.getByRole('button', { name: /Account menu for Operator/ }).click();
    await page.getByRole('button', { name: 'Account security', exact: true }).click();
    await expect(dialog.getByText('MacBook Touch ID', { exact: true })).toBeVisible();
    await dialog
      .getByRole('button', { name: 'Delete passkey MacBook Touch ID', exact: true })
      .click();
    await expect(dialog.getByRole('status')).toContainText('Passkey "MacBook Touch ID" deleted.');
    await expect(dialog.getByText('No passkeys registered yet.')).toBeVisible();
  } finally {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }).catch(() => {});
    await cdp.send('WebAuthn.disable').catch(() => {});
  }
});

test('live OIDC integrations UI updates /signin immediately with zero server restarts', async ({
  page,
  desk,
  browser,
}) => {
  await page.goto(desk.origin + '/providers');
  const oidcSection = page.locator('section', {
    has: page.getByRole('heading', { name: 'OIDC single sign-on (SSO)', exact: true }),
  });
  await expect(oidcSection).toBeVisible();
  await expect(oidcSection).toContainText(desk.origin + '/auth/oidc/callback');

  await oidcSection.getByLabel('Enable OIDC SSO', { exact: true }).check();
  await oidcSection
    .getByLabel('Issuer URL', { exact: true })
    .fill('https://auth.example.com/application/o/panoptes/');
  await oidcSection.getByLabel('Client ID', { exact: true }).fill('panoptes-web');
  await oidcSection.getByLabel('Button label', { exact: true }).fill('Authentik');

  // Missing allowlist is caught client-side before sending a bad request.
  await oidcSection.getByRole('button', { name: 'Save OIDC settings', exact: true }).click();
  await expect(oidcSection.getByRole('alert')).toContainText('at least one allowed email domain');

  await oidcSection.getByLabel('Allowed email domains', { exact: true }).fill('example.com');
  await oidcSection.getByLabel('Admin groups', { exact: true }).fill('security-admins');
  await oidcSection.getByRole('button', { name: 'Save OIDC settings', exact: true }).click();
  await expect(oidcSection.getByRole('status')).toContainText(
    'Saved live OIDC SSO settings (Authentik)'
  );
  await expect(oidcSection.getByText('Enabled (Authentik)', { exact: true })).toBeVisible();

  // Verify /signin immediately shows Sign in with Authentik with zero restart.
  const anonContext = await browser.newContext({ viewport: page.viewportSize() });
  try {
    const anonPage = await anonContext.newPage();
    await anonPage.goto(desk.origin + '/signin');
    const ssoLink = anonPage.getByRole('link', { name: 'Sign in with Authentik', exact: true });
    await expect(ssoLink).toBeVisible();
    await expect(ssoLink).toHaveAttribute('href', '/auth/oidc/start');

    // Clear OIDC config on /providers and verify the SSO button disappears immediately.
    await oidcSection.getByRole('button', { name: 'Clear OIDC config', exact: true }).click();
    const confirmDialog = page.getByRole('dialog', { name: 'Clear OIDC SSO configuration' });
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole('button', { name: 'Remove OIDC config', exact: true }).click();
    await expect(oidcSection.getByRole('status')).toContainText('OIDC SSO configuration cleared.');

    await anonPage.reload();
    await expect(anonPage.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
    await expect(anonPage.getByLabel('Email', { exact: true })).toBeVisible();
    await expect(ssoLink).toHaveCount(0);
  } finally {
    await anonContext.close();
  }
});

test('administrator resets another account local credentials on /people', async ({
  page,
  desk,
  browser,
}) => {
  const created = await page.request.post(desk.origin + '/api/v1/capabilities/accounts.create', {
    headers: { origin: desk.origin },
    data: { display_name: 'Night shift', email: 'night@example.test', role: 'member' },
  });
  expect(created.status()).toBe(200);
  const memberId = z.object({ result: z.object({ id: z.guid() }) }).parse(await created.json())
    .result.id;

  const linkReply = await page.request.post(
    desk.origin + '/api/v1/capabilities/accounts.create_signin_link',
    {
      headers: { origin: desk.origin },
      data: { account_id: memberId },
    }
  );
  expect(linkReply.status()).toBe(200);
  const signinToken = z
    .object({ result: z.object({ signin_token: z.string() }) })
    .parse(await linkReply.json()).result.signin_token;

  const memberContext = await browser.newContext({ viewport: page.viewportSize() });
  try {
    const memberPage = await memberContext.newPage();
    const exchanged = await memberPage.request.post(desk.origin + '/api/v1/session', {
      headers: { origin: desk.origin },
      data: { signin_token: signinToken },
    });
    expect(exchanged.ok()).toBe(true);

    const setPw = await memberPage.request.put(desk.origin + '/api/v1/account/password', {
      headers: { origin: desk.origin },
      data: { new_password: 'Member-Local-Password-2026' },
    });
    expect(setPw.ok()).toBe(true);

    await page.goto(desk.origin + '/people');
    const row = page
      .getByRole('main')
      .getByRole('listitem')
      .filter({ hasText: 'night@example.test' });
    await expect(row).toBeVisible();
    await row
      .getByRole('button', { name: 'Reset credentials for Night shift', exact: true })
      .click();

    const dialog = page.getByRole('dialog', { name: 'Reset credentials' });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByLabel('Clear local password', { exact: true })).toBeChecked();
    await expect(dialog.getByLabel('Clear registered passkeys', { exact: true })).toBeChecked();
    await dialog.getByRole('button', { name: 'Reset credentials', exact: true }).click();
    await expect(
      page.getByText(/Reset credentials for Night shift: local password cleared\./)
    ).toBeVisible();

    const pwLogin = await memberPage.request.post(desk.origin + '/api/v1/session/password', {
      headers: { origin: desk.origin },
      data: { email: 'night@example.test', password: 'Member-Local-Password-2026' },
    });
    expect(pwLogin.status()).toBe(401);
  } finally {
    await memberContext.close();
  }
});

test('WCAG 2.2 AA accessibility and Warm Paper checks on /signin, Account Security, and /providers OIDC', async ({
  page,
  desk,
  browser,
}) => {
  // 1. /signin with local password + passkey + setup commands expanded
  const anonContext = await browser.newContext({ viewport: page.viewportSize() });
  try {
    const signinPage = await anonContext.newPage();
    await signinPage.emulateMedia({ reducedMotion: 'reduce' });
    await signinPage.goto(desk.origin + '/signin');
    await expect(signinPage.getByLabel('Email', { exact: true })).toBeVisible();
    await signinPage.getByText('Setting up this installation?').click();
    await signinPage.getByRole('button', { name: 'Kubernetes', exact: true }).click();
    await expect(signinPage.getByRole('code')).toContainText('kubectl exec -i deploy/panoptes-api');
    await expectZeroAxeViolations(signinPage, '/signin dark');
    expect(await signinPage.evaluate(fits)).toBe(true);
  } finally {
    await anonContext.close();
  }

  // 2. Account security dialog (dark + Warm Paper)
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto(desk.origin + '/providers');
  await expect(
    page.getByRole('heading', { name: 'OIDC single sign-on (SSO)', exact: true })
  ).toBeVisible();
  await expectZeroAxeViolations(page, '/providers OIDC dark');
  expect(await page.evaluate(fits)).toBe(true);

  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Account security', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Account security' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText('No local password set')).toBeVisible();
  await expectZeroAxeViolations(page, 'Account security dialog dark');
  await dialog.getByRole('button', { name: 'Close', exact: true }).click();

  // Toggle Warm Paper preview via Command Palette and verify zero violations on /providers + Account security.
  await page.keyboard.press(process.platform === 'darwin' ? 'Meta+k' : 'Control+k');
  await page.getByRole('option', { name: /Switch to warm paper/i }).click();
  await expect(page.locator('.desk-shell')).toHaveAttribute('data-appearance', 'light');
  await expectZeroAxeViolations(page, '/providers OIDC warm paper');

  await page.getByRole('button', { name: /Account menu for Operator/ }).click();
  await page.getByRole('button', { name: 'Account security', exact: true }).click();
  await expect(dialog).toBeVisible();
  await expectZeroAxeViolations(page, 'Account security dialog warm paper');
  expect(await page.evaluate(fits)).toBe(true);
});
