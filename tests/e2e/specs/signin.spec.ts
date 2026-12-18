import { expect, test } from '@playwright/test';
import { SignInPage } from '../pages/SignInPage';
import { KEYS, SESSION_STORAGE_KEY, USERS } from '../support/data';
import { fulfillJson } from '../support/network';
import { totpNow } from '../support/totp';

test.describe('API key journey', () => {
  test('lands on scans with the right org and role, then signs out', async ({ page }) => {
    const signIn = new SignInPage(page);
    const scans = await signIn.signInWithApiKey(KEYS.acmeAdmin);
    await expect(page.getByText('Org Acme')).toBeVisible();
    await expect(page.getByText('Role:')).toContainText('admin');
    await scans.signOut();
    await expect(signIn.apiKeyInput).toBeVisible();
  });

  test('an invalid key shows an alert and stays on sign-in', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    await signIn.submitApiKey('bad-key');
    await expect(signIn.alert).toHaveText('Invalid API key');
    await expect(signIn.heading).toBeVisible();
  });

  test('an empty key is rejected before any request is sent', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    let called = false;
    page.on('request', (request) => {
      called ||= request.url().includes('/api/auth/me');
    });
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(signIn.alert).toHaveText('Enter your API key');
    expect(called).toBe(false);
  });

  test('an unreachable API is reported with a readable message', async ({ page }) => {
    await page.route('**/api/auth/me', (route) => route.abort('connectionrefused'));
    const signIn = new SignInPage(page);
    await signIn.goto();
    await signIn.submitApiKey(KEYS.acmeAdmin);
    await expect(signIn.alert).toContainText("Can't reach the Mini Gauntlet API");
  });
});

test.describe('session handling', () => {
  test('the session survives a reload and sign-out removes it from storage', async ({ page }) => {
    const scans = await new SignInPage(page).signInWithApiKey(KEYS.acmeAdmin);
    await page.reload();
    await scans.expectLoaded();
    expect(await page.evaluate((key) => sessionStorage.getItem(key), SESSION_STORAGE_KEY)).not.toBeNull();
    await scans.signOut();
    expect(await page.evaluate((key) => sessionStorage.getItem(key), SESSION_STORAGE_KEY)).toBeNull();
  });

  test('a protected route redirects to sign-in when there is no session', async ({ page }) => {
    await page.goto('/scans');
    await expect(new SignInPage(page).heading).toBeVisible();
  });

  test('a 401 from the API signs the user out with an explanation', async ({ page }) => {
    const signIn = new SignInPage(page);
    const scans = await signIn.signInWithApiKey(KEYS.acmeAdmin);
    await fulfillJson(page, '**/api/scans?**', 401, { detail: 'Invalid API key' });
    await scans.startScan();
    await expect(signIn.heading).toBeVisible();
    await expect(signIn.notice).toContainText('Please sign in again');
    expect(await page.evaluate((key) => sessionStorage.getItem(key), SESSION_STORAGE_KEY)).toBeNull();
  });
});

test.describe('password and MFA journey', () => {
  test('a viewer signs in with password and a valid TOTP code', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    await signIn.openPasswordTab();
    await signIn.submitPassword(USERS.bob.email, USERS.bob.password);
    await expect(signIn.mfaInput).toBeVisible();
    await signIn.submitMfa(totpNow(USERS.bob.totpSecret));
    await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
    await expect(page.getByText('Role:')).toContainText('viewer');
  });

  test('a wrong password shows an alert', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    await signIn.openPasswordTab();
    await signIn.submitPassword(USERS.bob.email, 'not-the-password');
    await expect(signIn.alert).toHaveText('Invalid email or password');
  });

  test('a wrong MFA code shows an alert and keeps the code step open', async ({ page }) => {
    const signIn = new SignInPage(page);
    await signIn.goto();
    await signIn.openPasswordTab();
    await signIn.submitPassword(USERS.bob.email, USERS.bob.password);
    await signIn.submitMfa('000000');
    await expect(signIn.alert).toHaveText('Invalid MFA code');
    await expect(signIn.mfaInput).toBeVisible();
  });
});
