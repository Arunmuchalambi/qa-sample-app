import { expect, type Page } from '@playwright/test';

export async function submitApiKey(page: Page, apiKey: string) {
  await page.getByLabel('API key').fill(apiKey);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
}

export async function signInWithApiKey(page: Page, apiKey: string) {
  await page.goto('/signin');
  await submitApiKey(page, apiKey);
}

export async function signOut(page: Page) {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
}

export async function ensureCompletedScan(page: Page) {
  if ((await page.getByTestId('scan-row').count()) === 0) {
    await page.getByRole('button', { name: 'New scan' }).click();
    await page.getByRole('button', { name: 'Start', exact: true }).click();
    await expect(page.locator('.badge-completed').first()).toBeVisible({ timeout: 20_000 });
  }
}
