import { expect, test } from '@playwright/test';
import { signInWithApiKey } from '../helpers';

test('scans page shows a loading state while the list request is in flight', async ({ page }) => {
  await page.route('**/api/scans?**', async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 1200));
    await route.continue();
  });
  await page.goto('/signin');
  await page.getByLabel('API key').fill('acme-admin-key-01');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByText('Loading scans…')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible();
});

test('scans page shows an empty state when the org has no scans', async ({ page }) => {
  await page.route('**/api/scans?**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ items: [], total: 0, page: 1, page_size: 20 }),
    });
  });
  await signInWithApiKey(page, 'globex-viewer-key-01');
  await expect(page.getByText('No scans yet. Start one with New scan.')).toBeVisible();
});

test('scans page shows retry when the list request fails', async ({ page }) => {
  await page.route('**/api/scans?**', async (route) => {
    await route.fulfill({
      status: 500,
      contentType: 'application/json',
      body: JSON.stringify({ detail: 'scan store unavailable' }),
    });
  });
  await signInWithApiKey(page, 'acme-admin-key-01');
  await expect(page.getByRole('alert')).toContainText('scan store unavailable');
  await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible();
});

test('unknown scan id shows the not-found state', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await page.goto('/scans/does-not-exist');
  await expect(page.getByRole('heading', { name: 'Scan not found' })).toBeVisible();
});
