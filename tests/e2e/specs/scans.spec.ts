import { expect, test } from '@playwright/test';
import { ensureCompletedScan, signInWithApiKey, signOut, submitApiKey } from '../helpers';

test('admin can start a scan and open findings', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await page.getByRole('button', { name: 'New scan' }).click();
  await expect(page.getByRole('heading', { name: 'New scan' })).toBeVisible();
  await page.getByRole('button', { name: 'Start', exact: true }).click();
  await expect(page.getByTestId('scan-row').first()).toBeVisible();
  await expect(page.locator('.badge-running, .badge-completed').first()).toBeVisible();
  await expect(page.locator('.badge-completed').first()).toBeVisible({ timeout: 20_000 });
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByRole('heading', { name: /Scan started/ })).toBeVisible();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
});

test('viewer cannot start a scan', async ({ page }) => {
  await signInWithApiKey(page, 'acme-viewer-key-01');
  await expect(page.getByRole('button', { name: 'New scan' })).toBeDisabled();
});

test.fail('viewer cannot delete a scan from the dashboard', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  await signOut(page);
  await signInWithApiKey(page, 'acme-viewer-key-01');
  const completed = page.getByTestId('scan-row').filter({ has: page.locator('.badge-completed') });
  await expect(completed.first()).toBeVisible();
  await expect(completed.first().getByRole('button', { name: /Delete scan started/ })).toBeDisabled();
});

test('filters persist in the query string and findings paginate', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await page.getByRole('button', { name: 'New scan' }).click();
  await page.getByRole('button', { name: 'Start', exact: true }).click();
  await expect(page.locator('.badge-completed').first()).toBeVisible({ timeout: 20_000 });
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await page.getByTestId('filter-status').selectOption('FAIL');
  await expect(page).toHaveURL(/status=FAIL/);
  await page.getByTestId('filter-severity').selectOption('CRITICAL');
  await expect(page).toHaveURL(/severity=CRITICAL/);
  await page.getByTestId('filter-status').selectOption('');
  await page.getByTestId('filter-severity').selectOption('');
  await expect(page.getByTestId('finding-row').first()).toBeVisible();
  const next = page.getByRole('button', { name: 'Next' });
  if (await next.isEnabled()) {
    await next.click();
    await expect(page).toHaveURL(/page=2/);
    await expect(page.getByTestId('finding-row').first()).toBeVisible();
  }
});

test('CSV export downloads for the current filter', async ({ page }) => {
  await signInWithApiKey(page, 'globex-admin-key-01');
  await ensureCompletedScan(page);
  await page.getByTestId('scan-row').first().getByRole('link').click();
  await expect(page.getByTestId('scan-score')).toBeVisible({ timeout: 20_000 });
  await page.getByTestId('filter-status').selectOption('FAIL');
  await expect(page).toHaveURL(/status=FAIL/);
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/findings\.csv$/);
});

test.fail('delete dialog Cancel does not delete the scan', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  const completed = page.getByTestId('scan-row').filter({ has: page.locator('.badge-completed') });
  const scanId = await completed.first().getAttribute('data-scan-id');
  expect(scanId).toBeTruthy();
  await completed.first().getByRole('button', { name: /Delete scan started/ }).click();
  await expect(page.getByRole('heading', { name: 'Delete scan?' })).toBeVisible();
  const listReload = page.waitForResponse(
    (response) => response.url().includes('/api/scans?') && response.request().method() === 'GET',
  );
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('heading', { name: 'Delete scan?' })).toHaveCount(0);
  await listReload;
  // Row count can stay at the page size after a delete, so assert the specific scan id.
  await expect(page.locator(`[data-scan-id="${scanId}"]`)).toHaveCount(1);
});

test('delete dialog Escape does not delete the scan', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  const completed = page.getByTestId('scan-row').filter({ has: page.locator('.badge-completed') });
  const scanId = await completed.first().getAttribute('data-scan-id');
  expect(scanId).toBeTruthy();
  await completed.first().getByRole('button', { name: /Delete scan started/ }).click();
  await expect(page.getByRole('heading', { name: 'Delete scan?' })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('heading', { name: 'Delete scan?' })).toHaveCount(0);
  await expect(page.locator(`[data-scan-id="${scanId}"]`)).toHaveCount(1);
});

test.fail('signing out clears tenant cache before another org signs in', async ({ page }) => {
  await signInWithApiKey(page, 'acme-admin-key-01');
  await ensureCompletedScan(page);
  const completed = page.getByTestId('scan-row').filter({ has: page.locator('.badge-completed') });
  const acmeScanId = await completed.first().getAttribute('data-scan-id');
  expect(acmeScanId).toBeTruthy();
  await signOut(page);

  // Stay in the SPA. A full reload would wipe the module cache and hide the bug.
  await page.route('**/api/scans?**', async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    await route.continue();
  });
  await submitApiKey(page, 'globex-admin-key-01');
  await expect(page.getByText('Org Globex')).toBeVisible();
  // Do not use retrying locators here: the leaked Acme rows disappear once Globex's
  // delayed GET /api/scans returns, which would hide the bug.
  expect(await page.locator(`[data-scan-id="${acmeScanId}"]`).count()).toBe(0);
});
